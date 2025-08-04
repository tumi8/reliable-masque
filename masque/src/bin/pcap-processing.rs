use std::collections::HashMap;
use std::fs::File;
use std::io::prelude::*;
use std::io::BufReader;

use std::borrow::Cow;
use std::net::Ipv4Addr;
use std::path::Path;
use std::path::PathBuf;

use clap::Parser;
use clap::Subcommand;
use masque::header;
use masque::header::replace_cid;
use masque::identifier::ConnectionIdentifier;
use masque::layered_encryption;
use masque::quic_aware_forwarding::QuicAwareConnIDMappings;
use pcap::Capture;
use pnet::packet::ethernet::EtherTypes;
use pnet::packet::ethernet::MutableEthernetPacket;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::udp::MutableUdpPacket;
use pnet::packet::MutablePacket;
use pnet::packet::Packet;
use pnet::util::MacAddr;

const CONN_ID_LEN: usize = 20;

const ETH_HEADER_LEN: usize = 14;
const IPV4_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const PRE_QUIC_HEADER_LEN: usize =
    ETH_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN;

const MAX_PACKET_LEN: usize = 1350;

#[derive(Parser, Debug)]
struct CLIArgs {
    /// If the file should be overriden. Only applicable if input is not stdin.
    #[arg(short, long, conflicts_with = "output_file")]
    pub in_place: bool,
    /// output file to write to. Use "-" for stdout
    #[arg(short, long, conflicts_with = "in_place")]
    pub output_file: Option<String>,
    /// The pcap file to modify. Use "-" for stdin
    pub pcap_file: String,
    /// The command to execute
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Handle n Encapsulated UDP sessions
    EncapsulatedSessions {
        // reference file for pcap output. Only needed if stdin is used as input
        // file overwrites the input file as reference file
        reference_file: Option<String>,
    },
    /// Handle QUIC-aware proxying sessions using the given mappings file
    QuicAwareProxying {
        /// file containing mappings from QUIC-aware mappings and keys
        mappings_file: String,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = CLIArgs::parse();
    let input_file = &args.pcap_file;
    let tempfile = tempfile::NamedTempFile::new()?;
    let output_path: Cow<Path> = match args.output_file {
        Some(file_name) => Cow::Owned(PathBuf::from(file_name)),
        None => {
            assert!(args.in_place);
            eprintln!("Using tempfile: {}", tempfile.path().display());
            Cow::Borrowed(tempfile.path())
        },
    };

    match args.command {
        Commands::EncapsulatedSessions { reference_file } => {
            let ref_file = reference_file
                .or_else(|| {
                    if input_file == "-" {
                        panic!("Need reference file if input is stdin");
                    } else {
                        Some(input_file.to_owned())
                    }
                })
                .unwrap();
            encapsulated_processing(input_file, &output_path, ref_file)?;
        },

        Commands::QuicAwareProxying { mappings_file } => {
            quic_aware_proxying_processing(
                input_file,
                &output_path,
                mappings_file,
            )?;
        },
    }
    if args.in_place {
        std::fs::copy(tempfile.path(), input_file)?;
        std::fs::remove_file(tempfile.path())?;
    }
    Ok(())
}

fn encapsulated_processing(
    input_file: &str, output_path: &Path, reference_file: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let capture = Capture::from_file(reference_file)?;
    let mut savefile = capture.savefile(output_path)?;
    drop(capture);

    let mut count = 0;

    let builder = rtshark::RTSharkBuilder::builder()
        .input_path(input_file)
        .live_capture();
    let mut rtshark = match builder.spawn() {
        Ok(rtshark) => rtshark,
        Err(e) => {
            eprintln!("Error: {:?}", e);

            return Ok(());
        },
    };
    while let Some(packet) = rtshark.read().unwrap_or_else(|e| {
        eprintln!("Error: {:?}", e);
        None
    }) {
        let ts = if let Some(frame) = packet.layer_name("frame") {
            let timestamp = frame.metadata("frame.time_epoch").unwrap();
            let (seconds, rest) = timestamp.value().split_once('.').unwrap();
            libc::timeval {
                tv_sec: seconds.parse().unwrap(),
                tv_usec: rest.parse::<i64>().unwrap() / 1000,
            }
        } else {
            continue;
        };
        let pre_quic_headers = match get_pre_quic_header(&packet) {
            Some(headers) => headers,
            None => {
                eprintln!("Per QUIC headers could not be processed");
                continue;
            },
        };

        // continue;
        if let Some(quic) = packet.layer_name("quic") {
            for metadata in quic.iter() {
                if metadata.name() == "quic.dg" {
                    let new_pcap =
                        process_quic_datagram(metadata, &pre_quic_headers, &ts);
                    savefile.write(&From::from(&new_pcap));
                }
            }
        }
        if count % 10000 == 0 {
            eprintln!("Processed {} packets", count);
        }
        count += 1;
    }
    eprintln!("Total packets: {}", count);
    Ok(())
}

fn get_pre_quic_header(packet: &rtshark::Packet) -> Option<Vec<u8>> {
    let mut pre_quic_header = vec![0; PRE_QUIC_HEADER_LEN];
    let mut eth_header = MutableEthernetPacket::new(&mut pre_quic_header)?;
    let eth_layer = packet.layer_name("eth")?;
    let src_addr: MacAddr =
        eth_layer.metadata("eth.src")?.value().parse().ok()?;
    let dst_addr: MacAddr =
        eth_layer.metadata("eth.dst")?.value().parse().ok()?;
    eth_header.set_source(src_addr);
    eth_header.set_destination(dst_addr);
    eth_header.set_ethertype(EtherTypes::Ipv4);
    let mut ip_header = MutableIpv4Packet::new(eth_header.payload_mut())?;
    let ip_layer = packet.layer_name("ip")?;
    let src_addr: Ipv4Addr = ip_layer.metadata("ip.src")?.value().parse().ok()?;
    let dst_addr: Ipv4Addr = ip_layer.metadata("ip.dst")?.value().parse().ok()?;
    // eprintln!("ip addr finished, id: {}",
    // ip_layer.metadata("ip.id")?.value());; let identification: u16 =
    // ip_layer.metadata("ip.id")?.value().parse().ok()?;
    ip_header.set_source(src_addr);
    ip_header.set_destination(dst_addr);
    ip_header.set_version(4);
    ip_header.set_header_length(5);
    ip_header.set_total_length((IPV4_HEADER_LEN + UDP_HEADER_LEN) as u16);
    ip_header.set_ttl(64);
    ip_header.set_flags(0b010);
    // ip_header.set_identification(identification);
    ip_header.set_next_level_protocol(IpNextHeaderProtocols::Udp);

    let mut udp_header = MutableUdpPacket::new(ip_header.payload_mut())?;
    let udp_layer = packet.layer_name("udp")?;
    let src_port: u16 =
        udp_layer.metadata("udp.srcport")?.value().parse().ok()?;
    let dst_port: u16 =
        udp_layer.metadata("udp.dstport")?.value().parse().ok()?;
    udp_header.set_source(src_port);
    udp_header.set_destination(dst_port);
    udp_header.set_length(UDP_HEADER_LEN as u16);

    Some(pre_quic_header)
}

struct OwnedPcapPacket {
    header: pcap::PacketHeader,
    data: Vec<u8>,
}

impl<'a> From<&'a OwnedPcapPacket> for pcap::Packet<'a> {
    fn from(packet: &'a OwnedPcapPacket) -> Self {
        pcap::Packet {
            header: &packet.header,
            data: &packet.data,
        }
    }
}

impl<'a> From<pcap::Packet<'a>> for OwnedPcapPacket {
    fn from(value: pcap::Packet<'a>) -> Self {
        OwnedPcapPacket {
            header: *value.header,
            data: value.data.to_vec(),
        }
    }
}

fn process_quic_datagram(
    metadata: &rtshark::Metadata, pre_quic_header: &[u8], ts: &libc::timeval,
) -> OwnedPcapPacket {
    let value = metadata.value().replace(':', "");
    let datagram = hex::decode(value).unwrap();
    let mut bytes = octets::Octets::with_slice(&datagram);
    let _quarter_stream_id = bytes.get_varint().unwrap();
    let _context_id = bytes.get_varint().unwrap();
    let content = &bytes;
    let mut new_packet =
        Vec::with_capacity(PRE_QUIC_HEADER_LEN + content.as_ref().len());
    new_packet.extend_from_slice(pre_quic_header);
    new_packet.extend_from_slice(content.as_ref());
    fix_packet_headers(&mut new_packet);
    let mut pcap_header = pcap::PacketHeader {
        ts: *ts,
        caplen: 100,
        len: 100,
    };
    pcap_header.caplen = new_packet.len() as u32;
    pcap_header.len = new_packet.len() as u32;

    OwnedPcapPacket {
        header: pcap_header,
        data: new_packet,
    }
}

fn fix_packet_headers(packet: &mut [u8]) {
    let mut packet = MutableEthernetPacket::new(packet).unwrap();
    let ip_packet_len = packet.payload().len() as u16;
    let mut ip_packet = MutableIpv4Packet::new(packet.payload_mut()).unwrap();
    let ip_src = ip_packet.get_source();
    let ip_dst = ip_packet.get_destination();
    ip_packet.set_total_length(ip_packet_len);
    // heuristic: increase IP address by 1
    ip_packet.set_source((u32::from_be_bytes(ip_src.octets()) + 1).into());
    ip_packet.set_destination((u32::from_be_bytes(ip_dst.octets()) + 1).into());
    ip_packet
        .set_checksum(pnet::packet::ipv4::checksum(&ip_packet.to_immutable()));
    let udp_packet_len = ip_packet.payload().len() as u16;
    let mut udp_packet =
        pnet::packet::udp::MutableUdpPacket::new(ip_packet.payload_mut())
            .unwrap();
    udp_packet.set_length(udp_packet_len);
    udp_packet.set_checksum(pnet::packet::udp::ipv4_checksum(
        &udp_packet.to_immutable(),
        &ip_src,
        &ip_dst,
    ));
}

fn quic_aware_proxying_processing(
    input_file: &str, output_path: &Path, mappings_file: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut capture = Capture::from_file(input_file)?;
    let mut savefile = capture.savefile(output_path)?;
    let file = File::open(mappings_file)?;
    let reader = BufReader::new(file);
    let mut mapping_list: HashMap<usize, QuicAwareConnIDMappings> =
        HashMap::new();
    // read file line by line
    for line in reader.lines() {
        let mappings: QuicAwareConnIDMappings = serde_json::from_str(&(line?))?;
        mapping_list.insert(mappings.id(), mappings);
    }
    while let Ok(packet) = capture.next_packet() {
        let new_packet = modify_packet_data_ref(packet.data, &mapping_list);
        savefile.write(&pcap::Packet {
            header: packet.header,
            data: &new_packet,
        });
    }
    Ok(())
}

fn modify_packet_data_ref(
    data: &[u8], mappings: &HashMap<usize, QuicAwareConnIDMappings>,
) -> Vec<u8> {
    let new_packet = data.to_vec();
    modify_packet_data(new_packet, mappings)
}

#[allow(dead_code)]
fn split_gso_packets(data: &[u8]) -> (&[u8], Vec<&[u8]>) {
    let (header, data) = data.split_at(PRE_QUIC_HEADER_LEN);
    if !(data.len() > MAX_PACKET_LEN && data.len() % MAX_PACKET_LEN == 0) {
        return (header, vec![data]);
    }
    println!("splitting packet");
    let quic_packets = data.chunks_exact(MAX_PACKET_LEN).collect();
    (header, quic_packets)
}

fn modify_packet_data(
    quic_packet: Vec<u8>, mappings: &HashMap<usize, QuicAwareConnIDMappings>,
) -> Vec<u8> {
    if quic_packet.len() < PRE_QUIC_HEADER_LEN {
        return quic_packet;
    }
    let mut new_packet = quic_packet;
    let quic_packet = &mut new_packet[PRE_QUIC_HEADER_LEN..];
    while handle_quic_aware_data(quic_packet, mappings) {}
    new_packet
}

// assumes a trace from the client.
fn handle_quic_aware_data(
    quic_packet: &mut [u8], mappings: &HashMap<usize, QuicAwareConnIDMappings>,
) -> bool {
    if quic_packet.len() < 1 + CONN_ID_LEN {
        return false;
    }
    if header::is_long(quic_packet[0]) {
        return false;
    }
    let conn_id: ConnectionIdentifier =
        quic_packet[1..1 + CONN_ID_LEN].to_vec().into();
    for mapping in mappings.values() {
        if let Some((_stream_id, new_conn_id, key)) =
            mapping.get_actual_id(&conn_id)
        {
            replace_cid(quic_packet, new_conn_id, CONN_ID_LEN);
            if let Some(key) = key {
                layered_encryption::decrypt_packet(key, quic_packet, CONN_ID_LEN);
            }
            return true;
        }
        if let Some((new_conn_id, key)) =
            mapping.get_virtual_id_unverified(&conn_id)
        {
            replace_cid(quic_packet, new_conn_id, CONN_ID_LEN);
            if let Some(key) = key {
                layered_encryption::decrypt_packet(key, quic_packet, CONN_ID_LEN);
            }
            return true;
        }
    }
    false
}
