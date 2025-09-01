use std::path::Path;
use std::fs::File;
use std::collections::BTreeMap;
use std::time::Duration;
use std::io;


use std::convert::TryInto;

use clap::Parser;

use pcap_file::pcap::PcapReader;

use etherparse::{LaxSlicedPacket, TransportSlice};

use serde::Serialize;
//use csv::Writer;

#[derive(Parser, Debug)]
struct CLIArgs {
    // The PCAP file at the sender
    pub pre_pcap_file: String,

    // The PCAP file at the receiver
    pub post_pcap_file: String,
}

#[derive(Debug, Serialize)]
struct OutEntry {
    // sequence number
    seq: u32,
    // indicates if packet has been dropped at the output
    dropped: bool,
    // holds the measured delay
    delay_us: u128,
}

fn main() {
    let args = CLIArgs::parse();
    let pre = parse_iperf3_pcap(Path::new(&args.pre_pcap_file));
    let post = parse_iperf3_pcap(Path::new(&args.post_pcap_file));

    let mut csv_writer = csv::Writer::from_writer(io::stdout());
    
    for (pre_seq, pre_time) in pre.iter() {
	let dropped = !post.contains_key(pre_seq);
	let delay = if dropped {
	    0
	} else {
	    let post_time = post.get(pre_seq).unwrap();
	    post_time.as_micros() - pre_time.as_micros()
	};

	let entry = OutEntry {
	    seq: *pre_seq,
	    dropped: dropped,
	    delay_us: delay,
	};

	csv_writer.serialize(entry).unwrap();
	csv_writer.flush().unwrap();
    }
    
}

fn parse_iperf3_pcap(path: &Path) -> BTreeMap<u32, Duration> {
    let mut res = BTreeMap::new();
    let file = File::open(path).expect(&format!("Error opening file {:?}", path));
    let mut pcap = PcapReader::new(file).expect(&format!("Error parsing pcap file {:?}", path));
    while let Some(pcap_pkt) = pcap.next_packet() {
	let pcap_pkt = pcap_pkt.expect("PCAP packet parsing error");
	let pkt = LaxSlicedPacket::from_ethernet(&pcap_pkt.data).expect("PCAP payload packet parsing error");
	match pkt.transport {
	    None => {
		// No transport protocol in this packet
	    },
	    Some(TransportSlice::Udp(udp)) => {
		// 5201 is iperf3 standard port
		if udp.destination_port() == 5201 && udp.payload().len() > 13 {
		    // byte 8..12 in UDP payload are the iperf3 sequence number
		    let seq_bytes: [u8; 4] = udp.payload()[8..12]
			.iter()
			.cloned()
			.collect::<Vec<_>>()
			.try_into()
			.unwrap();
		    let seq = u32::from_be_bytes(seq_bytes);
		    res.insert(seq, pcap_pkt.timestamp);
		}
	    }
	    _ => {
		// Other transport protocol
	    }
	}
    }
    res
}
