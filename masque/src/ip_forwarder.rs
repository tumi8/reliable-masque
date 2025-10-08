use pnet::ipnetwork;
use pnet::ipnetwork::IpNetwork;
use pnet::packet::icmp::echo_reply;
use pnet::packet::icmp::echo_request;
use pnet::packet::icmp::IcmpPacket;
use pnet::packet::icmp::IcmpTypes;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::Packet;
use std::fmt::Debug;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::capsule::capsules::Address;
use crate::capsule::capsules::AddressRange;
use crate::capsule::capsules::Capsule;

use parking_lot::RwLock;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::io::ReadHalf;
use tokio::io::WriteHalf;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;
use tokio_tun::Tun;
use tokio_tun::TunBuilder;

use crate::identifier::StreamIdentifier;
use crate::tasks::CommonTask;
use crate::tasks::CommonTaskSender;

#[derive(Default)]
pub struct IpProxy {
    // TODO: do I want to have last address request id for each connection?
    last_address_request_id: u64,
    // this is confusing but should be ok for now
    next_assigned_address: Option<Ipv4Addr>,
    routing_table: Arc<RwLock<RoutingTable>>,

    tun: Option<tokio_tun::Tun>,
    read_handle: Option<JoinHandle<()>>,
    write_handle: Option<JoinHandle<()>>,
    sender: Option<UnboundedSender<Vec<u8>>>,

    mtu: Option<i32>,
}

/// very basic implementation not focused on scalability
/// Also: later added routes are shadowed by earlier routes.
#[derive(Default, Debug)]
struct RoutingTable {
    routes: Vec<(IpNetwork, StreamIdentifier)>,
}

// flow id is the combination of connection id and stream id as refs
impl RoutingTable {
    fn add_route(&mut self, stream_id: StreamIdentifier, ip_net: IpNetwork) {
        self.routes.push((ip_net, stream_id));
    }

    fn remove_all(&mut self, stream_id: &StreamIdentifier) {
        self.routes.retain(|(_, f_id)| f_id != stream_id);
    }

    fn get_route(&self, ip_addr: IpAddr) -> Option<&StreamIdentifier> {
        self.routes.iter().find_map(|(ip_net, stream_id)| {
            if ip_net.contains(ip_addr) {
                Some(stream_id)
            } else {
                None
            }
        })
    }
}

impl Debug for IpProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpProxy")
            .field("last_address_request_id", &self.last_address_request_id)
            .field("tun", &self.tun.as_ref().map(|t| t.name().to_string()))
            .finish()
    }
}

impl Drop for IpProxy {
    fn drop(&mut self) {
        if let Some(read_handle) = self.read_handle.take() {
            read_handle.abort();
        }
        if let Some(write_handle) = self.write_handle.take() {
            write_handle.abort();
        }
    }
}

fn address_range_to_ip_nets(range: &AddressRange) -> Vec<IpNetwork> {
    match (range.start_address, range.end_address) {
        (IpAddr::V4(start), IpAddr::V4(end)) => {
            let start = u32::from(start);
            let end = u32::from(end);
            let mask_addr = (start ^ end) ^ u32::MAX;
            let prefix = match ipnetwork::ipv4_mask_to_prefix(mask_addr.into()) {
                Ok(prefix) => prefix,
                Err(_) => {
                    error!("Server only supports address ranges that form IP network");
                    return vec![];
                },
            };
            vec![IpNetwork::new(range.start_address, prefix).unwrap()]
        },
        (IpAddr::V6(_), IpAddr::V6(_)) => todo!(),
        _ => unreachable!(),
    }
}

impl IpProxy {
    pub fn set_mtu(&mut self, mtu: Option<i32>) {
        self.mtu = mtu;
    }

    pub fn get_address_request_capsule(
        &mut self, ip_net: &[ip_network::IpNetwork],
    ) -> Capsule {
        let addresses = ip_net
            .iter()
            .map(|ip_net| {
                let mut address = Address::default();
                self.last_address_request_id += 1;
                address.request_id = self.last_address_request_id;
                address.ip_version = if ip_net.is_ipv4() { 4 } else { 6 };
                address.ip_prefix_len = ip_net.netmask();
                address.ip_address = ip_net.network_address();
                address
            })
            .collect::<Vec<Address>>();
        Capsule::AddressRequest { addresses }
    }

    pub fn get_assigned_addresses(
        &mut self, _addresses: &[Address],
    ) -> Vec<Address> {
        let address: Address =
            IpAddr::V4(self.next_assigned_address.unwrap()).into();
        let next_address: u32 = self.next_assigned_address.unwrap().into();
        self.next_assigned_address = Some((next_address + 1).into());
        vec![address]
    }

    pub fn on_address_assign(&mut self, addresses: Vec<Address>) {
        info!("Got address assign capsule: {:?}", addresses);
    }

    pub fn on_route_advertisment(
        &mut self, routes: Vec<AddressRange>, stream_id: &StreamIdentifier,
    ) {
        {
            let mut route_write = self.routing_table.write();
            route_write.remove_all(stream_id);
            for route in routes.iter() {
                let ip_nets = address_range_to_ip_nets(route);
                for ip_net in ip_nets {
                    route_write.add_route(stream_id.clone(), ip_net);
                }
            }
        }
        info!("Got route advertisment capsule: {:?}", routes);
    }

    pub fn on_close(&mut self, stream_id: &StreamIdentifier) {
        let mut route_write = self.routing_table.write();
        route_write.remove_all(stream_id);
    }

    pub fn on_datagram(&self, datagram: &[u8], stream_id: &StreamIdentifier) {
        let source_addr = match get_source_addr(datagram) {
            Some(addr) => addr,
            None => {
                warn!("Could not parse IP source address.");
                return;
            },
        };
        {
            let route_read = self.routing_table.read();
            match route_read.get_route(source_addr) {
                Some(route_flow) if route_flow != stream_id => {
                    warn!(
                        "Route does not match stream_id for source addr {}",
                        source_addr
                    );
                    return;
                },
                None => {
                    warn!(
                        "No route for source addr {}",
                        source_addr
                    );
                    return;
                },
                _ => (),
            }
        }
        match self.sender.as_ref().unwrap().send(datagram.to_vec()) {
            Ok(_) => (),
            Err(e) =>
                error!("Sending IP packet to TUN device loop failed: {}", e),
        }
    }

    pub fn create_tun_device(
        &mut self, address: IpAddr, server: bool,
        sender: impl CommonTaskSender + 'static,
    ) -> tokio_tun::result::Result<()> {
        if server {
            if let IpAddr::V4(address) = address {
                let next_ip: u32 = u32::from(address) + 1;
                self.next_assigned_address = Some(next_ip.into());
            } else {
                panic!("need ipv4 address for tun device")
            }
        }
        let address = match address {
            IpAddr::V4(addr) => addr,
            IpAddr::V6(_) => panic!("IPv6 not supported for TUN device."),
        };
        let tun = TunBuilder::new()
            .tap(false)
            .packet_info(false)
            .mtu(if let Some(mtu) = self.mtu { mtu } else { 1200 })
            .up()
            .netmask(Ipv4Addr::new(255, 255, 255, 0));
        let tun = if server {
            tun.name("tun_server")
        } else {
            tun.name("tun_client")
        }
        .address(address);
        let tun = tun.try_build()?;
        info!("TUN device created.");
        let (reader, writer) = tokio::io::split(tun);
        let join_handle = tokio::spawn(tun_read_loop(
            reader,
            sender.clone(),
            self.routing_table.clone(),
        ));
        self.read_handle = Some(join_handle);
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let join_handle = tokio::spawn(tun_write_loop(writer, receiver));
        self.write_handle = Some(join_handle);
        self.sender = Some(sender);
        info!("Created TUN device and listening 'threads'");
        Ok(())
    }
}

async fn tun_write_loop(
    mut tun_writer: WriteHalf<Tun>, mut receiver: UnboundedReceiver<Vec<u8>>,
) {
    while let Some(packet) = receiver.recv().await {
        trace!("IP Proxy is sending packet of size: {}", packet.len());
        tun_writer.write_all(&packet).await.unwrap()
    }
}

fn get_source_addr(packet: &[u8]) -> Option<IpAddr> {
    Some(match Ipv4Packet::new(packet) {
        Some(header) => header.get_source().into(),
        None => match Ipv6Packet::new(packet) {
            Some(header) => header.get_source().into(),
            None => {
                return None;
            },
        },
    })
}

fn get_destination_addr(packet: &[u8]) -> Option<IpAddr> {
    Some(match Ipv4Packet::new(packet) {
        Some(header) => header.get_destination().into(),
        None => match Ipv6Packet::new(packet) {
            Some(header) => header.get_destination().into(),
            None => {
                return None;
            },
        },
    })
}

async fn tun_read_loop<Sender: CommonTaskSender>(
    mut tun_reader: ReadHalf<Tun>, sender: Sender,
    route_table: Arc<RwLock<RoutingTable>>,
) {
    let mut buf = [0u8; 4000];
    loop {
        let n = tun_reader.read(&mut buf).await.unwrap();
        trace!("IP Proxy is receiving packet of size: {}", n);
        let destination_addr = match get_destination_addr(&buf[..n]) {
            Some(addr) => addr,
            None => continue,
        };
	let source_addr = match get_source_addr(&buf[..n]) {
            Some(addr) => addr,
            None => continue,
        };
	trace!("IP packet has src {} and dst {} address", source_addr, destination_addr);
        let stream_id = {
            let route_read = route_table.read();
            match route_read.get_route(destination_addr) {
                Some(s) => s.clone(),
                None => continue,
            }
        };
        let (response_sender, _) = tokio::sync::oneshot::channel();
        sender.send_common_task(CommonTask::SendDatagram {
            response_sender,
            stream_id: stream_id.clone(),
            payload: buf[..n].into(),
        });
    }
}

fn _inspect_packet(packet: &[u8]) {
    let n = packet.len();
    println!("packet of length {}", n);
    let header = match Ipv4Packet::new(&packet[..n]) {
        Some(header) => header,
        None => {
            println!("not ip packet");
            return;
        },
    };
    let destination = header.get_destination();
    let source = header.get_source();
    println!("ip packet with src: {}, dst: {}", source, destination);
    if IpNextHeaderProtocols::Icmp != header.get_next_level_protocol() {
        println!("not icmp packet");
        return;
    }
    match IcmpPacket::new(&packet[header.get_header_length() as usize..n]) {
        Some(icmp) => icmp,
        None => {
            println!("not icmp packet: bytes: {:?}", &packet[..n]);
            return;
        },
    };

    let ip_payload = header.payload();
    let icmp_packet = IcmpPacket::new(header.payload());
    if let Some(icmp_packet) = icmp_packet {
        match icmp_packet.get_icmp_type() {
            IcmpTypes::EchoReply => {
                let echo_reply_packet =
                    echo_reply::EchoReplyPacket::new(ip_payload).unwrap();
                println!(
                    "ICMP echo reply {} -> {} (seq={:?}, id={:?})",
                    source,
                    destination,
                    echo_reply_packet.get_sequence_number(),
                    echo_reply_packet.get_identifier()
                );
            },
            IcmpTypes::EchoRequest => {
                let echo_request_packet =
                    echo_request::EchoRequestPacket::new(ip_payload).unwrap();
                println!(
                    "ICMP echo request {} -> {} (seq={:?},
        id={:?})",
                    source,
                    destination,
                    echo_request_packet.get_sequence_number(),
                    echo_request_packet.get_identifier()
                );
            },
            _ => println!(
                "ICMP packet {} -> {} (type={:?})",
                source,
                destination,
                icmp_packet.get_icmp_type()
            ),
        }
    } else {
        println!("Malformed ICMP Packet");
    }
}
