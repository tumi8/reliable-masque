use std::path::Path;
use std::fs::File;
use std::collections::BTreeMap;
use std::time::Duration;
use std::io;
use std::fmt::Debug;
use std::ops::Add;
use std::iter::Sum;

use itertools::Itertools;

use std::convert::TryInto;

use clap::Parser;

use pcap_file::pcap::PcapReader;

use etherparse::{LaxSlicedPacket, TransportSlice};

use serde::Serialize;
//use csv::Writer;

use log::{info, warn, error};

#[derive(Parser, Debug)]
struct CLIArgs {
    // The PCAP file at the sender
    pub pre_pcap_file: String,

    // The PCAP file at the receiver
    pub post_pcap_file: String,

    // L3
    #[arg(short, long)]
    pub l3: bool,
}

#[derive(Debug, Serialize)]
struct OutEntry {
    // sequence number
    seq: u32,
    // indicates if packet has been dropped at the output
    dropped: bool,
    // holds the measured delay
    delay_us: u128,
    // holds the arrival timestamp
    arrived_us: u128,
}

fn main() {
    env_logger::init();

    let args = CLIArgs::parse();
    info!("Paring pre file {}", &args.pre_pcap_file);
    let pre = parse_iperf3_pcap(Path::new(&args.pre_pcap_file,), args.l3);
    	
    info!("Paring post file {}", &args.post_pcap_file);
    let post = parse_iperf3_pcap(Path::new(&args.post_pcap_file,), args.l3);

    let mut csv_writer = csv::Writer::from_writer(io::stdout());

    let mut delays: Vec<u128> = Vec::new();

    let mut start_time: Option<_> = None;
    
    for (i, (pre_seq, pre_time)) in pre.iter().enumerate() {
	let dropped = !post.contains_key(pre_seq);
	let (delay, post_us) = if dropped {
	    (0, 0)
	} else {
	    let post_time = post.get(pre_seq).unwrap();
	    if i == 0 {
		start_time = Some(post_time.as_micros());
	    }
	    (post_time.as_micros() - pre_time.as_micros(),
	     post_time.as_micros() - start_time.unwrap())
	};

	delays.push(delay);
	
	let entry = OutEntry {
	    seq: *pre_seq,
	    dropped: dropped,
	    delay_us: delay,
	    arrived_us: post_us,
	};
	csv_writer.serialize(entry).unwrap();
	csv_writer.flush().unwrap();
    }
}

fn parse_iperf3_pcap(path: &Path, l3: bool,) -> BTreeMap<u32, Duration> {
    let mut res = BTreeMap::new();
    let file = File::open(path).expect(&format!("Error opening file {:?}", path));
    let mut pcap = PcapReader::new(file).expect(&format!("Error parsing pcap file {:?}", path));
    'pcap_loop: while let Some(pcap_pkt) = pcap.next_packet() {
	match pcap_pkt {
	    Ok(pcap_pkt_payload) => {
		let pkt = if l3 {
		    LaxSlicedPacket::from_ip(&pcap_pkt_payload.data).expect("PCAP payload packet parsing error")
			
		} else {
		    LaxSlicedPacket::from_ethernet(&pcap_pkt_payload.data).expect("PCAP payload packet parsing error")
		};
		
		match pkt.transport {
		    None => {
			warn!("No transport protocol in this packet");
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
			    res.insert(seq, pcap_pkt_payload.timestamp);
			} else {
			    warn!("Packet headers mismatch");
			}
		    }
		    _ => {
			warn!("Other transport protocol");
		    }
		    
		}
	    },
	    Err(_e) =>  {
		error!("Corrupted packet, exiting...");
		break 'pcap_loop;
	    }
	}
    }
    res
}

// fn cdf<T>(mut data: Vec<T>) -> Vec<(T, f64)>
// where T: Clone + Ord + Debug + Add + Into<u128> + Sum,
// {
//     let count_elements = data.len();
//     data.sort();
//     let sum: T = data.iter().cloned().sum();
//     let counts: Vec<_> = data.iter().dedup_with_count().collect();
//     let mut cumsum = Vec::new();
//     let mut cumsum_acc = 0;
//     for (count, _) in &counts {
// 	cumsum_acc = cumsum_acc + count.clone();
// 	cumsum.push(cumsum_acc);
//     }
//     println!("Sum {:?}", sum);
//     println!("counts {:?}", counts);

//     println!("cumsum {:?}", cumsum);
//     let mut res = Vec::new();
//     for ((_count, value), cs) in std::iter::zip(counts, cumsum) {
// 	let x = value;
// 	let y = cs as f64 / count_elements as f64;
// 	res.push((x.clone(), y));
//     }
//     println!("{:?}", res);
//     res
// }

