#[macro_use]
extern crate log;

use clap::Parser;
use masque::args::ClientArgs;
use masque::args::ClientCommand;

use masque::connection::{Path, ConnectionManager};

use masque::identifier::ConnectionIdentifier;

use masque::session::connect_udp;

use masque::session::connect_udp::QuicAwareProxyingMode;
use masque::socket::LayeredSocket;
use masque::socket::Socket;
use masque::socket::Sockets;
use masque::socket::BaseSocket;

use masque::tasks::ClientTaskSender;
use masque::tasks::GetRequestDataWriter;

use masque::client::ClientHandler;

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::net::ToSocketAddrs;
use tokio::io::AsyncBufReadExt;
use tokio::io::BufReader;
use tokio::task::JoinHandle;

use url::Url;

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn address_types_match(addr1: SocketAddr, addr2: SocketAddr) -> bool {
    (addr1.is_ipv4() && addr2.is_ipv4()) || (addr1.is_ipv6() && addr2.is_ipv6())
}

async fn create_socket(local: SocketAddr, peer_addr: SocketAddr, is_initial: bool,) -> BaseSocket {
    // Bind to INADDR_ANY or IN6ADDR_ANY depending on the IP family of the
    // server address. This is needed on macOS and BSD variants that don't
    // support binding to IN6ADDR_ANY for both v4 and v6.
    let bind_addr = if address_types_match(local, peer_addr) {
        local
    } else {
        panic!("address types not matching")
    };
    BaseSocket { is_initial: is_initial,
		 socket: tokio::net::UdpSocket::bind(bind_addr).await.unwrap(),
    }
}

async fn create_layered_socket(
    peer_addr: SocketAddr, task_sender: &mut ClientTaskSender,
    conn_id: ConnectionIdentifier,
    quic_aware_proxying: masque::tasks::QuicAwareInfo,
) -> LayeredSocket {
    let path = format!(
        "/.well-known/masque/udp/{}/{}",
        peer_addr.ip(),
        peer_addr.port()
    );
    let mut layered_socket = task_sender
        .connect_udp(conn_id.clone(), path, quic_aware_proxying)
        .await
        .unwrap();
    layered_socket.wait_initialization().await;
    layered_socket
}

async fn connect_h3(
    sockets: Sockets,
    paths: Vec<Path>,
    peer_addr: SocketAddr,
    config: &ClientArgs,
    use_capsules: bool,
) -> (ConnectionIdentifier, ClientTaskSender, JoinHandle<()>) {
    info!("Connecting to {}", peer_addr);
    let (event_handler, mut task_sender) = ClientHandler::new(config, use_capsules);
    let context = ConnectionManager::new(
        sockets,
        Box::new(config.clone()),
        config.common_args.pacing,
	paths,
        None,
	// Some(ClientFields { initial_socket_addr }),
        Box::new(event_handler),
    );
    
    // let (context, mut task_sender) = ClientConnectionManager::new(socket, config, multipath_sockets, use_capsules);
    let main_loop = tokio::spawn(context.main_loop());
    let conn_id = task_sender.connect(peer_addr, None).await.unwrap();
    task_sender.h3_ready(conn_id.clone()).await.unwrap();
    (conn_id, task_sender, main_loop)
}

// async fn build_proxy_chain(
//     base_sockets: Sockets, hops: Vec<Url>, args: &ClientArgs,
//     use_capsules: bool,
// ) -> Vec<(ConnectionIdentifier, ClientTaskSender, JoinHandle<()>)> {
//     let mut hop_contexts = Vec::new();

//     // // first socket is an UDP socket
//     // let mut layered_socket = SocketType::Udp(base_sockets);
//     let mut layered_sockets = base_sockets;
//     let mut hop_iter = hops.iter().peekable();
//     while let Some(hop) = hop_iter.next() {
// 	let peer_addr = first_socket_addr(hop);
// 	let (conn_id, mut sender, join_handle) = connect_h3(layered_sockets, peer_addr, args, use_capsules).await;
// 	// let (conn_id, mut sender, join_handle) = match layered_socket {
// 	//     SocketType::Udp(s) => connect_h3(s, peer_addr, initial_socket_addr, args, use_capsules).await,
// 	//     SocketType::Layered(s) => connect_h3(s, peer_addr, initial_socket_addr, args, use_capsules).await,
// 	// };
// 	if let Some(next_hop) = hop_iter.peek() {
// 	    let next_layered_socket = create_layered_socket(
// 		first_socket_addr(next_hop),
// 		&mut sender,
// 		conn_id.clone(),
// 		args.get_quic_aware_info(),
// 	    ).await;
// 	    layered_sockets = Sockets::new();
// 	    layered_sockets.insert(first_socket_addr(next_hop),
// 				   Box::new(next_layered_socket));
// 	    hop_contexts.push((conn_id, sender, join_handle));
// 	} else {
// 	    hop_contexts.push((conn_id, sender, join_handle));
// 	    break;
// 	}
//     }
//     hop_contexts
// }

// async fn destroy_proxy_chain(
//     hop_contexts: Vec<(ConnectionIdentifier, ClientTaskSender, JoinHandle<()>)>,
// ) {
//     let mut join_handles = Vec::new();
//     for (conn_id, mut sender, join_handle) in hop_contexts {
//         sender.close_connection(conn_id).await.ok();
//         join_handles.push(join_handle);
//     }
//     for join_handle in join_handles {
//         join_handle.await.unwrap();
//     }
// }

fn first_socket_addr(url: &Url) -> SocketAddr {
    url.to_socket_addrs().unwrap().next().unwrap()
}

/// writes
#[derive(Debug)]
struct RequestWriter {}

impl GetRequestDataWriter for RequestWriter {
    fn write(&mut self, data: &[u8]) {
        // write to stdout
        std::io::stdout().write_all(data).unwrap();
    }
}

// You need a second main function to use dhat. See
// https://github.com/nnethercote/dhat-rs/issues/23
// fn main() {
//     #[cfg(feature = "dhat-heap")]
//     let _profiler = dhat::Profiler::new_heap();
//     actual_main();
// }

#[tokio::main(flavor = "current_thread")]
async fn main() {
    env_logger::builder()
        .default_format_timestamp_nanos(true)
        .init();

    let args = ClientArgs::parse();
    dbg!(&args);
    // let mut  = args.proxies.clone();
    // let base_hop = hops.first().map(first_socket_addr).unwrap();
    
    //if let ClientCommand::Http3Get { url } = &args.command {
    //    hops.push(url.clone());
    // }

    let mut main_proxy_addr = None;
    let mut proxy_socket = None;

    // create inner things
    if !args.proxies_src.is_empty() && !args.proxies_dst.is_empty() && args.udp_proxy_to.is_some() {
	let mut proxy_sockets = Sockets::new();
	let mut proxy_paths = Vec::new();

	for (i, (proxy_src, proxy_dst)) in args.proxies_src.iter().zip(args.proxies_dst.iter()).enumerate() {
	    let is_initial = if i == 0 {
		main_proxy_addr = Some(*proxy_dst);
		true
	    } else {
		false
	    };

	    // sockets with local address, e.g. 192.168.103.2:0 and 192.168.104.2:0
	    // remote address: 192.168.103.1:10443 and 192.168.104.1:10443
	    proxy_sockets
		.insert(*proxy_src,
			Box::new(create_socket(*proxy_src, *proxy_dst, is_initial).await));

	    // src/dst same as above
	    proxy_paths
		.push(Path {
		    source: *proxy_src,
		    dest: *proxy_dst,
		    active: is_initial,
		    path_id: None,
		    is_layered: false,
		});
	}
	// conn h3
	let (proxy_cid, mut proxy_sender, _proxy_join_handle) =
	    connect_h3(proxy_sockets,
		       proxy_paths,
		       main_proxy_addr.unwrap(),
		       &args, false)
	    .await;
	
	// connect udp
	// connect to 192.168.105.1:10443
	proxy_socket= Some(
	    proxy_sender.connect_udp(
		proxy_cid,
		format!("/.well-known/masque/udp/{}/{}",
			args.udp_proxy_to.unwrap().ip(),
			args.udp_proxy_to.unwrap().port(),),
		masque::tasks::QuicAwareInfo::Proxying(QuicAwareProxyingMode::Disabled))
		.await
		.unwrap());
	proxy_socket.as_mut().unwrap().wait_initialization().await;
    }
    

    let mut sockets = Sockets::new();
    let mut paths = Vec::new();
    let mut main_server_addr = None;

    let mut outer_args = args.clone();
    outer_args.common_args.layered = true;

    // Create middle things
    
    assert_eq!(args.addresses.len(), args.server_addresses.len());
    for (i, (client_address, server_url)) in args.addresses.iter()
	.zip(args.server_addresses.iter())
	.enumerate()
    {
	let server_address = first_socket_addr(server_url);
	let is_initial = if i == 0 {
	    main_server_addr = Some(server_address);
	    true
	} else {
	    false
	};

	sockets.insert(*client_address,
			    Box::new(create_socket(*client_address, server_address, is_initial).await));
	
	paths.push(Path {
	    source: *client_address,
	    dest: server_address,
	    active: is_initial,
	    path_id: None,
	    is_layered: false,
	});
    }

    // add connect-udp socket and path
    match proxy_socket {
	Some(inner_socket) => {
	    let proxy_source = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 17)), 0);
	    info!("Adding inner sockets");
	    sockets.insert(proxy_source,
			   Box::new(inner_socket));

	    paths
		.push(Path {
		    source: proxy_source,
		    dest: args.udp_proxy_to.unwrap(), // address of masque server
		    active: false,
		    path_id: None,
		    is_layered: true,
		});
	}, 
	None => {
	    info!("No inner sockets")
	},
    }
    
    let (conn_id, mut task_sender, _join_handle) =
	connect_h3(sockets, paths, main_server_addr.unwrap(),
		   &outer_args, args.common_args.capsules)
	.await;

    // let base_socket = match args.addresses.is_empty() {
    //     true => create_socket(None, base_hop).await,
    //     false => {
    //         let addr = args.addresses.get(0).unwrap();
    //         create_socket(Some(*addr), base_hop).await
    //     }
    // };

    //let mut hop_contexts = build_proxy_chain(base_sockets, hops, &args, args.common_args.capsules).await;
    //let (conn_id, task_sender, _) = hop_contexts.last_mut().unwrap();

    match &args.command {
        ClientCommand::Http3Get { url } => {
            let authority = url.host_str().unwrap();
            let path = url.path();
            let request_status = task_sender
                .get_request(
                    conn_id.clone(),
                    path.into(),
                    authority.into(),
                    Box::new(RequestWriter {}),
                )
                .await;
            if let Err(e) = request_status {
                error!("request failed: {:?}", e);
            } else {
                info!("request stream response: {:?}", request_status);
            }
        },
        ClientCommand::ConnectUDP { destination } => {
	    info!("Initiating connect udp");
            let mut layered_socket = create_layered_socket(
                *destination,
                &mut task_sender,
                conn_id.clone(),
                masque::tasks::QuicAwareInfo::Proxying(
                    connect_udp::QuicAwareProxyingMode::Disabled,
                ),
            )
            .await;
            let mut line_reader = BufReader::new(tokio::io::stdin()).lines();
            loop {
                let mut line = None;
                tokio::select! {
                    Ok(l) = line_reader.next_line() => {line = l}
                    Ok(_) = layered_socket.readable() => {}
                }
                if let Some(line) = line {
                    let buf = line.into_bytes();
                    layered_socket.try_send(&buf, *destination).unwrap();
                }
                let mut buf = [0; 1500];
                match layered_socket.try_recv(&mut buf) {
                    Ok((size, _)) => {
                        let s = String::from_utf8(buf[..size].to_vec()).unwrap();
                        println!("Received: {}", s);
                    },
                    Err(e) =>
                        if e.kind() != std::io::ErrorKind::WouldBlock {
                            panic!("error: {:?}", e);
                        },
                }
            }
        },
        ClientCommand::ConnectIP {
            detach,
            requested_address,
            ..
        } => {
            task_sender
                .connect_ip(
                    conn_id.clone(),
                    "/.well-known/masque/ip".to_string(),
                    Some(
                        ip_network::IpNetwork::new(
                            *requested_address,
                            match requested_address {
                                std::net::IpAddr::V4(_) => 32,
                                std::net::IpAddr::V6(_) => 128,
                            },
                        )
                        .unwrap(),
                    ),
                )
                .await
                .unwrap();
            info!("Connect IP established. Keeping it open until you type 'q'");
            let mut line_reader = BufReader::new(tokio::io::stdin()).lines();
            if *detach {
                // halt the main thread regularly
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                }
            }
            loop {
                let line = line_reader.next_line().await.unwrap();
                info!("Read line: {:?}", line);
                if let Some(line) = line {
                    if line.contains('q') {
                        info!("Stopping programm");
                        break;
                    }
                }
            }
        },
        ClientCommand::ConnectEthernet {
            detach,
            ..
        } => {
	    info!("Initiating connect ethernet");
            task_sender
                .connect_ethernet(
                    conn_id.clone(),
                    "/.well-known/masque/ethernet".to_string(),
                ).await
                .unwrap();
            info!("Connect Ethernet established. Keeping it open until you type 'q'");
            let mut line_reader = BufReader::new(tokio::io::stdin()).lines();
            if *detach {
                // halt the main thread regularly
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                }
            }
            loop {
                let line = line_reader.next_line().await.unwrap();
                info!("Read line: {:?}", line);
                if let Some(line) = line {
                    if line.contains('q') {
                        info!("Stopping programm");
                        break;
                    }
                }
            }
        },
        ClientCommand::TearDown => {
	    info!("Destroying and tearing down (not yet implemented)");
            //destroy_proxy_chain(hop_contexts).await;
            return;
        },
    }

    // destroy_proxy_chain(hop_contexts).await;
}
