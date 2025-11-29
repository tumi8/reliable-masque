#[macro_use]
extern crate log;

use clap::Parser;
use masque::args::ServerArgs;
use masque::connection::ConnectionManager;
use masque::server::ServerHandler;
use masque::socket::{BaseSocket, Sockets};

#[tokio::main]
async fn main() {
    env_logger::builder()
        .default_format_timestamp_nanos(true)
        .init();

    let args = ServerArgs::parse();

    let mut sockets = Sockets::new();
    for (i, listen_addr) in args.listen.iter().enumerate() {
	let is_initial = if i == 0 { true } else { false };
	sockets
	    .insert(
		*listen_addr,
		Box::new(
		    BaseSocket { is_initial,
				 socket: tokio::net::UdpSocket::bind(listen_addr)
				 .await
				 .expect("Socket address available"),
		    }
		)
	    );
	info!("listening on {:}", listen_addr);
    }
	
    // let saddr = SocketAddr::new(args.listen.ip(), args.listen.port());
    // let socket = BaseSocket {
    // 	is_initial: true,
    // 	socket: tokio::net::UdpSocket::bind(saddr).await.expect("Socket address is available"),
    // };
    // info!("listening on {:}", saddr);
    
    // let mut sockets = Sockets::new();
    // sockets.insert(saddr, Box::new(socket));
    
    let (server_handler, mut _task_sender) = ServerHandler::new(args.ip_addr, args.common_args.capsules);
    let context = ConnectionManager::new(
        sockets,
        Box::new(args.clone()),
        args.common_args.pacing,
	Vec::new(),
        Some(args.into()),
        Box::new(server_handler),
    );

    info!("starting event loop");
    let main_loop = tokio::spawn(context.main_loop());

    main_loop.await.unwrap();
}
