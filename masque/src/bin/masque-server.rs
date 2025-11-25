#[macro_use]
extern crate log;

use std::net::SocketAddr;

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

    // Create the UDP listening socket, and register it with the event loop.
    let port = args.listen.port();
    let addr = args.listen.ip();
    let saddr = SocketAddr::new(args.listen.ip(), args.listen.port());
    let socket = BaseSocket {
	is_initial: true,
	socket: tokio::net::UdpSocket::bind(saddr).await.expect("Socket address is available"),
    };
    info!("listening on {:}", saddr);
    
    let mut sockets = Sockets::new();
    sockets.insert(saddr, Box::new(socket));
    
    let (server_handler, mut _task_sender) = ServerHandler::new(args.ip_addr, args.common_args.capsules);
    let context = ConnectionManager::new(
        sockets,
        Box::new(args.clone()),
        args.common_args.pacing,
        Some(args.into()),
        Box::new(server_handler),
    );

    info!("starting event loop");
    let main_loop = tokio::spawn(context.main_loop());

    main_loop.await.unwrap();
}
