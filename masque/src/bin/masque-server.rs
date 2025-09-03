#[macro_use]
extern crate log;

use std::net::SocketAddr;

use clap::Parser;
use masque::args::ServerArgs;
use masque::connection::ConnectionManager;
use masque::server::ServerHandler;

#[tokio::main]
async fn main() {
    env_logger::builder()
        .default_format_timestamp_nanos(true)
        .init();

    let args = ServerArgs::parse();

    // Create the UDP listening socket, and register it with the event loop.
    let mut port = args.listen.port();
    let addr = args.listen.ip();
    let socket = loop {
        let saddr = SocketAddr::new(addr, port);
        if let Ok(s) = tokio::net::UdpSocket::bind(saddr).await {
            break s;
        }
        warn!("bind failed, trying port {}", port);
        port += 1;
    };
    info!("listening on {:}", socket.local_addr().unwrap());

    let (server_handler, mut _task_sender) = ServerHandler::new(args.ip_addr, args.common_args.capsules);
    let context = ConnectionManager::new(
        socket,
        Box::new(args.clone()),
        args.common_args.pacing,
        Some(args.into()),
        Box::new(server_handler),
	Vec::new(),
    );

    info!("starting event loop");
    let main_loop = tokio::spawn(context.main_loop());

    main_loop.await.unwrap();
}
