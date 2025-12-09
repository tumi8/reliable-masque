use std::collections::HashMap;
use std::vec::Vec;
use futures::stream::FuturesUnordered;
use std::fmt::Debug;
use std::hash::Hash;
use std::sync::Arc;
use std::net::SocketAddr;
use futures::StreamExt;
use tokio::net::UdpSocket;

use crate::tasks::DatagramPayload;

// TODO: This does not handle different clients connecting to the same remote.

/// handle mapping an arbitrary key to a socket addr. Keep around enough
/// sockets, so each address can be successfully mapped to a socket
#[derive(Debug)]
pub struct UdpForwarder<T: Eq + Hash + Debug + Clone> {
    sockets: Vec<Arc<UdpSocket>>,
    key_to_socket: HashMap<T, (SocketAddr, Arc<UdpSocket>)>,
    socket_to_key: HashMap<SocketAddr, T>,
}

impl<T: Eq + Hash + Debug + Clone> UdpForwarder<T> {
    fn new_socket(addr: SocketAddr) -> UdpSocket {
        let std_sock = std::net::UdpSocket::bind(addr).unwrap();
        std_sock.set_nonblocking(true).unwrap();
        UdpSocket::from_std(std_sock).unwrap()
    }

    // non blocking socket creation
    pub fn new() -> Self {
        Self {
            sockets: Vec::new(),
            key_to_socket: HashMap::new(),
            socket_to_key: HashMap::new(),
        }
    }

    fn forward(&self, buf: &[u8], addr: &SocketAddr, socket: &UdpSocket) -> usize {
	trace!("Forwarding datagram with len {} from {} to {}", buf.len(), socket.local_addr().unwrap(), addr);
        match (* socket).try_send_to(buf, *addr) {
            Ok(size) => size,
            Err(e) =>
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    warn!(
                        "Would block forwarding packet. Dropping silently here."
                    );
                    0
                } else {
                    panic!("error forwarding packet: {}", e);
                },
        }
    }

    fn try_recv_socket<'a>(
        &'a self, socket: &UdpSocket,
    ) -> Option<(&'a T, DatagramPayload)> {
        let mut dgram = DatagramPayload::new(1500);
        let (size, _) = socket.try_recv_from(dgram.as_mut()).ok()?;
        dgram.truncate_payload(size);
        let socket_addr = socket.local_addr().unwrap();
        Some((self.socket_to_key.get(&socket_addr)?, dgram))
    }

    pub fn add_mapping(&mut self, key: T, addr: SocketAddr) {
        let addr4 = "0.0.0.0:0".parse::<SocketAddr>().unwrap();
        let addr6 = "[::]:0".parse::<SocketAddr>().unwrap();

        let socket = match addr {
            SocketAddr::V4(_) => Arc::new(Self::new_socket(addr4)),
            SocketAddr::V6(_) => Arc::new(Self::new_socket(addr6)),
        };
        let socket_addr = socket.local_addr().unwrap();
        self.sockets.push(Arc::clone(&socket));
        self.key_to_socket.insert(key.clone(), (addr, Arc::clone(&socket)));
        self.socket_to_key.insert(socket_addr, key);
    }

    pub fn remove_mapping(&mut self, key: &T) {
        match self.key_to_socket.remove(key) {
            Some((addr, socket_rm)) => {
                self.socket_to_key.remove(&addr);
                self.sockets.retain(|socket| !Arc::ptr_eq(socket, &socket_rm));
            },
            None => error!("Removing unkown mapping for key: {:?}", key),
        }
    }

    pub fn send_from(&self, key: &T, buf: &[u8]) -> usize {
        let (addr, socket) = self.key_to_socket.get(key).unwrap();
        self.forward(buf, addr, socket)
    }

    pub async fn recv_ready(&self) {
	if self.sockets.is_empty() {
	    // never completes
	    futures::future::pending::<()>().await;
	    return;
	} else {
            let mut futures = FuturesUnordered::new();

            for socket_ref in self.sockets.iter() {
		let socket: &UdpSocket = Arc::as_ref(socket_ref);
		futures.push(Box::pin(socket.readable()));
            }

	    trace!("I have {} UDP recv futures", futures.len());

            while let Some(_) = futures.next().await {
		return
            }
	}
    }

    pub fn try_recv_dgram(&self) -> Option<(&T, DatagramPayload)> {
        for socket_ref in self.sockets.iter() {
            let socket: &UdpSocket = Arc::as_ref(socket_ref);
            let result = self.try_recv_socket(socket);
            match result {
                Some(x) => return Some(x),
                None => continue,
            }
        }
        None
    }
}

impl<T: Eq + Hash + Debug + Clone> Default for UdpForwarder<T> {
    fn default() -> Self {
        Self::new()
    }
}
