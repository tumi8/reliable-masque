use std::collections::{HashMap, HashSet};
use std::io;
use std::io::ErrorKind;
use std::io::Result;
use std::net::SocketAddr;

use crate::identifier::ConnectionIdentifier;
use crate::identifier::StreamIdentifier;
use crate::tasks::ClientStreamTask;
use crate::tasks::ClientTask;
use crate::tasks::CommonTask;
use crate::tasks::ReadynessCheckableUnboundedReceiver;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;


/// Describes a set of sockets used within one connection for multipath
pub type Sockets = HashMap<SocketAddr, Box<dyn Socket + Send>>;

#[async_trait]
pub trait Socket {
    fn try_recv(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr)>;
    fn try_send(&mut self, buf: &[u8], addr: SocketAddr) -> Result<usize>;
    fn local_addr(&self) -> Option<SocketAddr>;
    fn pacing(&self) -> bool {
        true
    }
    async fn readable(&mut self) -> Result<()>;
    /// Only used for layered socket at client
    fn add_client_cid(&mut self, _: ConnectionIdentifier) {}
    /// Only used for layered socket at client
    fn add_target_cid(&mut self, _: ConnectionIdentifier) {}

    fn is_initial(&self) -> bool;

    async fn wait_initialization(&mut self);
}

pub enum SocketType {
    Base(BaseSocket),
    Layered(LayeredSocket),
}

impl SocketType {
    pub fn to_dyn(&mut self) -> &mut dyn Socket {
        match self {
            SocketType::Base(s) => s,
            SocketType::Layered(s) => s,
        }
    }
}

pub struct BaseSocket{
    pub is_initial: bool,
    pub socket: UdpSocket,
}

#[async_trait]
impl Socket for BaseSocket {
    fn try_recv(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.socket.try_recv_from(buf)
    }

    fn try_send(&mut self, buf: &[u8], addr: SocketAddr) -> Result<usize> {
        self.socket.try_send_to(buf, addr)
    }

    fn pacing(&self) -> bool {
        match set_txtime_sockopt(&self.socket) {
            Ok(_) => {
                debug!("successfully set SO_TXTIME socket option");
                true
            },
            Err(e) => {
                debug!("setsockopt failed {:?}", e);
                false
            },
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }

    async fn readable(&mut self) -> Result<()> {
        UdpSocket::readable(&mut self.socket).await
    }

    fn is_initial(&self) -> bool {
	self.is_initial
    }

    async fn wait_initialization(&mut self) {
    }
}

/// Socket that abstracts away the underlying connect-udp stream
#[derive(Debug)]
pub struct LayeredSocket {
    quic_aware_proxying: bool,
    client_cids: HashSet<ConnectionIdentifier>,
    target_cids: HashSet<ConnectionIdentifier>,

    sender_channel: UnboundedSender<ClientTask>,
    receiver_channel: ReadynessCheckableUnboundedReceiver<Vec<u8>>,
    stream_id: StreamIdentifier,
    target_addr: Option<SocketAddr>,

    initialization_waiting: Option<oneshot::Receiver<()>>,
    is_initial: bool,
}

impl LayeredSocket {
    pub fn new(
        sender_channel: UnboundedSender<ClientTask>,
        receiver_channel: ReadynessCheckableUnboundedReceiver<Vec<u8>>,
        stream_id: StreamIdentifier, quic_aware_proxying: bool,
        initialization_waiting: oneshot::Receiver<()>,
	is_initial: bool
    ) -> Self {
        let initialization_waiting = Some(initialization_waiting);
        Self {
            quic_aware_proxying,
            client_cids: HashSet::new(),
            target_cids: HashSet::new(),

            sender_channel,
            receiver_channel,
            stream_id,
            target_addr: None,

            initialization_waiting,
	    is_initial,
        }
    }

    fn get_local_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 50000))
    }
}

/// ignores the address, as this is already implicitly handled by the
/// connect-udp channel
#[async_trait]
impl Socket for LayeredSocket {
    fn try_recv(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        match self.receiver_channel.try_recv() {
            Some(dgram) => {
                let dgram_len = dgram.len();
                debug!("received layered datagram of length {}", dgram_len);
                buf[..dgram_len].copy_from_slice(&dgram);
                let recv_addr = self.target_addr.unwrap(); // .unwrap_or_else(|| self.get_local_addr());
                Ok((dgram_len, recv_addr))
            },
            None => Err(ErrorKind::WouldBlock.into()),
        }
    }

    fn try_send(&mut self, buf: &[u8], addr: SocketAddr) -> Result<usize> {
        self.target_addr = Some(addr);
        debug!("sending layered datagram of length {} to {}", buf.len(), addr);
        let (response_sender, _) = tokio::sync::oneshot::channel();
        let task = ClientTask::CommonTask(CommonTask::SendDatagram {
            stream_id: self.stream_id.clone(),
            payload: buf.into(),
            response_sender,
        });
        match self.sender_channel.send(task) {
            Ok(_) => Ok(buf.len()),
            Err(_) => Err(ErrorKind::WouldBlock.into()),
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.get_local_addr())
    }

    async fn readable(&mut self) -> Result<()> {
        self.receiver_channel.ready().await;
        Ok(())
    }

    fn add_client_cid(&mut self, cid: ConnectionIdentifier) {
        if !self.quic_aware_proxying || self.client_cids.contains(&cid) {
            return;
        }
        self.client_cids.insert(cid.clone());
        let (response_sender, _) = tokio::sync::oneshot::channel();
        self.sender_channel
            .send(ClientTask::StreamTask {
                stream_id: self.stream_id.clone(),
                task: ClientStreamTask::RegisterClientCID {
                    response_sender,
                    registered_conn_id: cid,
                },
            })
            .ok();
    }

    fn add_target_cid(&mut self, cid: ConnectionIdentifier) {
        if !self.quic_aware_proxying || self.target_cids.contains(&cid) {
            return;
        }
        self.target_cids.insert(cid.clone());
        let (response_sender, _) = tokio::sync::oneshot::channel();
        self.sender_channel
            .send(ClientTask::StreamTask {
                stream_id: self.stream_id.clone(),
                task: ClientStreamTask::RegisterTargetCID {
                    response_sender,
                    registered_conn_id: cid,
                },
            })
            .ok();
    }
    
    fn is_initial(&self) -> bool {
	self.is_initial
    }

    // TODO: this allows waiting for a finished Connect-UDP setup.
    // Future versions should / could support a connection setup,
    // which allows sending datagrams before the Connect-UDP setup is finished,
    // conforming to the RFC 9298
    async fn wait_initialization(&mut self) {
        if let Some(initialization_waiting) = self.initialization_waiting.take() {
            initialization_waiting.await.ok();
        }
    }
}

/// Set SO_TXTIME socket option.
///
/// This socket option is set to send to kernel the outgoing UDP
/// packet transmission time in the sendmsg syscall.
///
/// Note that this socket option is set only on linux platforms.
#[cfg(target_os = "linux")]
fn set_txtime_sockopt(sock: &tokio::net::UdpSocket) -> io::Result<()> {
    use nix::sys::socket::setsockopt;
    use nix::sys::socket::sockopt::TxTime;
    use std::os::unix::io::AsRawFd;

    let config = nix::libc::sock_txtime {
        clockid: libc::CLOCK_MONOTONIC,
        flags: 0,
    };

    setsockopt(sock.as_raw_fd(), TxTime, &config)?;

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_txtime_sockopt(_: &tokio::net::UdpSocket) -> io::Result<()> {
    use std::io::Error;
    use std::io::ErrorKind;

    Err(Error::new(
        ErrorKind::Other,
        "Not supported on this platform",
    ))
}
