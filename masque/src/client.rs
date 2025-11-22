use std::collections::HashMap;
use std::collections::HashSet;
use std::fmt::Debug;
use std::net::SocketAddr;

use crate::args;
use crate::connection::hdrs_to_strings;
use crate::connection::Http3Connection;
use crate::connection::Http3EventHandler;
use crate::header::get_status_code;
use crate::header::replace_cid;
use crate::identifier::ConnectionIdentifier;
use crate::layered_encryption;
use crate::quic_aware_forwarding::QuicAwareClientMappings;
use crate::session::connect_ip::ConnectIpClientSession;
use crate::session::connect_ethernet::ConnectEthernetClientSession;
use crate::session::connect_udp;
use crate::session::ClientCapsuleSession;
use crate::socket::{Sockets, Socket};
use crate::tasks::ClientTask;
use crate::tasks::ClientTaskSender;
use crate::tasks::CommonTask;
use crate::tasks::DatagramPayload;
use crate::tasks::GetRequestDataWriter;
use crate::tasks::ReadynessCheckableUnboundedReceiver;
use quiche::h3::Header;
use quiche::MAX_CONN_ID_LEN;
use tokio::sync::mpsc::unbounded_channel;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot::Sender;

pub struct SharedContext<'a> {
    pub quic_aware_mappings: &'a mut QuicAwareClientMappings,
    pub sender_copy: &'a UnboundedSender<ClientTask>,
    pub peer: &'a mut Http3Connection,
    pub sockets: &'a mut Sockets,
}

/// Creates a new shared context for the given peer and socket.
/// Can not be a function, as that function would need to take a mutable
/// reference to self, which conflicts with borrowing rules.
macro_rules! shared_context {
    ($self:expr, $peer:expr, $sockets:expr $(, )?) => {
        SharedContext {
            quic_aware_mappings: &mut $self.quic_aware_mappings,
            sender_copy: &$self.sender_copy,
            peer: $peer,
            sockets: $sockets,
        }
    };
}

// trait ResponseHandler: Send + Debug {
//     fn handle(
//         self: Box<Self>, headers: Vec<Header>, stream_open: bool,
//         peer: &mut Http3Connection, stream_id: &u64,
//     );
// }

#[derive(Debug)]
struct PeerContext {
    capsule_sessions: HashMap<u64, Box<dyn ClientCapsuleSession>>,
    get_requests: HashMap<u64, RequestContext>,
}

#[derive(Debug)]
struct RequestContext {
    data_writer: Box<dyn GetRequestDataWriter>,
    response_sender: Sender<u64>,
    start_time: std::time::Instant,
    status_code: Option<u64>,
}

impl RequestContext {
    pub fn new(
        data_writer: Box<dyn GetRequestDataWriter>, response_sender: Sender<u64>,
    ) -> Self {
        Self {
            data_writer,
            response_sender,
            start_time: std::time::Instant::now(),
            status_code: None,
        }
    }
}

impl PeerContext {
    pub fn new() -> Self {
        Self {
            capsule_sessions: HashMap::new(),
            get_requests: HashMap::new(),
        }
    }

    pub fn on_response_headers(
        &mut self, stream_id: &u64, headers: Vec<Header>, has_body: bool,
        shared_context: SharedContext,
    ) {
        if let Some(request_context) = self.get_requests.get_mut(stream_id) {
            request_context.status_code = get_status_code(&headers);
            if !has_body {
                let request_context =
                    self.get_requests.remove(stream_id).unwrap();
                warn!(
                    "Received response without body for stream {}. Status: {:?}",
                    stream_id, request_context.status_code
                );
                request_context
                    .response_sender
                    .send(request_context.status_code.unwrap_or(500))
                    .ok();
            }
            return;
        }
        let capsule_session = self.capsule_sessions.get_mut(stream_id);
        if let Some(session) = capsule_session {
            if let Err(err) =
                session.on_response_headers(headers, has_body, shared_context)
            {
                error!("Error while handling response headers for capsule stream {}: {}", stream_id, err);
            }
        } else {
            warn!(
                "received unexpected response headers on stream {}",
                stream_id
            );
        }
    }

    pub fn on_close(
        &mut self, stream_id: &u64, graceful: bool, context: SharedContext,
    ) {
        if let Some(request_context) = self.get_requests.remove(stream_id) {
            info!(
                "Received response for stream {} in {}s",
                stream_id,
                request_context.start_time.elapsed().as_secs_f32()
            );
            request_context
                .response_sender
                .send(request_context.status_code.unwrap_or(500))
                .ok();
        }
        if let Some(session) = self.capsule_sessions.remove(stream_id) {
            session.on_close(graceful, context);
        }
    }

    pub fn on_stream_data(
        &mut self, stream_id: &u64, mut context: SharedContext,
    ) {
        if let Some(request_context) = self.get_requests.get_mut(stream_id) {
            let mut stream_recv_buffer = [0u8; 65535];
            while let Ok(read) = context.peer.h3_conn.recv_body(
                &mut context.peer.quic_conn,
                *stream_id,
                &mut stream_recv_buffer,
            ) {
                debug!(
                    "got {} bytes of response data on stream {}",
                    read, stream_id
                );
                request_context
                    .data_writer
                    .write(&stream_recv_buffer[..read]);
            }
        } else if let Some(capsule_session) =
            self.capsule_sessions.get_mut(stream_id)
        {
            if let Err(err) = capsule_session.on_stream_data(&mut context) {
                error!("Error while handling stream data on capsule stream. Closing: {}", err);
                self.capsule_sessions
                    .remove(stream_id)
                    .expect("session must exists")
                    .on_close(false, context);
            }
        } else {
            error!("Received unexpected data on stream {}", stream_id);
        }
    }
}

#[derive(Debug)]
pub struct ClientHandler {
    tasks: ReadynessCheckableUnboundedReceiver<ClientTask>,

    quic_aware_mappings: QuicAwareClientMappings,

    /// copy of the sender channel. Can be used to create new channels to the
    /// client handler.
    sender_copy: UnboundedSender<ClientTask>,
    pending_connections:
        Vec<(SocketAddr, Option<String>, Sender<ConnectionIdentifier>)>,

    // For H3
    h3_ready: HashSet<ConnectionIdentifier>,
    h3_waiting: HashMap<ConnectionIdentifier, Sender<()>>,

    peer_contexts: HashMap<ConnectionIdentifier, PeerContext>,

    mtu: Option<i32>,

    use_capsules: bool,
}

#[async_trait]
impl Http3EventHandler for ClientHandler {
    fn handle_http3_event(
        &mut self, peer: &mut Http3Connection, stream_id: &u64,
        http3_event: quiche::h3::Event, sockets: &mut Sockets,
    ) {
        #[allow(unused_mut)]
        let mut context = self.peer_contexts.get_mut(&peer.conn_id);
        match (stream_id, http3_event) {
            (stream_id, quiche::h3::Event::Headers { list, more_frames }) => {
                info!(
                    "got response headers {:?} on stream id {}",
                    hdrs_to_strings(&list),
                    stream_id
                );
                if let Some(context) = context {
                    context.on_response_headers(
                        stream_id,
                        list,
                        more_frames,
                        shared_context!(self, peer, sockets),
                    );
                } else {
                    error!(
                        "received unexpected response on unkown connection {}",
                        stream_id
                    );
                }
            },

            (stream_id, quiche::h3::Event::Data) => {
                let context = match context {
                    Some(context) => context,
                    None => {
                        error!(
                            "received unexpected data on unkown connection {}",
                            stream_id
                        );
                        return;
                    },
                };
                context.on_stream_data(
                    stream_id,
                    shared_context!(self, peer, sockets),
                );
            },

            (stream_id, quiche::h3::Event::Finished) => {
                info!("got finished on stream id {}", stream_id);
                if let Some(context) = context {
                    context.on_close(
                        stream_id,
                        true,
                        shared_context!(self, peer, sockets),
                    );
                } else {
                    error!(
                        "received unexpected finished on unkown connection {}",
                        stream_id
                    );
                }
            },
            (stream_id, quiche::h3::Event::Reset(status_code)) => {
                info!(
                    "got reset on stream id {} with status code {}",
                    stream_id, status_code
                );
                if let Some(context) = context {
                    context.on_close(
                        stream_id,
                        false,
                        shared_context!(self, peer, sockets),
                    );
                } else {
                    error!(
                        "received unexpected finished on unkown connection {}",
                        stream_id
                    );
                }
            },
            (_prioritized_element_id, quiche::h3::Event::PriorityUpdate) => (),

            (_goaway_id, quiche::h3::Event::GoAway) => (),
        }
    }

    fn on_h3_ready(&mut self, conn_id: &ConnectionIdentifier) {
        self.h3_ready.insert(conn_id.clone());
        if let Some(sender) = self.h3_waiting.remove(conn_id) {
            sender.send(()).ok();
        }
        self.peer_contexts
            .insert(conn_id.clone(), PeerContext::new());
    }

    fn handle_h3_dgram(&mut self, flow_id: u64, dgram: &[u8], peer: &mut Http3Connection) {
	self.handle_datagram(flow_id, dgram, peer);
    }

    // for quic-aware: use this and add socket to handle tasks
    fn on_unknown_cid_short_header(
        &mut self, conn_id: &ConnectionIdentifier, _from: SocketAddr,
        buf: &mut [u8],
    ) {
        if let Some((stream_id, client_id, key)) =
            self.quic_aware_mappings.base().get_actual_id(conn_id)
        {
            replace_cid(buf, client_id, MAX_CONN_ID_LEN);
            if let Some(key) = key {
                trace!("Received packet for stream {:?} with a layered encryption key. Decrypting and forwarding it.", &stream_id);
                layered_encryption::decrypt_packet(key, buf, MAX_CONN_ID_LEN);
            }
            let mut dgram: DatagramPayload = buf.as_ref().into();
            dgram.prepend_context_id(0);
            self.peer_contexts
                .get_mut(stream_id.get_conn_id())
                .expect("stream id of datagram sender should exist, if it is contained in the mappings")
                .capsule_sessions
                .get_mut(&stream_id.get_stream_id())
                .expect("stream id of datagram sender should exist, if it is contained in the mappings")
                .on_datagram(dgram.as_ref())
                .ok();
        } else {
            warn!("unknown cid in short header: {:?}", conn_id.as_ref());
        }
    }

    async fn task_ready(&mut self) {
        self.tasks.ready().await
    }

    fn handle_tasks(
        &mut self, peers: &mut HashMap<ConnectionIdentifier, Http3Connection>,
        sockets: &mut Sockets,
    ) {
        while let Some(task) = self.tasks.try_recv() {
            self.perform_task(task, peers, sockets);
        }
    }

    fn on_close(&mut self, peer: &mut Http3Connection, sockets: &mut Sockets) {
        let conn_id = &peer.conn_id;
        self.h3_ready.remove(conn_id);
        self.h3_waiting.remove(conn_id);
        let peer_context = self.peer_contexts.remove(conn_id);
        if let Some(peer_context) = peer_context {
            for (_, session) in peer_context.capsule_sessions {
                session.on_close(false, shared_context!(self, peer, sockets));
            }
        }
    }

    fn get_connection_tasks(
        &mut self,
    ) -> Vec<(SocketAddr, Option<String>, Sender<ConnectionIdentifier>)> {
        self.pending_connections.drain(0..).collect()
    }
}

impl ClientHandler {
    pub fn new(args: &args::ClientArgs, use_capsules: bool) -> (ClientHandler, ClientTaskSender) {
	let mtu = match args.command {
	    args::ClientCommand::ConnectIP{mtu, ..} => Some(mtu),
	    args::ClientCommand::ConnectEthernet{mtu, ..} => Some(mtu),
	    _ => None
	};
        let mut quic_aware_mappings = QuicAwareClientMappings::default();
        if let Some(file_path) = std::env::var_os("QUICAWAREMAPPINGSFILE") {
            quic_aware_mappings.log_file(file_path.to_str().unwrap().to_string());
        }

        let (sender, tasks) = unbounded_channel::<ClientTask>();
        (
            ClientHandler {
                tasks: tasks.into(),
                quic_aware_mappings,

                sender_copy: sender.clone(),
                pending_connections: Vec::new(),
                h3_ready: HashSet::new(),
                h3_waiting: HashMap::new(),

                peer_contexts: HashMap::new(),
                mtu,
		use_capsules,
            },
            ClientTaskSender::new(sender),
        )
    }

    fn handle_datagram(
        &mut self, flow_id: u64, dgram: &[u8], peer: &Http3Connection,
    ) {
        let stream_id = flow_id * 4;
        let context = match self.peer_contexts.get_mut(&peer.conn_id) {
            None => {
                warn!(
                    "Received datagram for unknown connection id {:?}",
                    peer.conn_id
                );
                return;
            },
            Some(context) => context,
        };
        let session = match context.capsule_sessions.get_mut(&stream_id) {
            None => {
                warn!("Received datagram for unknown stream id {:?}", stream_id);
                return;
            },
            Some(session) => session,
        };
        match session.on_datagram(dgram) {
            Ok(()) => (),
            Err(e) => {
                error!("Error handling datagram: {:?}", e);
            },
        }
    }

    fn perform_task(
        &mut self, task: ClientTask,
        peers: &mut HashMap<ConnectionIdentifier, Http3Connection>,
        sockets: &mut Sockets,
    ) {
        match task {
            ClientTask::CommonTask(CommonTask::Close {
                response_sender,
                conn_id,
            }) => {
                let mut peer =
                    peers.remove(&conn_id).expect("Connection should exist");
                if !peer.quic_conn.is_closed() {
                    peer.quic_conn.close(true, 0x0, b"done").unwrap();
                }
                response_sender.send(()).ok();
            },
            ClientTask::CommonTask(CommonTask::SendDatagram {
                response_sender,
                stream_id,
                payload,
            }) =>
                if let Some(peer) = peers.get_mut(stream_id.get_conn_id()) {
                    let res = self
                        .peer_contexts
                        .get_mut(stream_id.get_conn_id())
                        .unwrap()
                        .capsule_sessions
                        .get_mut(&stream_id.get_stream_id())
                        .unwrap()
                        .on_send_datagram(
                            payload,
                            shared_context!(self, peer, sockets),
                        );
                    response_sender.send(res).ok();
                } else {
                    response_sender
                        .send(Err(
                            crate::session::SessionError::InvalidStreamIdentifier,
                        ))
                        .ok();
                },
            ClientTask::Connect {
                response_sender,
                peer_addr,
                domain,
            } => {
                self.pending_connections.push((
                    peer_addr,
                    domain,
                    response_sender,
                ));
            },
            ClientTask::Request {
                response_sender,
                conn_id,
                headers,
            } => {
                let peer = peers
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                response_sender.send(
                        peer.h3_conn
                                .send_request(&mut peer.quic_conn, &headers, false)
                                .expect("Should be able to send http request in this state.")
                    ).ok();
            },
            ClientTask::GetRequest {
                response_sender,
                conn_id,
                path,
                authority,
                data_writer,
            } => {
                let context = match self.peer_contexts.get_mut(&conn_id) {
                    Some(c) => c,
                    None => {
                        warn!("No context for conn_id {:?}", conn_id);
                        response_sender.send(500).ok();
                        return;
                    },
                };
                let headers = vec![
                    quiche::h3::Header::new(b":method", b"GET"),
                    quiche::h3::Header::new(b":scheme", b"https"),
                    quiche::h3::Header::new(b":authority", authority.as_bytes()),
                    quiche::h3::Header::new(b":path", path.as_bytes()),
                ];
                let peer = peers
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                let stream_id = peer
                    .h3_conn
                    .send_request(&mut peer.quic_conn, &headers, false)
                    .expect("Should be able to send http request in this state.");
                context.get_requests.insert(
                    stream_id,
                    RequestContext::new(data_writer, response_sender),
                );
            },
            ClientTask::H3Ready {
                response_sender,
                conn_id,
            } =>
                if self.h3_ready.contains(&conn_id) {
                    response_sender.send(()).ok();
                } else {
                    self.h3_waiting.insert(conn_id, response_sender);
                },
            // TODO: where do I add authority in the next two?
            ClientTask::ConnectUDP {
                response_sender,
                conn_id,
                path,
                quic_aware_info,
            } => {
                let peer = peers
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                let peer_context = self
                    .peer_contexts
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                let connect_udp_session =
                    connect_udp::ConnectUdpClientSession::new(
                        response_sender,
                        path,
                        quic_aware_info,
                        shared_context!(self, peer, sockets),
                    )
                    .unwrap();
                peer_context.capsule_sessions.insert(
                    connect_udp_session.get_stream_id(),
                    Box::new(connect_udp_session),
                );
            },
            ClientTask::ConnectIP {
                response_sender,
                conn_id,
                path,
                preferred_address_range: preferred_address,
            } => {
                let peer = peers
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                let peer_context = self
                    .peer_contexts
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                let connect_ip_session = ConnectIpClientSession::new(
                    response_sender,
                    path,
                    preferred_address,
                    shared_context!(self, peer, sockets),
                    self.mtu,
		    self.use_capsules,
                )
                .unwrap();
                peer_context.capsule_sessions.insert(
                    connect_ip_session.get_stream_id(),
                    Box::new(connect_ip_session),
                );
            },
	    ClientTask::ConnectEthernet {
                response_sender,
                conn_id,
                path,
            } => {
                let peer = peers
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                let peer_context = self
                    .peer_contexts
                    .get_mut(&conn_id)
                    .expect("Conn Id should be available");
                let connect_ethernet_session = ConnectEthernetClientSession::new(
                    response_sender,
                    path,
                    shared_context!(self, peer, sockets),
                    self.mtu,
		    self.use_capsules,
                )
                    .unwrap();
                // create new TAP interface somewhere here, after connection and new stream is created
                debug!("Add ConnectEthernetServerSession - now it would be time to create TAP");
                peer_context.capsule_sessions.insert(
                    connect_ethernet_session.get_stream_id(),
                    Box::new(connect_ethernet_session),
                );
            }
            ClientTask::StreamTask { stream_id, task } => {
                self.peer_contexts
                    .get_mut(stream_id.get_conn_id())
                    .unwrap()
                    .capsule_sessions
                    .get_mut(&stream_id.get_stream_id())
                    .unwrap()
                    .handle_task(
                        task,
                        shared_context!(
                            self,
                            peers.get_mut(stream_id.get_conn_id()).unwrap(),
                            sockets,
                        ),
                    );
            },
        }
    }
}
