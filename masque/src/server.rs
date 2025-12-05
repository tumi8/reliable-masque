use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;

use crate::connection::hdrs_to_strings;
use crate::connection::Http3Connection;
use crate::connection::Http3EventHandler;
use crate::connection::PartialResponse;
use crate::header::has_capsule_protocol;
use crate::header::has_layered_quic_aware_proxying;
use crate::header::has_quic_aware_proxying;
use crate::header::positive_capsule_response;
use crate::header::replace_cid;
use crate::header::RequestPseudoHeaders;
use crate::identifier::ConnectionIdentifier;
use crate::identifier::StreamIdentifier;
use crate::ip_forwarder::IpProxy;
use crate::layered_encryption;
use crate::quic_aware_forwarding::QuicAwareConnIDMappings;
use crate::session::connect_ip::ConnectIpServerSession;
use crate::session::connect_udp;
use crate::session::connect_udp::ConnectUdpServerSession;
use crate::session::connect_ethernet::ConnectEthernetServerSession;
use crate::session::ServerCapsuleSession;
use crate::socket::{Sockets};
use crate::tasks::CommonTask;
use crate::tasks::ReadynessCheckableUnboundedReceiver;
use crate::tasks::ServerTask;
use crate::tasks::ServerTaskSender;
use crate::udp_forwarder::UdpForwarder;
use quiche::h3::Header;
use quiche::MAX_CONN_ID_LEN;
use tokio::select;
use tokio::sync::mpsc::unbounded_channel;
use tokio::sync::mpsc::UnboundedSender;
use url::Url;

pub struct SharedContext<'a> {
    pub udp_forwarder: &'a mut UdpForwarder<StreamIdentifier>,
    pub quic_aware_mappings: &'a mut QuicAwareConnIDMappings,
    pub ip_forwarder: &'a mut IpProxy,

    pub sender_copy: &'a mut UnboundedSender<ServerTask>,

    pub peer: &'a mut Http3Connection,
}

macro_rules! shared_context {
    ($self:ident, $peer:expr $(, )?) => {
        SharedContext {
            udp_forwarder: &mut $self.udp_forwarder,
            quic_aware_mappings: &mut $self.quic_aware_mappings,
            ip_forwarder: &mut $self.ip_forwarder,
            sender_copy: &mut $self.sender_copy,
            peer: $peer,
        }
    };
}

#[derive(Debug)]
struct PeerContext {
    capsule_sessions: HashMap<u64, Box<dyn ServerCapsuleSession>>,
}

impl PeerContext {
    fn on_stream_data(&mut self, stream_id: &u64, mut context: SharedContext) {
        if let Some(capsule_session) = self.capsule_sessions.get_mut(stream_id) {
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

    fn on_close(
        &mut self, stream_id: &u64, graceful: bool, context: SharedContext,
    ) {
        if let Some(capsule_session) = self.capsule_sessions.remove(stream_id) {
            info!(
                "stream with id {} was closed {}",
                stream_id,
                if graceful {
                    "gracefully"
                } else {
                    "abruptly via reset"
                }
            );
            capsule_session.on_close(graceful, context);
        } else {
            error!("Received unexpected close on stream {}", stream_id);
        }
    }
}

#[derive(Debug)]
pub struct ServerHandler {
    tasks: ReadynessCheckableUnboundedReceiver<ServerTask>,
    sender_copy: UnboundedSender<ServerTask>,
    peer_contexts: HashMap<ConnectionIdentifier, PeerContext>,

    udp_forwarder: UdpForwarder<StreamIdentifier>,
    quic_aware_mappings: QuicAwareConnIDMappings,
    ip_forwarder: IpProxy,

    use_capsules: bool,
}

#[async_trait]
impl Http3EventHandler for ServerHandler {
    fn handle_http3_event(
        &mut self, peer: &mut Http3Connection, stream_id: &u64,
        http3_event: quiche::h3::Event, _server_sockets: &mut Sockets,
    ) {
        let context = match self.peer_contexts.get_mut(&peer.conn_id) {
            Some(context) => context,
            None => {
                error!(
                    "received event on unkown connection {}: {:?}",
                    peer.conn_id, http3_event
                );
                return;
            },
        };
        match (stream_id, http3_event) {
            (stream_id, quiche::h3::Event::Headers { list, .. }) => {
                self.handle_request(peer, *stream_id, list);
            },

            (stream_id, quiche::h3::Event::Data) => {
                info!(
                    "{} got data on stream id {}",
                    peer.quic_conn.trace_id(),
                    stream_id
                );
                context.on_stream_data(stream_id, shared_context!(self, peer));
            },

            (stream_id, quiche::h3::Event::Finished) => {
                context.on_close(stream_id, true, shared_context!(self, peer));
            },

            (stream_id, quiche::h3::Event::Reset { .. }) => {
                context.on_close(stream_id, false, shared_context!(self, peer));
            },

            (_prioritized_element_id, quiche::h3::Event::PriorityUpdate) => (),

            (_goaway_id, quiche::h3::Event::GoAway) => (),
        }
    }

    async fn task_ready(&mut self) {
        select! {
            _  = self.tasks.ready() => {
		trace!("Tasks ready");
	    }
            _ = self.udp_forwarder.recv_ready() => {
		trace!("UDP forwarder ready");
	    }
        }
    }

    fn on_h3_ready(&mut self, conn_id: &ConnectionIdentifier) {
        self.peer_contexts.insert(conn_id.clone(), PeerContext {
            capsule_sessions: HashMap::new(),
        });
    }

    fn handle_h3_dgram(&mut self, flow_id: u64, dgram: &[u8], peer: &mut Http3Connection) {
	self.handle_datagram(flow_id, dgram, peer);
    }

    fn handle_tasks(
        &mut self, peers: &mut HashMap<ConnectionIdentifier, Http3Connection>,
        server_sockets: &mut Sockets,
    ) {
        while let Some((stream_id, dgram)) = self.udp_forwarder.try_recv_dgram() {
            let stream_id = stream_id.clone();
            match self
                .peer_contexts
                .get_mut(stream_id.get_conn_id())
                .unwrap()
                .capsule_sessions
                .get_mut(&stream_id.get_stream_id())
                .unwrap()
                .on_send_datagram(
                    dgram,
                    shared_context!(
                        self,
                        peers.get_mut(stream_id.get_conn_id()).unwrap()
                    ),
                    server_sockets,
                ) {
                Ok(()) => (),
                Err(e) => {
                    error!("Error while sending datagram: {:?}", e);
                },
            }
        }
        while let Some(task) = self.tasks.try_recv() {
            self.perform_task(task, peers, server_sockets);
        }
    }

    fn on_unknown_cid_short_header(
        &mut self, conn_id: &ConnectionIdentifier, _from: SocketAddr,
        buf: &mut [u8],
    ) {
        // TODO: here, the socket addr `from` should be validated to limit
        // spoofing attacks. This requires tracking the socket addresses
        // in the QUIC aware mappings
        match self.quic_aware_mappings.get_actual_id(conn_id) {
            Some((stream_id, new_conn_id, key)) => {
                replace_cid(buf, new_conn_id, MAX_CONN_ID_LEN);
                if let Some(key) = key {
                    trace!("Received packet for stream {:?} with a layered encryption key. Decrypting and forwarding it.", &stream_id);
                    layered_encryption::decrypt_packet(key, buf, MAX_CONN_ID_LEN);
                }
                debug!("Forwarding QUIC aware datagram to server!\nocid: {:?}, ncid: {:?}", conn_id, new_conn_id);
                self.udp_forwarder.send_from(stream_id, buf);
            },
            None => {
                error!("Unknown connection id: {:?}", conn_id);
            },
        }
    }

    fn on_close(&mut self, peer: &mut Http3Connection, _: &mut Sockets) {
        let conn_id = &peer.conn_id;
        let peer_context = self.peer_contexts.remove(conn_id);
        if let Some(peer_context) = peer_context {
            for (_, session) in peer_context.capsule_sessions {
                session.on_close(false, shared_context!(self, peer));
            }
        }
    }
}

impl ServerHandler {
    pub fn new(ip_addr: Ipv4Addr, use_capsules: bool) -> (ServerHandler, ServerTaskSender) {
        let mut ip_forwarder = IpProxy::default();
        let (sender, tasks) = unbounded_channel::<ServerTask>();
        if let Err(e) = ip_forwarder.create_tun_device(
            ip_addr.into(),
            true,
            ServerTaskSender::new(sender.clone()),
        ) {
            error!("Failed to create tun device: {}", e);
        };
        (
            ServerHandler {
                tasks: tasks.into(),
                peer_contexts: Default::default(),
                sender_copy: sender.clone(),

                udp_forwarder: UdpForwarder::new(),
                quic_aware_mappings: Default::default(),
                ip_forwarder,

		use_capsules
            },
            ServerTaskSender::new(sender),
        )
    }

    fn perform_task(
        &mut self,
        task: ServerTask,
        peers: &mut HashMap<ConnectionIdentifier, Http3Connection>,
        // technically, socket is not needed for any of this. But I need it as
        // part of the function signature
        sockets: &mut Sockets,
    ) {
        match task {
            ServerTask::CommonTask(CommonTask::Close {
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
            ServerTask::CommonTask(CommonTask::SendDatagram {
                response_sender,
                stream_id,
                payload,
            }) => {
                let res = self
                    .peer_contexts
                    .get_mut(stream_id.get_conn_id())
                    .unwrap()
                    .capsule_sessions
                    .get_mut(&stream_id.get_stream_id())
                    .unwrap()
                    .on_send_datagram(
                        payload,
                        shared_context!(
                            self,
                            peers.get_mut(stream_id.get_conn_id()).unwrap(),
                        ),
                        sockets,
                    );
                response_sender.send(res).ok();
            },
        }
    }

    fn handle_datagram(
        &mut self, stream_id: u64, buf: &[u8], peer: &mut Http3Connection,
    ) {
        let context = match self.peer_contexts.get_mut(&peer.conn_id) {
            Some(context) => context,
            None => {
                error!(
                    "Got datagram on unknown connection id: {:?}",
                    peer.conn_id
                );
                return;
            },
        };
        if let Some(session) = context.capsule_sessions.get_mut(&stream_id) {
            match session.on_datagram(buf, &shared_context!(self, peer)) {
                Ok(_) => (),
                Err(err) => {
                    error!("Error while handling datagram: {:?}", err);
                },
            }
        } else {
            error!("Got datagram on unknown stream id: {:?}", stream_id);
        }
    }

    fn handle_request(
        &mut self, client: &mut Http3Connection, stream_id: u64,
        headers: Vec<quiche::h3::Header>,
    ) {
        info!(
            "{} got request {:?} on stream id {}",
            client.quic_conn.trace_id(),
            hdrs_to_strings(&headers),
            stream_id
        );

        let capsule_protocol = has_capsule_protocol(&headers);
        let pseudo_headers: RequestPseudoHeaders = (&headers).into();
        let quic_aware_proxying = match (
            has_quic_aware_proxying(&headers),
            has_layered_quic_aware_proxying(&headers),
        ) {
            (true, true) => connect_udp::QuicAwareProxyingMode::Layered,
            (true, false) => connect_udp::QuicAwareProxyingMode::Normal,
            _ => connect_udp::QuicAwareProxyingMode::Disabled,
        };

        if capsule_protocol {
            info!("received request with capsule protocol intention");
            if self
                .setup_connect_udp(
                    &pseudo_headers,
                    quic_aware_proxying,
                    stream_id,
                    client,
                )
                .is_some()
            {
		info!("initiated connect udp");
                return;
            }
            if self
                .setup_connect_ip(&pseudo_headers, stream_id, client, self.use_capsules)
                .is_some()
            {
		info!("initiated connect ip");
                return;
            }
	    if self
		.setup_connect_ethernet(&pseudo_headers, stream_id, client, self.use_capsules)
		.is_some()
	    {
		info!("initiated connect ethernet");
		return;
	    }
        }
        let conn = &mut client.quic_conn;
        let http3_conn = &mut client.h3_conn;
        let response = vec![Header::new(b":status", b"500")];
        http3_conn
            .send_response(conn, stream_id, &response, true)
            .unwrap();
    }

    fn confirm_capsule_request(
        stream_id: u64, response_headers: Vec<Header>,
        client: &mut Http3Connection,
    ) {
        let h3_conn = &mut client.h3_conn;
        let conn = &mut client.quic_conn;
        match h3_conn.send_response(conn, stream_id, &response_headers, false) {
            Ok(v) => v,

            Err(quiche::h3::Error::StreamBlocked) => {
                let response = PartialResponse {
                    headers: Some(response_headers),
                    body: VecDeque::new(),
                    written: 0,
		    fin: false,
                };

                client.partial_responses.insert(stream_id, response);
            },

            Err(e) => {
                error!("{} stream send failed {:?}", conn.trace_id(), e);
            },
        }
    }

    fn setup_connect_udp(
        &mut self, pseudo_headers: &RequestPseudoHeaders,
        quic_aware_proxying: connect_udp::QuicAwareProxyingMode, stream_id: u64,
        client: &mut Http3Connection,
    ) -> Option<()> {
        let socket_addr = Self::find_connect_udp_target(pseudo_headers)?;
	trace!("Found connect-udp target {}", socket_addr);
        let mut response_headers = positive_capsule_response();
        if !matches!(
            quic_aware_proxying,
            connect_udp::QuicAwareProxyingMode::Disabled
        ) {
            response_headers.push(Header::new(b"quic-aware-proxying", b"?1"));
            if matches!(
                quic_aware_proxying,
                connect_udp::QuicAwareProxyingMode::Layered
            ) {
                response_headers
                    .push(Header::new(b"layered-quic-aware-proxying", b"?1"));
            }
        }
        Self::confirm_capsule_request(stream_id, response_headers, client);
        let context = self.peer_contexts.get_mut(&client.conn_id)?;
	trace!("Found peer context for connect-udp");
        context.capsule_sessions.insert(
            stream_id,
            Box::new(ConnectUdpServerSession::new(
                stream_id,
                quic_aware_proxying,
            )),
        );
        let stream_id = StreamIdentifier::new(client.conn_id.clone(), stream_id);
        self.udp_forwarder
            .add_mapping(stream_id.clone(), socket_addr);
        info!(
            "Connect-UDP stream with stream id {} added.",
            stream_id.get_stream_id()
        );
        Some(())
    }

    fn setup_connect_ip(
        &mut self, pseudo_headers: &RequestPseudoHeaders, stream_id: u64,
        client: &mut Http3Connection, use_capsules: bool,
    ) -> Option<()> {
        if !(pseudo_headers.is_method("CONNECT") &&
            pseudo_headers.is_protocol("connect-ip"))
        {
            return None;
        }
        let url = format!(
            "{}://{}{}",
            pseudo_headers.scheme.as_ref()?,
            pseudo_headers.authority.as_ref()?,
            pseudo_headers.path.as_ref()?
        );
        let url = Url::parse(&url).unwrap();
        let mut segments = url.path_segments()?;
        if [segments.next()?, segments.next()?, segments.next()?] !=
            [".well-known", "masque", "ip"]
        {
            return None;
        }
        Self::confirm_capsule_request(
            stream_id,
            positive_capsule_response(),
            client,
        );
        let context = self.peer_contexts.get_mut(&client.conn_id)?;
        context.capsule_sessions.insert(
            stream_id,
            Box::new(ConnectIpServerSession::new(
                stream_id,
                shared_context!(self, client),
		use_capsules,
            )),
        );
        // TODO: add setting up here
        Some(())
    }

    fn setup_connect_ethernet(&mut self, pseudo_headers: &RequestPseudoHeaders, stream_id: u64,
                              client: &mut Http3Connection, use_capsules: bool,
    ) -> Option<()> {
        dbg!("setup_connect_ethernet");

        // check headers
        if !(pseudo_headers.is_method("CONNECT") &&
            pseudo_headers.is_protocol("connect-ethernet"))
        {
            dbg!(format!("setup_connect_ethernet: pseudo header does not fit connect-ethernet. was: {:?}",
                         pseudo_headers));
            return None;
        }

        // check validity of given URL

        /*
        https://example.org/.well-known/masque/ethernet/
        https://proxy.example.org:4443/masque/ethernet/
        https://proxy.example.org:4443/masque/ethernet/
        https://masque.example.org/?user=bob
        */
        let url = format!(
            "{}://{}{}",
            pseudo_headers.scheme.as_ref()?,
            pseudo_headers.authority.as_ref()?,
            pseudo_headers.path.as_ref()?
        );
        let _url = Url::parse(&url).unwrap(); // check if URL is valid

        Self::confirm_capsule_request(
            stream_id,
            positive_capsule_response(),
            client,
        );

        let context = self.peer_contexts.get_mut(&client.conn_id)?;
        debug!("Add ConnectEthernetServerSession ({})", context.capsule_sessions.len());
        context.capsule_sessions.insert(
            stream_id,
            Box::new(ConnectEthernetServerSession::new(
                stream_id,
                shared_context!(self, client),
		use_capsules,
            )),
        );

        // debug!("Add ConnectEthernetServerSession - now it would be time to create TAP");
        // let mut ip_forwarder = IpProxy::default();
        // if let Err(e) = ip_forwarder.create_tap_device(
        //     // ip_addr.into(),
        //     true,
        //     ServerTaskSender::new(sender.clone()),
        // ) {
        //     error!("Failed to create tap device: {}", e);
        // };


        Some(())
    }

    fn find_connect_udp_target(
        pseudo_headers: &RequestPseudoHeaders,
    ) -> Option<SocketAddr> {
        if !(pseudo_headers.is_method("CONNECT") &&
            pseudo_headers.is_protocol("connect-udp"))
        {
	    info!("no connect but connect-udp provided, ignoring");
            return None;
        }
        let url = format!(
            "{}://{}{}",
            pseudo_headers.scheme.as_ref()?,
            pseudo_headers.authority.as_ref()?,
            pseudo_headers.path.as_ref()?
        );
        let url = Url::parse(&url).unwrap();
	trace!("url is {}", {url.clone()});
        let mut segments = url.path_segments()?;
        if [segments.next()?, segments.next()?, segments.next()?] !=
            [".well-known", "masque", "udp"]
        {
	    info!("Segments do not match for connect-udp");
            return None;
        }
        // segments
        //     .array_chunks()
        //     .eq([".well-known", "masque", "udp"])
        //     .then_some(())?;

        // TODO: for now I do not accept DNS names to avoid delay for DNS lookup
        // and don't want to restructure the code.
        // For a correct implementation, this function should be async and
        // performed as task.
        let target_host = segments.next()?.parse::<IpAddr>().ok()?;
        let target_port = segments.next()?.parse::<u16>().ok()?;
        Some(SocketAddr::new(target_host, target_port))
    }
}

#[test]
fn test_setup_connect_udp() {
    let pseudo_headers = RequestPseudoHeaders {
        method: Some("CONNECT".to_string()),
        protocol: Some("connect-udp".to_string()),
        path: Some("/.well-known/masque/udp/127.0.0.1/1234".to_string()),
        scheme: Some("https".to_string()),
        authority: Some("127.0.0.1".to_string()),
    };
    let res = ServerHandler::find_connect_udp_target(&pseudo_headers);
    assert_eq!(
        res,
        Some(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            1234
        ))
    );
}
