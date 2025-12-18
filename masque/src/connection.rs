use futures::stream::FuturesUnordered;
use futures::StreamExt;
use std::net::SocketAddr;

use std::time::Duration;
use tokio::sync::oneshot::Sender;
use tokio::time;

use quiche::h3::NameValue;
use quiche::h3::Priority;
use quiche::h3::PriorityValues;
use quiche::fec::ReliabilityLevel;

use quiche::{PathId, ConnectionId};
use ring::rand::*;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;

use crate::args;
use crate::args::HttpQuicConfigProvider;
use crate::args::MAX_DATAGRAM_SIZE;
use crate::identifier::ConnectionIdentifier;
use crate::identifier::StreamIdentifier;
use crate::socket::{Sockets, Socket};
use crate::tasks::DatagramPayload;

// const MAX_DATAGRAM_SIZE: usize = 1400;

/// First established Connection ID used as key.
// pub type ConnId = Vec<u8>;

#[async_trait]
pub trait Http3EventHandler: Send {
    fn handle_http3_event(
        &mut self, peer: &mut Http3Connection, stream_id: &u64,
        http3_event: quiche::h3::Event, sockets: &mut Sockets,
    );
    fn on_h3_ready(&mut self, _: &ConnectionIdentifier) {}

    fn handle_h3_dgram(
        &mut self, flow_id: u64, dgram: &[u8], peer: &mut Http3Connection,
    );

    async fn task_ready(&mut self);
    fn handle_tasks(
        &mut self, peers: &mut HashMap<ConnectionIdentifier, Http3Connection>,
        sockets: &mut Sockets,
    );
    // for quic-aware: use this and add socket to handle tasks
    fn on_unknown_cid_short_header(
        &mut self, _: &ConnectionIdentifier, _: SocketAddr, _: &mut [u8],
    ) {
        warn!("unkown cid in short header");
    }

    fn on_close(&mut self, peer: &mut Http3Connection, sockets: &mut Sockets);

    // not that pretty. But ok for now
    /// get connection task in case of client
    fn get_connection_tasks(
        &mut self,
    ) -> Vec<(SocketAddr, Option<String>, Sender<ConnectionIdentifier>)> {
        vec![]
    }
}

pub struct ServerFields {
    no_retry: bool,
}

// pub struct ClientFields {
//     initial_socket_addr: SocketAddr,
// }

impl From<args::ServerArgs> for ServerFields {
    fn from(args: args::ServerArgs) -> Self {
        ServerFields {
            no_retry: args.no_retry,
        }
    }
}

// pub struct MultipathData {
//     // multipath_sockets: RefCell<Vec<Arc<tokio::net::UdpSocket>>>,
//     multipath_sockets: Vec<tokio::net::UdpSocket>,
//     multipath_seen_cids: HashSet<ConnectionIdentifier>,
// }

#[derive(Debug)]
pub struct Path {
    pub source: SocketAddr,
    pub dest: SocketAddr,
    pub active: bool,
    pub path_id: Option<u64>,
    pub is_layered: bool,
}

pub struct ConnectionManager {
    server: Option<ServerFields>,
    // client: Option<ClientFields>,
    sockets: Sockets,
    paths: Vec<Path>,
    // multipath_data: Arc<Mutex<MultipathData>>,
    // multipath_data: MultipathData,

    quic_config: quiche::Config,
    h3_config: quiche::h3::Config,

    conn_id_seed: ring::hmac::Key,
    seen_cids: HashSet<ConnectionIdentifier>,

    event_handler: Box<dyn Http3EventHandler>,

    keylog: Option<std::fs::File>,

    pub quic_peers: HashMap<ConnectionIdentifier, quiche::Connection>,
    pub h3_peers: HashMap<ConnectionIdentifier, Http3Connection>,
}

impl ConnectionManager {
    pub fn new(
        sockets: Sockets, config: Box<dyn HttpQuicConfigProvider>, _pacing: bool,
	paths: Vec<Path>,
        server: Option<ServerFields>,
	// client: Option<ClientFields>,
	event_handler: Box<dyn Http3EventHandler>,
    ) -> Self {
	info!("Starting new connection with paths {:?}", paths);
        let mut quic_config = config.get_quic_config();
        let h3_config = config.get_h3_config();
        // if pacing {
        //     socket.pacing();
        // }
        let rng = SystemRandom::new();
        let conn_id_seed =
            ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).unwrap();
        let mut keylog = None;
        if let Some(keylog_path) = std::env::var_os("SSLKEYLOGFILE") {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(keylog_path)
                .unwrap();

            keylog = Some(file);

            quic_config.log_keys();
        }
        for (_addr, socket) in sockets.iter() {
            info!(
                "Socket listening on {}",
                socket.local_addr().unwrap()
            );
        }

        // let multipath_data = Arc::new(Mutex::new(MultipathData {
        //     multipath_sockets,
        //     seen_cids: HashSet::new(),
        // }));

        ConnectionManager {
            server,
	    // client,
            sockets,
	    paths,

            quic_config,
            h3_config,

            conn_id_seed,
	    seen_cids: HashSet::new(),
            event_handler,

            keylog,

            quic_peers: HashMap::new(),
            h3_peers: HashMap::new(),
        }
    }

    // TODO: do i want to always non block the connection if i can not send?
    // because as long as i can not send, processing incoming packets or adding
    // requests to the send queue is not relevant.
    fn try_send_to(socket: &mut Box<dyn Socket + Send>, from: SocketAddr, buf: &[u8], to: SocketAddr) -> Option<usize> {
	// let socket = self.sockets.get_mut(&from).expect("Local address must exist");
	trace!("Sending {} bytes from {} to {}", buf.len(), from, to);
        match socket.try_send(buf, to) {
            Ok(v) => Some(v),
            Err(e) => {
                // There are no more UDP packets to read, so end the read
                // loop.
                if e.kind() != std::io::ErrorKind::WouldBlock {
                    panic!("send() failed: {:?}", e);
                }

                warn!("send() would block! Dropping packet here.");
                None
            },
        }
    }

    fn connect_to_server(
        &mut self, peer_addr: SocketAddr, domain: Option<String>, local_addr: std::net::SocketAddr,
    ) -> ConnectionIdentifier {
        self.server = None;
        // Generate a random source connection ID for the connection.
        let mut scid = [0; quiche::MAX_CONN_ID_LEN];
        SystemRandom::new().fill(&mut scid[..]).unwrap();
        let scid = quiche::ConnectionId::from_vec(scid.to_vec());
        // Create a QUIC connection and initiate handshake.
        let mut conn = quiche::connect(
            domain.as_deref(),
            &scid,
            local_addr,
            peer_addr,
            &mut self.quic_config,
        )
        .unwrap();
        if let Some(keylog) = &mut self.keylog {
            if let Ok(keylog) = keylog.try_clone() {
                conn.set_keylog(Box::new(keylog));
            }
        }
        #[cfg(feature = "qlog")]
        self.add_qlog(&mut conn, &scid, &peer_addr);

        info!(
            "connecting to {:} from {:} with scid {}",
            peer_addr,
            &local_addr,
            hex_dump(&scid)
        );
        let scid: ConnectionIdentifier = scid.into();
        self.quic_peers.insert(scid.clone(), conn);
        self.sockets.get_mut(&local_addr).expect("should exist").add_client_cid(scid.clone());
        scid
    }

    pub async fn main_loop(mut self) {
	let rng = SystemRandom::new();
	
        let mut read_buffer = [0; 65535];
        let mut output_buffer = [0; MAX_DATAGRAM_SIZE];
        let buf = &mut read_buffer;
        let out = &mut output_buffer;
        // send out any already generated packets first
        self.send_packets(buf);
	// let mp_data = self.multipath_data.clone();
	//let mp_data_mut = mp_data.lock().await;
        loop {
            let timeout = time::sleep(self.get_shortest_timeout());
            let tasks = self.event_handler.task_ready();
            //let readable = self.socket.readable();
	    let mut sockets_unordered = FuturesUnordered::new();
	    // let socket_futures_next = if mp_data_mut.multipath_sockets.is_empty() {
	    // 	futures::future::pending().boxed() // never completes
	    // } else {
	    for (_addr, socket) in self.sockets.iter_mut() {
		    sockets_unordered.push(socket.readable());
	    }
	    let sockets_readable = Box::pin(sockets_unordered.next());
	    //Box::pin(mp_futures.next())
	    // };

            tokio::select! {
                // _ = readable => {
                //     trace!("recv on main socket");
                //     self.process_socket_events(out, buf);
                // }
                _ = sockets_readable => {
		    drop(sockets_unordered);
                    trace!("recv on socket");
                    self.process_socket_events(out, buf);
                }
                _ = timeout => {
		    trace!("Waking up after timeout");
		    drop(sockets_unordered);
                    self.on_timeout();
                }
                _ = tasks => {
		    trace!("Task is ready");
		    drop(sockets_unordered);
                    self.event_handler.handle_tasks(&mut self.h3_peers, &mut self.sockets);
                    if self.server.is_none() {
                        let conn_tasks = self.event_handler.get_connection_tasks();
                        for (peer_addr, domain, sender) in conn_tasks {
			    let (local_addr, _socket) = self.sockets.iter().find(|&(_addr, socket)| socket.is_initial()).expect("At least one must be initial");
                            let conn_id = self.connect_to_server(peer_addr,
								 domain,
								 *local_addr);
                            sender.send(conn_id).unwrap();
                        }
                    }
                }
            }
	    
	    for h3_peer in self.h3_peers.values_mut() {
		trace!("Iterating over h3 peer {} with address {}", h3_peer.conn_id, h3_peer.peer_addr);
                h3_peer.handle_multipath_events();
		let conn = &mut h3_peer.quic_conn;

                for path_id in conn.path_ids() {
		    trace!("path_id {path_id}");
                    while conn.scids_left_on_path(path_id) > 0 {
                        let (scid, reset_token) = generate_cid_and_reset_token(&rng);

                        if conn
                            .new_scid_on_path(path_id, &scid, reset_token, false)
                            .is_err()
                        {
                            break;
                        }

                        info!(
                            "{} path={} tx new cid={:?}",
                            conn.trace_id(),
                            path_id,
                            scid,
                        );
                        self.seen_cids.insert(scid.into());
                    }
                }

		for local_addr in self.sockets.keys() {
		    trace!("Checking if a path on local addr {local_addr} should be probed");
		    // no paths associated yet with this local addr, so let's try to probe
		    if conn.paths_iter(*local_addr).count() == 0 && conn.available_dcids() > 0 && self.server.is_none() {
			trace!("Yes, let's probe");
			let new_path_id = conn.next_available_path_id().expect("Path ID must be available");
			let new_path = self.paths.iter_mut().find(|path| !path.active && path.source == *local_addr).expect("One path must be available");
			
			match conn.probe_path(new_path_id, *local_addr, new_path.dest) {
			    Ok((path_id, _cid)) => {
				info!("probe path id={} ({} -> {})", path_id, local_addr, new_path.dest);
				new_path.active = true;
				new_path.path_id = Some(path_id);
			    },
			    Err(e) => error!("probe path ({} -> {}): {:?}", local_addr, h3_peer.peer_addr, e),
			}
		    }
		}
                // if self.server.is_none()
                //     && self.sockets.len() > 1
                //     && probed_paths < self.sockets.len() - 1
                //     && conn.available_dcids() > 0
                // {
                //     let local = self.multipath_sockets.get(0).unwrap().local_addr().unwrap();
                //     let peer = h3_peer.peer_addr;

                //     match conn.probe_path(local, peer) {
                //         Ok((path_id, _)) => {
                //             info!("probe path id={} ({} -> {})", path_id, local, peer);
                //             probed_paths += 1;
                //         },
                //         Err(e) => error!("probe path ({} -> {}): {:?}", local, peer, e),
                //     }
                // }
		
		h3_peer.handle_events(self.event_handler.as_mut(), &mut self.sockets);
	    }

	    trace!("Fell through");
            self.send_packets(buf);
            self.garbage_collect_peers();
            if self.server.is_none()
                && self.quic_peers.is_empty()
                && self.h3_peers.is_empty()
            {
                info!("Connection to server closed.");
                break;
            }
        }
    }

    fn get_conns(&self) -> impl Iterator<Item = &quiche::Connection> {
        let quic_conns = self.quic_peers.values();
        let h3_conns = self.h3_peers.values().map(|h3| &h3.quic_conn);
        quic_conns.chain(h3_conns)
    }

    fn get_conns_mut(&mut self) -> impl Iterator<Item = &mut quiche::Connection> {
        let quic_conns = self.quic_peers.values_mut();
        let h3_conns = self.h3_peers.values_mut().map(|h3| &mut h3.quic_conn);
        quic_conns.chain(h3_conns)
    }

    fn get_shortest_timeout(&self) -> core::time::Duration {
        self.get_conns()
            .filter_map(|c| c.timeout())
            .min()
            .unwrap_or(Duration::MAX)
    }

    pub fn on_timeout(&mut self) {
        debug!("timed out");
        self.get_conns_mut().for_each(|c| c.on_timeout());
    }

    // non blocking processing of socket events. Preferrably called if the socket
    // is known to be readable
    pub fn process_socket_events(&mut self, out: &mut [u8], buf: &mut [u8]) {
	let local_addrs: Vec<std::net::SocketAddr> = self.sockets.keys().cloned().collect();
	for local_addr in local_addrs.iter() {
	    // Read incoming UDP packets from the socket and feed them to quiche,
            // until there are no more packets to read.
	    let mut count = 0;
            'read: loop {
		let (len, from) = match self.sockets.get_mut(&local_addr).expect("Must exist").try_recv(buf) {
                    Ok(v) => v,
                    Err(e) => {
			// There are no more UDP packets to read, so end the read
			// loop.
			if e.kind() == std::io::ErrorKind::WouldBlock {
                            debug!("recv() would block");
                            break 'read;
			}

			panic!("recv() failed: {:?}", e);
                    },
		};

		debug!("got {} bytes from {} to {}", len, from, local_addr);

		let pkt_buf = &mut buf[..len];

		// Parse the QUIC packet's header.
		let hdr = match quiche::Header::from_slice(
                    pkt_buf,
                    quiche::MAX_CONN_ID_LEN,
		) {
                    Ok(v) => v,

                    Err(e) => {
			error!("Parsing packet header failed: {:?}", e);
			continue 'read;
                    },
		};

		let recv_info = quiche::RecvInfo {
                    to: *local_addr,
                    from,
		};

		if hdr.ty == quiche::Type::Short
                    && !self.quic_peers.contains_key(hdr.dcid.as_ref())
                    && !self.h3_peers.contains_key(hdr.dcid.as_ref())
		    && !self.seen_cids.contains(hdr.dcid.as_ref())
		{
                    self.event_handler.on_unknown_cid_short_header(
			&hdr.dcid.into(),
			from,
			pkt_buf,
                    );
                    continue 'read;
		}

		debug!("got packet {:?}", hdr);

		// TODO: add some indirection/handling for conn_ids
		// I assume the next two steps are done to prevent attacks on the hash
		// function Also: in the future, multiple conn id handling
		// should be added
		//
		// NOTE: I think this is needed to create a scid from the dcid
		// check quic
		let created_conn_id =
                    if !self.quic_peers.contains_key(hdr.dcid.as_ref())
                    && !self.h3_peers.contains_key(hdr.dcid.as_ref())
		    && !self.seen_cids.contains(hdr.dcid.as_ref())
                    && self.server.is_some()
                {
                    info!("trying to create a new quic connection peer");
                    match self.create_new_client_quic_peer(&hdr, *local_addr, from, out) {
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::WouldBlock {
                                debug!("send() would block");
                                break 'read;
                            }

                            panic!("send() failed: {:?}", e);
                        },
                        Ok(None) => continue 'read,
                        // don't use the returned peer to avoid borrowing issues
                        Ok(Some(cid)) => {
                            info!(
                                "quic peers after adding: {:?}",
                                self.quic_peers.keys()
                            );
                            info!(
                                "http peers after adding: {:?}",
                                self.h3_peers.keys()
                            );
                            Some(cid)
                        },
                    }
                } else {
                    None
                };

		let connection_id = match created_conn_id.as_ref() {
                    Some(cid) => cid.as_ref(),
                    None => hdr.dcid.as_ref(),
		};
		// NOTE: from here on this variable connect_id is used. hdr.dcid
		// should no longer be used

		// look in h3_peers first, because its the more used connection list
		let quic_peer = match self.h3_peers.get_mut(connection_id) {
                    Some(h3_conn) => Some(&mut h3_conn.quic_conn),
                    None => self.quic_peers.get_mut(connection_id.as_ref()),
		};
		// let quic_peer = match (quic_peer, self.server.is_some()) {
                //     (Some(v), _)=> v,
                //     (None, true) => panic!("Server implemtation should handle new incoming connection ids!"),
                //     (None, false) => {
		// 	warn!("Received packed from unexpected connection id. Ignoring.");
		// 	continue 'read;
                //     }
		// };
		let quic_peer = match quic_peer {
                    Some(v)=> v,
                    None =>
			&mut self.h3_peers.values_mut().next().unwrap().quic_conn
			// todo really ugly, only supports a single connection now
		};


		// Process potentially coalesced packets.
		let read = match quic_peer.recv(pkt_buf, recv_info) {
                    Ok(v) => v,

                    Err(e) => {
			error!("{} recv failed: {:?}", quic_peer.trace_id(), e);
			continue 'read;
                    },
		};

		debug!("{} processed {} bytes", quic_peer.trace_id(), read);

		if quic_peer.is_established() && self.server.is_none() {
                    self.sockets.get_mut(&local_addr)
                        .expect("Socket must exist")
			.add_target_cid(quic_peer.destination_id().into());
		}

		// h3 handling
		match self.h3_peers.get_mut(connection_id) {
                    Some(v) => v,
                    None => {
			if self.seen_cids.contains(connection_id) {
			    continue 'read;
			}
			let conn_id: ConnectionIdentifier =
                            connection_id.to_vec().into();
			match Self::try_create_h3_conn(
                            // get a fresh borrow of the quic peer
                            self.quic_peers.get_mut(connection_id).unwrap(),
                            &self.h3_config,
			) {
                            Some(v) => {
				info!("successfully created h3 connection for cid!");
				let h3_conn = Http3Connection::new(
                                    self.quic_peers.remove(&conn_id).unwrap(),
                                    v,
                                    conn_id.clone(),
                                    from,
				);
				self.event_handler.on_h3_ready(&conn_id);
				self.h3_peers.insert(conn_id.clone(), h3_conn);
				self.h3_peers.get_mut(&conn_id).unwrap()
                            },
                            None => continue 'read,
			}
                    },
		};
		count += 1;
		if count > 16 {
		    break 'read;
		}
            }
	    for h3_peer in self.h3_peers.values_mut() {
		h3_peer.handle_events(self.event_handler.as_mut(), &mut self.sockets);
            }
	}
    }

    // Try to create a HTTP Connection from the QUIC connection
    fn try_create_h3_conn(
        quic_conn: &mut quiche::Connection, h3_config: &quiche::h3::Config,
    ) -> Option<quiche::h3::Connection> {
        if !(quic_conn.is_in_early_data() || quic_conn.is_established()) {
            return None;
        }
        debug!(
            "{} QUIC handshake completed, now trying HTTP/3",
            quic_conn.trace_id()
        );

        let h3_conn =
            match quiche::h3::Connection::with_transport(quic_conn, h3_config) {
                Ok(v) => v,

                Err(e) => {
                    error!("failed to create HTTP/3 connection: {}", e);
                    return None; // continue to read
                },
            };

        info!("setting up h3 connection");
        Some(h3_conn)
    }

    // Generate outgoing QUIC packets for all active connections and send
    // them on the UDP socket, until quiche reports that there are no more
    // packets to be sent.
    fn send_packets(&mut self, out: &mut [u8]) {
        // need to explicitly borrow the connection in order to be able to borrow
        // self.
        let quic_conns = self.quic_peers.values_mut();
        let h3_conns = self.h3_peers.values_mut().map(|h3| &mut h3.quic_conn);
        let all_conns = quic_conns.chain(h3_conns);

	// let all_cids: Vec<ConnectionIdentifier> = self.quic_peers.keys()
	//     .chain(self.h3_peers.keys())
	//     .cloned()
	//     .collect();

        for quic_conn in all_conns {
	    for path_stats in quic_conn.path_stats() {
                trace!("{:?}", path_stats);
            }

	    debug!("considering {} paths for scheduling", quic_conn.path_ids().len());
            let order = min_rtt_scheduler(quic_conn);


	    for (pid, local, peer) in order {
                debug!("serving path ({} -> {})", local, peer);
                loop {
                    let (write, send_info) = match quic_conn.send_on_path(
                        out,
			Some(pid),
                        Some(local),
                        Some(peer),
                    ) {
                        Ok(v) => v,

                        Err(quiche::Error::Done) => {
                            debug!("{} done writing", quic_conn.trace_id());
                            break;
                        },

                        Err(e) => {
                            error!("{} send failed: {:?}", quic_conn.trace_id(), e);

                            quic_conn.close(false, 0x1, b"fail").ok();
                            break;
                        },
                    };

		    trace!("Generated packet of {} bytes, trying to send on local socket {} from {} to {}",
			    write, local, send_info.from, send_info.to);

		    // lookup suitable socket to send this packet
		    let socket = self.sockets.get_mut(&local).unwrap();
		    
                    if Self::try_send_to(
			socket,
			send_info.from,
                        &out[..write],
                        send_info.to)
                        .is_none()
                    {
                        break;
                    }
                    trace!("{} sent on socket ({} -> {})", quic_conn.trace_id(), local, send_info.to);
                    debug!("{} written {} bytes", quic_conn.trace_id(), write);
		}
	    }
        }
    }

    // Garbage collect closed connections.
    fn garbage_collect_peers(&mut self) {
        fn is_conn_active(conn: &quiche::Connection) -> bool {
            debug!("Collecting garbage");
            if conn.is_closed() {
                info!("Local Error: {:?}", conn.local_error());
                info!("Peer Error: {:?}", conn.peer_error());
                info!(
                    "{} connection collected {:?}",
                    conn.trace_id(),
                    conn.stats()
                );
            }

            !conn.is_closed()
        }
        self.quic_peers.retain(|_, conn| is_conn_active(conn));
        self.h3_peers
            .retain(|_, h3_conn| is_conn_active(&h3_conn.quic_conn));
    }

    /// Create a new client peer.
    /// returns:
    /// An io::Error, if sending through the socket fails.
    /// Ok(None), if sending through the socket is successful, but the
    /// connection is not established completly
    /// Ok(Some(client)) if the client was created successfully.
    fn create_new_client_quic_peer(
        &mut self, hdr: &quiche::Header, local_addr: std::net::SocketAddr,
	from: std::net::SocketAddr,
        out: &mut [u8],
    ) -> std::io::Result<Option<ConnectionIdentifier>> {
        if hdr.ty != quiche::Type::Initial {
            error!("Packet is not Initial");
            return Ok(None);
        }

        if !quiche::version_is_supported(hdr.version) {
            warn!("Doing version negotiation");

            let len =
                quiche::negotiate_version(&hdr.scid, &hdr.dcid, out).unwrap();

            let out = &out[..len];

            Self::try_send_to(
		self.sockets.get_mut(&local_addr).unwrap(),
		local_addr,
		out,
		from);
            return Ok(None);
        }

        // generate a new connection ID as destination id for the incoming
        // connection
        let conn_id = ring::hmac::sign(&self.conn_id_seed, &hdr.dcid);
        let conn_id = &conn_id.as_ref()[..quiche::MAX_CONN_ID_LEN];
        let conn_id: ConnectionId = conn_id.to_vec().into();
        let mut scid = quiche::ConnectionId::from_ref(&conn_id);
        let mut odcid = None;

        if let Some(ServerFields { no_retry: false }) = self.server {
            // Token is always present in Initial packets.
            let token = hdr.token.as_ref().unwrap();

            // Do stateless retry if the  didn't send a token.
            if token.is_empty() {
                let new_token = mint_token(hdr, &from);
                warn!(
                    "Doing stateless retry with token: {:?}",
                    hex_dump(&new_token)
                );

                let len = quiche::retry(
                    &hdr.scid,
                    &hdr.dcid,
                    &scid,
                    &new_token,
                    hdr.version,
                    out,
                )
                .unwrap();

                let out = &out[..len];

                Self::try_send_to(
		    self.sockets.get_mut(&local_addr).unwrap(),
		    local_addr, out, from);
                return Ok(None);
            }

            odcid = validate_token(&from, token);

            // The token was not valid, meaning the retry failed, so
            // drop the packet.
            if odcid.is_none() {
                error!("Invalid address validation token");
                return Ok(None);
            }

            if scid.len() != hdr.dcid.len() {
                error!("Invalid destination connection ID");
                return Ok(None);
            }

            // Reuse the source connection ID we sent in the Retry packet,
            // instead of changing it again.
            scid = hdr.dcid.clone();
        }

        info!("New connection: dcid={:?} scid={:?}", hdr.dcid, scid);
        let mut quic_conn = quiche::accept(
            &scid,
            odcid.as_ref(),
            local_addr,
            from,
            &mut self.quic_config,
        )
        .unwrap();

        if let Some(keylog) = &mut self.keylog {
            if let Ok(keylog) = keylog.try_clone() {
                quic_conn.set_keylog(Box::new(keylog));
            }
        }
        #[cfg(feature = "qlog")]
        self.add_qlog(&mut quic_conn, &scid, &local_addr);

        let scid: ConnectionIdentifier = scid.into();
        self.quic_peers.insert(scid.clone(), quic_conn);
        Ok(Some(scid))
    }

    fn add_qlog(
        &self, quic_conn: &mut quiche::Connection, _scid: &quiche::ConnectionId,
        address: &SocketAddr,
    ) {
        if let Some(dir) = std::env::var_os("QLOGDIR") {
            let role = if self.server.is_some() {
                format!("server-{}", address)
            } else {
                format!("client-{}", address)
            };
            let id = "".to_string();
            let writer = make_qlog_writer(&dir, &role, &id);

            quic_conn.set_qlog(
                std::boxed::Box::new(writer),
                "quiche-client qlog".to_string(),
                format!("quiche-{} qlog id={}", role, id),
            );
        }
    }
	}

	
fn min_rtt_scheduler(
    conn: &quiche::Connection,
) -> impl Iterator<Item = (PathId, std::net::SocketAddr, std::net::SocketAddr)> {
    trace!("using minRTT scheduler on {} paths", conn.path_ids().count());
    use itertools::Itertools;
    conn.path_stats()
        .filter(|p| !matches!(p.state, quiche::PathState::Closed(_)))
        .sorted_by_key(|p| p.rtt)
        .map(|p| (p.path_id, p.local_addr, p.peer_addr,))
}
	
pub fn make_qlog_writer(
    dir: &std::ffi::OsStr, role: &str, id: &str,
) -> std::io::BufWriter<std::fs::File> {
    let mut path = std::path::PathBuf::from(dir);
    let filename = format!("{}-{}.sqlog", role, id);
    path.push(filename);

    match std::fs::File::create(&path) {
        Ok(f) => std::io::BufWriter::new(f),
        Err(e) => panic!(
            "Error creating qlog file attempted path was {:?}: {}",
            path, e
        ),
    }
}

pub struct PartialResponse {
    pub headers: Option<Vec<quiche::h3::Header>>,

    pub body: VecDeque<u8>,

    pub written: usize,

    pub fin: bool,
}

pub struct Http3Connection {
    pub quic_conn: quiche::Connection,
    pub h3_conn: quiche::h3::Connection,
    pub conn_id: ConnectionIdentifier,
    // currently, only the first seen peer address is used.
    // TODO: use path events for this
    pub peer_addr: SocketAddr,
    // FIXME: properly implement handling of partial requests / responses
    // and partial capsules sent
    pub partial_responses: HashMap<u64, PartialResponse>,
}

impl Http3Connection {
    pub fn new(
        quic_conn: quiche::Connection, h3_conn: quiche::h3::Connection,
        conn_id: ConnectionIdentifier, addr: SocketAddr,
    ) -> Self {
        Http3Connection {
            quic_conn,
            h3_conn,
            conn_id,
            peer_addr: addr,
            partial_responses: HashMap::new(),
        }
    }

    pub fn handle_events(
        &mut self, event_handler: &mut dyn Http3EventHandler,
        socket: &mut Sockets,
    ) {
        // Handle writable streams.
        for stream_id in self.quic_conn.writable() {
            self.handle_writable(stream_id);
        }

        loop {
	    if let Ok(mut buf) = self.quic_conn.dgram_recv_vec() {
                let mut b = octets::Octets::with_slice(&mut buf);
                let flow_id = b.get_varint().unwrap();
                let data = &b.buf()[b.off()..];
                debug!(
                    "Received H3 datagram of payload size {:?} on stream: {:?}",
                    b.cap(), flow_id
                );
                event_handler.handle_h3_dgram(flow_id, &data, self);
                continue;
            }

            match self.h3_conn.poll(&mut self.quic_conn) {
                Ok((stream_id, http3_event)) => {
                    event_handler.handle_http3_event(
                        self,
                        &stream_id,
                        http3_event,
                        socket,
                    );
                },
                Err(quiche::h3::Error::Done) => break,
                Err(e) => {
                    error!("{} HTTP/3 error {:?}", self.quic_conn.trace_id(), e);

                    break;
                },
            }
        }
    }
    
    fn handle_multipath_events(&mut self,) {
        while let Some((pid, qe)) = self.quic_conn.path_event_next() {
            match qe {
                quiche::PathEvent::New(local_addr, peer_addr) => {
                    info!(
                        "{} Seen new path ({}, {}) with ID {}",
                        self.quic_conn.trace_id(),
                        local_addr,
                        peer_addr,
                        pid
                    );

                    // Directly probe the new path.
                    self.quic_conn
                        .probe_path(pid, local_addr, peer_addr)
                        .map_err(|e| error!("cannot probe: {}", e))
                        .ok();
                },

                quiche::PathEvent::Validated(local_addr, peer_addr) => {
                    info!(
                        "{} Path ({}, {}) with ID {} is now validated",
                        self.quic_conn.trace_id(),
                        local_addr,
                        peer_addr,
                        pid
                    );
                    if self.quic_conn.is_multipath_enabled() {
                        self.quic_conn
                            .set_active(pid, true)
                            .map_err(|e| error!("cannot set path active: {}", e))
                            .ok();
                    }
                },

                quiche::PathEvent::FailedValidation(local_addr, peer_addr) => {
                    info!(
                        "{} Path ({}, {}) with ID {} failed validation",
                        self.quic_conn.trace_id(),
                        local_addr,
                        peer_addr,
                        pid
                    );
                },
                quiche::PathEvent::Closed(local_addr, peer_addr, err_code) => {
                    info!(
                        "{} Path ({}, {}) with ID {} is now closed and unusable; err code = {}",
                        self.quic_conn.trace_id(),
                        local_addr,
                        peer_addr,
                        pid,
                        err_code,
                    );
                },

                quiche::PathEvent::ReusedSourceConnectionId(_cid_seq, _old, _new) => {
                    info!("Reused Source connedtion id");
                },

                quiche::PathEvent::PeerMigrated(_local_addr, _peer_addr) => {
                    info!("Peer migrated!");
                },

                quiche::PathEvent::PeerPathStatus(addr, path_status) => {
                    info!(
                        "Peer asks status {:?} for {:?} on path ID {}",
                        path_status, addr, pid
                    );
                    self.quic_conn
                        .set_path_status(pid, path_status, false)
                        .map_err(|e| error!("cannot follow status request: {}", e))
                        .ok();
                },
            }
        }
    }

    fn handle_writable(&mut self, stream_id: u64) {
        let conn = &mut self.quic_conn;
        debug!("{} stream {} is writable", conn.trace_id(), stream_id);

        if !self.partial_responses.contains_key(&stream_id) {
            return;
        }

        let resp = self.partial_responses.get_mut(&stream_id).unwrap();

	let fin = if resp.body.is_empty() {
	    false 
	} else {
	    resp.fin
	};
	
        if let Some(ref headers) = resp.headers {
	    let priority = if conn.peer_transport_params().expect("Must be available").enable_fec {
		// todo: this is hardcoded for now
		trace!("Enabling FEC for stream {} to send headers {:?} and setting fin to {}",
		       stream_id,
		       resp.headers,
		       fin);
		Priority(vec![PriorityValues {
		    urgency: 3,
		    incremental: true,
		    weight: 1,
		    id: Some("tunnel".to_string()),
		    protection_ratio: 0,
		    burst_loss_tolerance: 3,
		    repair_delay_tolerance: time::Duration::new(0, 5 * 1000 * 1000),
		}])
	    } else {
		trace!("Not enabling FEC for stream {} to send headers {:?} and setting fin to {}",
		       stream_id,
		       resp.headers,
		       fin);
		// run without fec
		Priority::default()
	    };
	    match self.h3_conn.send_response_with_priority(conn, stream_id, headers, &priority, fin) {
                Ok(_) => {
		    debug!("Sent header");
		    ()
		},

                Err(quiche::h3::Error::StreamBlocked) => {
		    warn!("Failed to send headers, stream is blocked");
                    return;
                },

                Err(e) => {
                    error!("{} stream send failed {:?}", conn.trace_id(), e);
                    return;
                },
            }
        }

        resp.headers = None;

	while !resp.body.is_empty() {
	    if resp.written == 0 && conn.peer_transport_params().expect("Available").enable_fec {
		info!("stream {}: setting FEC properties", {stream_id});
		conn.stream_fec(stream_id,
				true,
				ReliabilityLevel::BurstLossTolerance(3),
				true, // incremental
				time::Duration::new(0, 20 * 1000 * 1000))
		    .unwrap();
				
	    }
	    let (chunk, _rest) = resp.body.as_slices();
	    let written = match self.h3_conn.send_body(conn, stream_id, chunk, fin) {
		Ok(n) => {
		    // written n bytes, split off front
		    debug!("Written body of {n} bytes to stream {stream_id}");
		    let new_body = resp.body.split_off(n);
		    resp.body = new_body;
		    n
		},

		Err(quiche::h3::Error::Done) => {
		    debug!("Could not send body on stream {stream_id}, stream is blocked");
		    for path_stats in conn.path_stats() {
			trace!("{:?}", path_stats);
		    }
		    debug!("Stream capacity of stream {stream_id} is {}",
			   conn.stream_capacity(stream_id).unwrap());
		    debug!("Stream capacity of sttream 2 is {:?}",
			  conn.stream_capacity(2).ok());
		    // stream is blocked
		    0
		},
		Err(e) => {
                    self.partial_responses.remove(&stream_id);
		    
                    error!("{} stream send failed {:?}", conn.trace_id(), e);
                    return;
		},
	    };
	    
	    resp.written += written;
	    
	    if written == 0 {
		break;
	    }
	}

	if resp.body.is_empty() {
	    self.partial_responses.remove(&stream_id);
	}
	
        // let written = match self.h3_conn.send_body(conn, stream_id, body, true) {
        //     Ok(v) => v,

        //     Err(quiche::h3::Error::Done) => 0,

        //     Err(e) => {
        //         self.partial_responses.remove(&stream_id);

        //         error!("{} stream send failed {:?}", conn.trace_id(), e);
        //         return;
        //     },
        // };

    }

    // TODO: add error forwarding here
    pub fn send_dgram(
        &mut self, stream_id: &StreamIdentifier, mut dgram: DatagramPayload,
    ) {
        let flow_id = stream_id.get_flow_id();
        dgram.prepend_flow_id(flow_id);

        match self.quic_conn.dgram_send(dgram.as_ref()) {
            Err(e) => warn!(
                "Could not send HTTP/3 datagram of size {}: {} (Max size: {:?})",
                dgram.as_ref().len(),
                e,
                self.quic_conn.dgram_max_writable_len()
            ),
            _ => {
                debug!(
                    "Sending Datagram of size {:?} on stream: {:?}",
                    dgram.len(),
                    &stream_id
                );
            },
        }
    }
}

// pub struct ClientConnectionManager<S: Socket>(ConnectionManager<S>);

// impl<S: Socket> ClientConnectionManager<S> {
//     pub fn new(
//         socket: S, config: &args::ClientArgs,
//         multipath_sockets: Vec<tokio::net::UdpSocket>,
// 	use_capsules: bool
//     ) -> (Self, ClientTaskSender) {
//         let (event_handler, task_sender) = ClientHandler::new(config, use_capsules);
//         let base = ConnectionManager::new(
//             socket,
//             Box::new(config.clone()),
//             config.common_args.pacing,
//             None,
//             Box::new(event_handler),
//             multipath_sockets,
//         );
//         (Self(base), task_sender)
//     }

//     pub async fn main_loop(self) {
//         self.0.main_loop().await;
//     }
// }

/// Generate a stateless retry token.
///
/// The token includes the static string `"quiche"` followed by the IP address
/// of the client and by the original destination connection ID generated by the
/// client.
///
/// Note that this function is only an example and doesn't do any cryptographic
/// authenticate of the token. *It should not be used in production system*.
fn mint_token(hdr: &quiche::Header, src: &std::net::SocketAddr) -> Vec<u8> {
    let mut token = Vec::new();

    token.extend_from_slice(b"quiche");

    let addr = match src.ip() {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };

    token.extend_from_slice(&addr);
    token.extend_from_slice(&hdr.dcid);

    token
}

/// Validates a stateless retry token.
///
/// This checks that the ticket includes the `"quiche"` static string, and that
/// the client IP address matches the address stored in the ticket.
///
/// Note that this function is only an example and doesn't do any cryptographic
/// authenticate of the token. *It should not be used in production system*.
fn validate_token<'a>(
    src: &std::net::SocketAddr, token: &'a [u8],
) -> Option<ConnectionId<'a>> {
    if token.len() < 6 {
        return None;
    }

    if &token[..6] != b"quiche" {
        return None;
    }

    let token = &token[6..];

    let addr = match src.ip() {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };

    if token.len() < addr.len() || &token[..addr.len()] != addr.as_slice() {
        return None;
    }

    Some(ConnectionId::from_ref(&token[addr.len()..]))
}

pub fn hdrs_to_strings(hdrs: &[quiche::h3::Header]) -> Vec<(String, String)> {
    hdrs.iter()
        .map(|h| {
            let name = String::from_utf8_lossy(h.name()).to_string();
            let value = String::from_utf8_lossy(h.value()).to_string();

            (name, value)
        })
        .collect()
}

fn hex_dump(buf: &[u8]) -> String {
    let vec: Vec<String> = buf.iter().map(|b| format!("{:02x}", b)).collect();

    vec.join("")
}

/// Generate a new pair of Source Connection ID and reset token.
pub fn generate_cid_and_reset_token<T: SecureRandom>(
    rng: &T,
) -> (quiche::ConnectionId<'static>, u128) {
    let mut scid = [0; quiche::MAX_CONN_ID_LEN];
    rng.fill(&mut scid).unwrap();
    let scid = scid.to_vec().into();
    let mut reset_token = [0; 16];
    rng.fill(&mut reset_token).unwrap();
    let reset_token = u128::from_be_bytes(reset_token);
    (scid, reset_token)
}
