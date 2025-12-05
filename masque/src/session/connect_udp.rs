use std::sync::Arc;

use crate::capsule::capsules::Capsule;
use crate::capsule::capsules::ConnectionIdCapsule;
use crate::capsule::capsules::ConnectionIdCapsuleType;
use crate::capsule::capsules::VirtualConnectionIdCapsule;
use crate::capsule::stream::Stream;
use quiche::MAX_CONN_ID_LEN;
use tokio::sync::mpsc;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;

use crate::client;
use crate::connection::Http3Connection;
use crate::header::*;
use crate::identifier::ConnectionIdentifier;
use crate::identifier::StreamIdentifier;
use crate::layered_encryption;
use crate::layered_encryption::EncryptMode;
use crate::layered_encryption::LayeredEncryptionKeys;
use crate::quic_aware_forwarding::QuicAwareConnIDMappings;
use crate::server;
use crate::session::check_capsule_stream_response_headers;
use crate::session::SessionError;
use crate::socket::LayeredSocket;
use crate::socket::Sockets;
use crate::tasks::ClientStreamTask;
use crate::tasks::DatagramPayload;
use crate::tasks::QuicAwareInfo;

use super::ClientCapsuleSession;
use super::ServerCapsuleSession;
use super::SessionResult;

#[derive(Debug)]
pub struct ConnectUdpClientSession {
    /// the stream id of this session
    stream_id: StreamIdentifier,
    /// whether the client supports quic_aware_proxying
    quic_aware_proxying: QuicAwareProxyingState,
    /// set to true as soon as the server sent a positive response
    capsule_stream_active: bool,
    /// set to true as soon as the server sent a positive response
    capsule_stream: Stream,
    /// sends a signal to the receiver once the stream is established
    initialization_sender: Option<oneshot::Sender<()>>,
    /// sends datagrams to the receiver
    datagram_sender: UnboundedSender<Vec<u8>>,
}

#[derive(Debug)]
enum QuicAwareProxyingState {
    /// No quic-aware-proxying support requested or rejected by server
    Disabled,
    /// Request was sent, but no response received yet
    PendingResponse,
    /// Same for layered proxying request
    LayeredPendingResponse(EncryptMode),
    /// Quic aware proxying is enabled
    Active,
    /// Layered Capsuling Accepted, but not yet key negotiation done.
    LayeredAccepted(EncryptMode),
    /// Layered Capsuling Accepted and key negotiation started
    LayeredAgreementPending(layered_encryption::KeyAgreement),
    /// Layered Capsuling Accepted and key negotiation finished
    LayeredActive(Arc<layered_encryption::LayeredEncryptionKeys>),
}

impl QuicAwareProxyingState {
    fn from_quic_aware_info(info: QuicAwareInfo) -> Self {
        match info {
            QuicAwareInfo::Proxying(QuicAwareProxyingMode::Disabled) =>
                QuicAwareProxyingState::Disabled,
            QuicAwareInfo::Proxying(QuicAwareProxyingMode::Normal) =>
                QuicAwareProxyingState::PendingResponse,
            QuicAwareInfo::Proxying(QuicAwareProxyingMode::Layered) =>
                QuicAwareProxyingState::LayeredPendingResponse(
                    EncryptMode::default(),
                ),
            QuicAwareInfo::Layered(mode) =>
                QuicAwareProxyingState::LayeredPendingResponse(mode),
        }
    }

    fn as_keys_option(&self) -> Option<Arc<LayeredEncryptionKeys>> {
        match self {
            QuicAwareProxyingState::LayeredActive(keys) => Some(keys.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum QuicAwareProxyingMode {
    Disabled,
    Normal,
    // For server, the exact mode is simply ignored
    Layered,
}

impl From<QuicAwareProxyingMode> for bool {
    fn from(value: QuicAwareProxyingMode) -> Self {
        !matches!(value, QuicAwareProxyingMode::Disabled)
    }
}

impl ConnectUdpClientSession {
    pub fn new(
        response_sender: oneshot::Sender<LayeredSocket>, path: String,
        quic_aware_info: crate::tasks::QuicAwareInfo,
        context: client::SharedContext,
    ) -> SessionResult<Self> {
        // FIXME: use proper authority
        let pseudo_headers =
            RequestPseudoHeaders::connect_udp(path, "1.1.1.1".to_string());
        let mode: QuicAwareProxyingMode = quic_aware_info.into();
        let pseudo_headers = match mode {
            QuicAwareProxyingMode::Disabled =>
                pseudo_headers.with_capsule_protocol(),
            QuicAwareProxyingMode::Normal =>
                pseudo_headers.with_quic_aware_proxying(),
            QuicAwareProxyingMode::Layered =>
                pseudo_headers.with_layered_quic_aware_proxying(),
        };
        let stream_id = context.peer.h3_conn.send_request(
            &mut context.peer.quic_conn,
            &pseudo_headers,
            false,
        )?;
        let (datagram_sender, receiver) = mpsc::unbounded_channel();
        let (initialization_sender, initialization_receiver) = oneshot::channel();
        response_sender
            .send(LayeredSocket::new(
                context.sender_copy.clone(),
                receiver.into(),
                StreamIdentifier::new(context.peer.conn_id.clone(), stream_id),
                mode.into(),
                initialization_receiver,
		false,
            ))
            .ok();

        let quic_aware_proxying =
            QuicAwareProxyingState::from_quic_aware_info(quic_aware_info);
        let initialization_sender = Some(initialization_sender);
        info!("Created connect-udp session with stream id {} and quic_aware_proxying: {:?}", stream_id, quic_aware_proxying);
        Ok(Self {
            stream_id: StreamIdentifier::new(
                context.peer.conn_id.clone(),
                stream_id,
            ),
            quic_aware_proxying,
            capsule_stream_active: false,
            capsule_stream: Stream::new(stream_id),
            datagram_sender,
            initialization_sender,
        })
    }
}
impl ClientCapsuleSession for ConnectUdpClientSession {
    fn get_stream_id(&self) -> u64 {
        self.stream_id.get_stream_id()
    }

    fn get_capsule_stream(&mut self) -> &mut Stream {
        &mut self.capsule_stream
    }

    fn on_response_headers(
        &mut self, headers: Vec<quiche::h3::Header>, stream_open: bool,
        context: client::SharedContext,
    ) -> super::SessionResult<()> {
        check_capsule_stream_response_headers(
            &headers,
            stream_open,
            self.capsule_stream_active,
        )?;
        self.capsule_stream_active = true;
        if let Some(sender) = self.initialization_sender.take() {
            if let Err(e) = sender.send(()) {
                error!("Failed to send initialization signal: {:?}", e);
            }
        }
        self.quic_aware_proxying = match (
            &self.quic_aware_proxying,
            has_quic_aware_proxying(&headers),
            has_layered_quic_aware_proxying(&headers),
        ) {
            (QuicAwareProxyingState::LayeredPendingResponse(m), true, true) =>
                QuicAwareProxyingState::LayeredAccepted(*m),
            (QuicAwareProxyingState::LayeredPendingResponse(_), true, false) => {
                warn!("Server does not support layered quic aware proxying, falling back to normal quic aware proxying");
                QuicAwareProxyingState::Active
            },
            (QuicAwareProxyingState::PendingResponse, true, _) =>
                QuicAwareProxyingState::Active,
            (
                QuicAwareProxyingState::LayeredPendingResponse(_) |
                QuicAwareProxyingState::PendingResponse,
                false,
                _,
            ) => {
                warn!("Server does not support quic aware proxying, falling back to normal proxying");
                QuicAwareProxyingState::Disabled
            },
            _ => QuicAwareProxyingState::Disabled,
        };
        info!(
            "Connect request was successful! Connect-UDP state: {:?}",
            self
        );
        if let QuicAwareProxyingState::LayeredAccepted(m) =
            self.quic_aware_proxying
        {
            let key_agreement = layered_encryption::KeyAgreement::new(m);
            let pub_key = key_agreement.public_key();
            let capsule = Capsule::KeyAgreementRequest {
                key_agreement_material: pub_key,
            };
            warn!("Sending key agreement request: {:?}", &capsule);
            self.capsule_stream.send_capsule(context.peer, capsule)?;
            self.quic_aware_proxying =
                QuicAwareProxyingState::LayeredAgreementPending(key_agreement);
        }
        Ok(())
    }

    fn on_datagram(&self, dgram: &[u8]) -> super::SessionResult<()> {
        if dgram.is_empty() || dgram[0] != 0 {
            warn!("Received datagram with invalid context id.");
            return Ok(());
        }
        let dgram = Vec::from(&dgram[1..]);
        self.datagram_sender.send(dgram).map_err(|e| {
            error!("Failed to send datagram: {:?}", e);
            SessionError::LocalError {
                description: e.to_string(),
            }
        })
    }

    fn on_send_datagram(
        &mut self, mut dgram: DatagramPayload, context: client::SharedContext,
    ) -> SessionResult<()> {
        if send_with_virtual_conn_id(
            dgram.as_mut(),
            self.stream_id.clone(),
            context.quic_aware_mappings.base(),
            context.sockets,
            context.peer,
        ) {
            return Ok(());
        }
        let peer = context.peer;
        // Always prepend a context id of 0 for datagrams as stated by the rfc
        dgram.prepend_context_id(0);
        peer.send_dgram(&self.stream_id, dgram);
        Ok(())
    }

    fn on_close(self: Box<Self>, graceful: bool, context: client::SharedContext) {
        if graceful {
            info!("Connect-UDP stream closed gracefully");
        } else {
            warn!("Connect-UDP stream closed ungracefully");
        }
        context
            .quic_aware_mappings
            .remove_stream_mappings(&self.stream_id);
        // as ownership of self is taken, this struct ist dropped at the end of
        // the function
    }

    fn on_capsule(
        &mut self, capsule: Capsule, _context: &mut client::SharedContext,
    ) -> super::SessionResult<()> {
        if matches!(
            self.quic_aware_proxying,
            QuicAwareProxyingState::Disabled |
                QuicAwareProxyingState::PendingResponse |
                QuicAwareProxyingState::LayeredPendingResponse(_)
        ) {
            warn!("Connect-UDP stream does not introduce any capsules");
            return Ok(());
        }

        match capsule {
            // Capsule::ConnId(
            //     conn_id_capsule @ ConnectionIdCapsule {
            //         id_type: ConnectionIdCapsuleType::AckClientCID,
            //         ..
            //     },
            // ) => {
            //     context.quic_aware_mappings.ack_client(
            //         self.stream_id.clone(),
            //         conn_id_capsule,
            //         self.quic_aware_proxying.as_keys_option(),
            //     );
            // },
            // Capsule::VirtualConnId(
            //     virt_conn_id_capsule @ VirtualConnectionIdCapsule {
            //         id_type: ConnectionIdCapsuleType::AckTargetCID,
            //         ..
            //     },
            // ) => {
            //     // inform underlying connect/socket to add a new mapping
            //     context.socket.add_target_cid(
            //         virt_conn_id_capsule.virtual_connection_id.clone().into(),
            //     );
            //     context.quic_aware_mappings.ack_target(
            //         self.stream_id.clone(),
            //         virt_conn_id_capsule,
            //         self.quic_aware_proxying.as_keys_option(),
            //     );
            // },

            // Capsule::KeyAgreementResponse {
            //     ref key_agreement_material,
            // } => {
            //     let mut quic_aware_proxying_state =
            //         QuicAwareProxyingState::Disabled;
            //     std::mem::swap(
            //         &mut self.quic_aware_proxying,
            //         &mut quic_aware_proxying_state,
            //     );
            //     self.quic_aware_proxying = match quic_aware_proxying_state {
            //         QuicAwareProxyingState::LayeredAgreementPending(
            //             key_agreement,
            //         ) => {
            //             let keys = key_agreement
            //                 .agree(key_agreement_material)
            //                 .map_err(|e| SessionError::ProtocolError {
            //                     description: format!(
            //                         "Failed to agree on keys: {:?}",
            //                         e
            //                     ),
            //                 })?;
            //             info!("Layered quic-aware proxying keys successfully negotiated!");
            //             QuicAwareProxyingState::LayeredActive(Arc::new(keys))
            //         },
            //         _ => {
            //             warn!("Recieved unexpected capsule: {:?}", capsule);
            //             quic_aware_proxying_state
            //         },
            //     };
            // },
            _ => {
                warn!("Recieved unexpected capsule: {:?}", capsule);
            },
        }
        Ok(())
    }

    fn handle_task(
        &mut self, task: crate::tasks::ClientStreamTask,
        context: client::SharedContext,
    ) {
        match task {
            // ClientStreamTask::RegisterClientCID {
            //     response_sender,
            //     registered_conn_id,
            // } => {
            //     let virtual_conn_id = ConnectionIdentifier::random();
            //     info!(
            //         "Registering client CID {:?} with virtual CID {:?}",
            //         registered_conn_id, virtual_conn_id,
            //     );
            //     // inform underlying connect/socket to add a new mapping
            //     context.socket.add_client_cid(virtual_conn_id.clone());
            //     match self.capsule_stream.send_capsule(
            //         context.peer,
            //         Capsule::VirtualConnId(VirtualConnectionIdCapsule {
            //             id_type: ConnectionIdCapsuleType::RegisterClientCID,
            //             connection_id: registered_conn_id.clone().into(),
            //             virtual_connection_id: virtual_conn_id.clone().into(),
            //             stateless_reset_token: vec![],
            //         }),
            //     ) {
            //         Ok(_) => (),
            //         Err(e) => {
            //             response_sender.send(Err(e.into())).ok();
            //             return;
            //         },
            //     };
            //     context.quic_aware_mappings.register_client_cid(
            //         self.stream_id.clone(),
            //         registered_conn_id,
            //         virtual_conn_id,
            //         response_sender,
            //     );
            // },
            // ClientStreamTask::RegisterTargetCID {
            //     response_sender,
            //     registered_conn_id,
            // } => {
            //     info!("Registering target CID {:?}", registered_conn_id,);
            //     if let Err(e) = self.capsule_stream.send_capsule(
            //         context.peer,
            //         Capsule::ConnId(ConnectionIdCapsule {
            //             id_type: ConnectionIdCapsuleType::RegisterTargetCID,
            //             connection_id: registered_conn_id.clone().into(),
            //         }),
            //     ) {
            //         response_sender.send(Err(e.into())).ok();
            //         return;
            //     }
            //     context
            //         .quic_aware_mappings
            //         .register_target_cid(registered_conn_id, response_sender);
            // },
            _ => error!("Received unexpected task: {:?}", task),
        }
    }
}

#[derive(Debug)]
pub struct ConnectUdpServerSession {
    stream_id: u64,
    capsule_stream: Stream,
    /// whether the client supports quic_aware_proxying
    quic_aware_proxying: QuicAwareProxyingMode,
    /// the register layered encryption keys
    layered_encryption_keys: Option<Arc<LayeredEncryptionKeys>>,
}

impl ConnectUdpServerSession {
    pub fn new(
        stream_id: u64, quic_aware_proxying: QuicAwareProxyingMode,
    ) -> Self {
        Self {
            stream_id,
            capsule_stream: Stream::new(stream_id),
            quic_aware_proxying,
            layered_encryption_keys: None,
        }
    }
}

/// quic_packet does not contain context
fn send_with_virtual_conn_id(
    quic_packet: &mut [u8], stream_id: StreamIdentifier,
    quic_aware_mapping: &QuicAwareConnIDMappings, sockets: &mut Sockets,
    peer: &Http3Connection,
) -> bool {
    if quic_packet.len() < 1 + MAX_CONN_ID_LEN || is_long(quic_packet[0]) {
        return false;
    }
    let original_cid = &quic_packet[1..MAX_CONN_ID_LEN + 1];
    let mappings = quic_aware_mapping.get_virtual_id(&stream_id, original_cid);
    if let Some((virtual_conn_id, key)) = mappings {
        replace_cid(quic_packet, virtual_conn_id, MAX_CONN_ID_LEN);
        if let Some(key) = key {
            trace!(
                "Encrypting packet for stream {:?} with negotiated key!",
                stream_id
            );
            layered_encryption::encrypt_packet(key, quic_packet, MAX_CONN_ID_LEN);
        }
	let (_addr, socket) =  sockets.iter_mut()
	    .find(|(_addr, socket)| socket.is_initial())
	    .expect("At least on must be initial");

        match socket.try_send(quic_packet, peer.peer_addr) {
		Ok(_) => {
                    let original_cid = &quic_packet[1..MAX_CONN_ID_LEN + 1];
                    debug!(
			"forwarded QUIC aware proxying packet to {}, replacing ocid: {:?} ncid: {:?}",
			peer.peer_addr, original_cid, &virtual_conn_id
                    );
		},
		Err(e) => {
                    error!(
			"failed to forward QUIC aware proxying packet to {}: {}",
			peer.peer_addr, e
                    );
		},
            }
        return true;
    }
    false
}

impl ServerCapsuleSession for ConnectUdpServerSession {
    fn get_stream_id(&self) -> u64 {
        self.stream_id
    }

    fn get_capsule_stream(&mut self) -> &mut Stream {
        &mut self.capsule_stream
    }

    // i do not need on headers here. Request should be done
    fn on_datagram(
        &mut self, dgram: &[u8], context: &server::SharedContext,
    ) -> super::SessionResult<()> {
        if dgram.is_empty() || dgram[0] != 0 {
            warn!("Received datagram with invalid context id.");
            return Ok(());
        }
        let stream_id =
            StreamIdentifier::new(context.peer.conn_id.clone(), self.stream_id);
        context.udp_forwarder.send_from(&stream_id, &dgram[1..]);
        Ok(())
    }

    fn on_send_datagram(
        &mut self, mut dgram: DatagramPayload, context: server::SharedContext,
        sockets: &mut Sockets,
    ) -> SessionResult<()> {
        let stream_id =
            StreamIdentifier::new(context.peer.conn_id.clone(), self.stream_id);
        if send_with_virtual_conn_id(
            dgram.as_mut(),
            stream_id.clone(),
            context.quic_aware_mappings,
            sockets,
            context.peer,
        ) {
            return Ok(());
        }
        let peer = context.peer;
        // Always prepend a context id of 0 for datagrams as stated by the rfc
        dgram.prepend_context_id(0);
        peer.send_dgram(&stream_id, dgram);
        Ok(())
    }

    fn on_close(self: Box<Self>, graceful: bool, context: server::SharedContext) {
        if graceful {
            info!("Connect-UDP stream closed gracefully");
        } else {
            warn!("Connect-UDP stream closed ungracefully");
        }
        let stream_id =
            StreamIdentifier::new(context.peer.conn_id.clone(), self.stream_id);
        context
            .quic_aware_mappings
            .remove_stream_mappings(&stream_id);
        context.udp_forwarder.remove_mapping(&stream_id);
        // as ownership of self is taken, this struct ist dropped at the end of
        // the function
    }

    fn on_capsule(
        &mut self, capsule: Capsule, context: &mut server::SharedContext,
    ) -> super::SessionResult<()> {
        let stream_id =
            StreamIdentifier::new(context.peer.conn_id.clone(), self.stream_id);
        match (capsule, self.quic_aware_proxying) {
            (_, QuicAwareProxyingMode::Disabled) => {
                warn!("Connect-UDP stream does not introduce any capsules");
            },
            (
                Capsule::ConnId(ConnectionIdCapsule {
                    id_type: ConnectionIdCapsuleType::RegisterTargetCID,
                    connection_id,
                }),
                _,
            ) => {
                let virtual_conn_id = ConnectionIdentifier::random();
                context.quic_aware_mappings.add_virtual_id_to_id(
                    virtual_conn_id.clone(),
                    connection_id.clone().into(),
                    stream_id.clone(),
                    self.layered_encryption_keys.clone(),
                );
                let answer = Capsule::VirtualConnId(VirtualConnectionIdCapsule {
                    id_type: ConnectionIdCapsuleType::AckTargetCID,
                    connection_id,
                    virtual_connection_id: virtual_conn_id.clone().into(),
                    stateless_reset_token: vec![], // no reset token for now
                });
                info!("Sending response for mapping request: {:?}", answer);
                self.capsule_stream.send_capsule(context.peer, answer)?;
            },
            (
                Capsule::VirtualConnId(VirtualConnectionIdCapsule {
                    id_type: ConnectionIdCapsuleType::RegisterClientCID,
                    connection_id,
                    virtual_connection_id,
                    stateless_reset_token: _,
                }),
                _,
            ) => {
                context.quic_aware_mappings.add_id_to_virtual_id(
                    connection_id.clone().into(),
                    virtual_connection_id.into(),
                    stream_id.clone(),
                    self.layered_encryption_keys.clone(),
                );
                // reset token is not used for now
                let answer = Capsule::ConnId(ConnectionIdCapsule {
                    id_type: ConnectionIdCapsuleType::AckClientCID,
                    connection_id,
                });
                info!("Sending response for mapping request: {:?}", answer);
                self.capsule_stream.send_capsule(context.peer, answer)?;
            },
            (
                Capsule::KeyAgreementRequest {
                    key_agreement_material,
                },
                QuicAwareProxyingMode::Layered,
            ) => {
                let key_agreement =
                    layered_encryption::KeyAgreement::from_request(
                        key_agreement_material[0],
                    )?;
                let pub_key = key_agreement.public_key();
                let capsule = Capsule::KeyAgreementResponse {
                    key_agreement_material: pub_key,
                };
                info!("Sending key agreement response: {:?}", &capsule);
                self.capsule_stream.send_capsule(context.peer, capsule)?;
                let keys = key_agreement.agree(&key_agreement_material).map_err(
                    |e| SessionError::ProtocolError {
                        description: format!("Failed to agree on keys: {:?}", e),
                    },
                )?;
                self.layered_encryption_keys = Some(Arc::new(keys));
            },

            capsule => {
                warn!("Recieved unexpected capsule: {:?}", capsule);
            },
        };
        Ok(())
    }
}
