use crate::capsule::capsules::AddressRange;
use crate::capsule::capsules::Capsule;
use crate::capsule::stream::Stream;
use tokio::sync::oneshot::Sender;

use super::check_capsule_stream_response_headers;
use super::ClientCapsuleSession;
use super::ServerCapsuleSession;
use super::SessionResult;
use crate::client;
use crate::header::RequestPseudoHeaders;
use crate::identifier::StreamIdentifier;
use crate::ethernet_forwarder::EthernetProxy;
use crate::server;
use crate::socket::Socket;
use crate::tasks::{ClientTaskSender, ServerTaskSender};

#[derive(Debug)]
pub struct ConnectEthernetClientSession {
    stream_id: StreamIdentifier,
    capsule_stream_confirmed: bool,
    capsule_stream: Stream,
    ethernet_proxy: EthernetProxy,
}

impl ConnectEthernetClientSession {
    pub fn new(
        response_sender: Sender<u64>, path: String,
        context: client::SharedContext, mtu: Option<i32>,
    ) -> SessionResult<Self> {
        let pseudo_headers =
            RequestPseudoHeaders::connect_ethernet(path, "127.0.0.1".to_string());
        let headers = pseudo_headers.with_capsule_protocol();
        let stream_id = context.peer.h3_conn.send_request(
            &mut context.peer.quic_conn,
            &headers,
            false,
        )?;
        let mut ethernet_proxy = EthernetProxy::default();

        let capsule_stream = Stream::new(stream_id);
        ethernet_proxy.set_mtu(mtu);
        // if let Some(addr) = preferred_address_range {
        //     capsule_stream.send_capsule(
        //         context.peer,
        //         ip_proxy.get_address_request_capsule(&[addr]),
        //     )?;
        // }
        response_sender.send(stream_id).ok();
        let stream_id =
            StreamIdentifier::new(context.peer.conn_id.clone(), stream_id);
        Ok(Self {
            stream_id,
            capsule_stream_confirmed: false,
            capsule_stream,
            ethernet_proxy,
        })
    }
}

impl ClientCapsuleSession for ConnectEthernetClientSession {
    fn get_stream_id(&self) -> u64 {
        self.stream_id.get_stream_id()
    }

    fn get_capsule_stream(&mut self) -> &mut Stream {
        &mut self.capsule_stream
    }

    fn on_response_headers(
        &mut self, headers: Vec<quiche::h3::Header>,
        stream_open: bool,
        context: client::SharedContext,
    ) -> super::SessionResult<()> {
        check_capsule_stream_response_headers(
            &headers,
            stream_open,
            self.capsule_stream_confirmed,
        )?;
        self.capsule_stream_confirmed = true;
        info!("connect-ethernet response confirmed");
        self.ethernet_proxy.create_tap_device(
            false,
            ClientTaskSender::new(context.sender_copy.clone()),
            self.stream_id.clone()
        )?;
        Ok(())
    }

    fn on_datagram(&self, dgram: &[u8]) -> super::SessionResult<()> {
        if dgram.is_empty() || dgram[0] != 0 {
            warn!("Received datagarm with invalid context id.");
            return Ok(());
        }
        self.ethernet_proxy.on_datagram(&dgram[1..], &self.stream_id);
        Ok(())
    }

    fn on_close(self: Box<Self>, graceful: bool, _: client::SharedContext) {
        if graceful {
            info!("Connect-Ethernet stream closed gracefully");
        } else {
            warn!("Connect-Ethernet stream closed ungracefully");
        }
        // as ownership of self is taken, this struct ist dropped at the end of
        // the function
    }

    fn on_capsule(
        &mut self, capsule: Capsule, _context: &mut client::SharedContext,
    ) -> super::SessionResult<()> {
        match capsule {
            Capsule::AddressAssign { addresses: _ } => {
                warn!("REMOVED: connect-ethernet doesn't have this function");

                // > remove
                // if addresses.len() != 1 {
                //     warn!("Received more than one address or no address at all!");
                //     return Err(super::SessionError::ProtocolError {
                //         description:
                //             "Received more than one address or no address at all!"
                //                 .into(),
                //     });
                // }
                // let address = addresses[0].ip_address;
                // self.ethernet_proxy.create_tap_device(
                //     false,
                //     ClientTaskSender::new(context.sender_copy.clone()),
                // )?;
                // self.ethernet_proxy.on_address_assign(addresses);
                // < remove

            },
            Capsule::RouteAdvertisment { routes: _ } =>
                {
                    warn!("REMOVED: connect-ethernet doesn't have this function");
                    // > remove
                    // self.ip_proxy.on_route_advertisment(routes, &self.stream_id)
                    // < remove
                },
            _ => {
                warn!("Received unknown capsule");
            },
        };
        Ok(())
    }

    fn handle_task(
        &mut self, _: crate::tasks::ClientStreamTask, _: client::SharedContext,
    ) {
        warn!("Connect-Ethernet currently does not support any tasks");
    }

    fn on_send_datagram(
        &self, mut dgram: crate::tasks::DatagramPayload,
        context: client::SharedContext,
    ) -> super::SessionResult<()> {
        dgram.prepend_context_id(0);
        context.peer.send_dgram(&self.stream_id, dgram);
        Ok(())
    }
}

#[derive(Debug)]
pub struct ConnectEthernetServerSession {
    stream_id: StreamIdentifier,
    capsule_stream: Stream,
    ethernet_proxy: EthernetProxy,
}

impl ConnectEthernetServerSession {
    pub fn new(stream_id: u64, context: server::SharedContext) -> Self {
        let mut ethernet_proxy = EthernetProxy::default();

        let stream_identifier = StreamIdentifier::new(
            context.peer.conn_id.clone(),
            stream_id,
        );

        if let Err(e) = ethernet_proxy.create_tap_device(
            true,
            ServerTaskSender::new(context.sender_copy.clone()),
            stream_identifier.clone(),
        ) {
            error!("Failed to create tap device: {}", e);
        };

        Self {
            stream_id: stream_identifier.clone(),
            capsule_stream: Stream::new(stream_id),
            ethernet_proxy,
        }
    }
}

impl ServerCapsuleSession for ConnectEthernetServerSession {
    fn get_stream_id(&self) -> u64 {
        self.stream_id.get_stream_id()
    }

    fn get_capsule_stream(&mut self) -> &mut Stream {
        &mut self.capsule_stream
    }

    // i do not need on headers here. Request should be done
    fn on_datagram(
        &mut self, dgram: &[u8], _context: &server::SharedContext,
    ) -> super::SessionResult<()> {
        if dgram.is_empty() || dgram[0] != 0 {
            warn!("Received datagarm with invalid context id.");
            return Ok(());
        }
        trace!(
            "Received proxied Eth packet on stream {:?} of length {}",
            self.stream_id,
            dgram.len()
        );
        self.ethernet_proxy
            .on_datagram(&dgram[1..], &self.stream_id);
        Ok(())
    }

    fn on_send_datagram(
        &self, mut dgram: crate::tasks::DatagramPayload,
        context: server::SharedContext, _: &mut dyn Socket,
    ) -> super::SessionResult<()> {
        dgram.prepend_context_id(0);
        debug!("Sending ethernet dgram {:02X?}", dgram);
        context.peer.send_dgram(&self.stream_id, dgram);
        Ok(())
    }

    fn on_close(self: Box<Self>, graceful: bool, context: server::SharedContext) {
        if graceful {
            info!("Connect-Ethernet stream closed gracefully");
        } else {
            warn!("Connect-Ethernet stream closed ungracefully");
        }
        context.ip_forwarder.on_close(&self.stream_id);
        // as ownership of self is taken, this struct ist dropped at the end of
        // the function
    }

    fn on_capsule(
        &mut self, capsule: Capsule, context: &mut server::SharedContext,
    ) -> super::SessionResult<()> {
        match capsule {
            // > remove
            Capsule::AddressRequest { addresses } => {
                warn!("REMOVED AddressRequest: connect-ethernet doesn't have this function");
                let addresses =
                    context.ip_forwarder.get_assigned_addresses(&addresses);
                let address = addresses[0].ip_address;
                context.ip_forwarder.on_route_advertisment(
                    vec![AddressRange {
                        ip_version: 4,
                        start_address: address,
                        end_address: address,
                        ip_protocol: 0,
                    }],
                    &self.stream_id,
                );
                self.capsule_stream
                    .send_capsule(context.peer, Capsule::AddressAssign {
                        addresses,
                    })?;
                self.capsule_stream.send_capsule(
                    context.peer,
                    Capsule::RouteAdvertisment {
                        routes: vec![Default::default()],
                    },
                )?
            },
            // < remove
            _ => {
                warn!("Unknown or unexpected capsule: {:?}, ignoring!", capsule);
            },
        };
        Ok(())
    }
}
