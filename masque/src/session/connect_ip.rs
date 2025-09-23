// Technically, there is no difference in who is allowd to send or receive what
// connect-ip capsule. However, peers can still take different roles, so we have
// a differentiation there.

use crate::capsule::capsules::AddressRange;
use crate::capsule::capsules::Capsule;
use crate::capsule::stream::Stream;
use ip_network::IpNetwork;
use tokio::sync::oneshot::Sender;

use super::check_capsule_stream_response_headers;
use super::ClientCapsuleSession;
use super::ServerCapsuleSession;
use super::SessionResult;
use crate::client;
use crate::header::RequestPseudoHeaders;
use crate::identifier::StreamIdentifier;
use crate::ip_forwarder::IpProxy;
use crate::server;
use crate::socket::Socket;
use crate::tasks::ClientTaskSender;

#[derive(Debug)]
pub struct ConnectIpClientSession {
    stream_id: StreamIdentifier,
    capsule_stream_confirmed: bool,
    capsule_stream: Stream,
    ip_proxy: IpProxy,
    use_capsules: bool,
}

impl ConnectIpClientSession {
    pub fn new(
        response_sender: Sender<u64>, path: String,
        preferred_address_range: Option<IpNetwork>,
        context: client::SharedContext, mtu: Option<i32>,
	use_capsules: bool,
    ) -> SessionResult<Self> {
        let pseudo_headers =
            RequestPseudoHeaders::connect_ip(path, "127.0.0.1".to_string());
        let headers = pseudo_headers.with_capsule_protocol();
        let stream_id = context.peer.h3_conn.send_request(
            &mut context.peer.quic_conn,
            &headers,
            false,
        )?;
        let mut ip_proxy = IpProxy::default();

        let mut capsule_stream = Stream::new(stream_id);
        ip_proxy.set_mtu(mtu);
        if let Some(addr) = preferred_address_range {
            capsule_stream.send_capsule(
                context.peer,
                ip_proxy.get_address_request_capsule(&[addr]),
            )?;
        }
        response_sender.send(stream_id).ok();
        let stream_id =
            StreamIdentifier::new(context.peer.conn_id.clone(), stream_id);
        Ok(Self {
            stream_id,
            capsule_stream_confirmed: false,
            capsule_stream,
            ip_proxy,
	    use_capsules,
        })
    }
}

impl ClientCapsuleSession for ConnectIpClientSession {
    fn get_stream_id(&self) -> u64 {
        self.stream_id.get_stream_id()
    }

    fn get_capsule_stream(&mut self) -> &mut Stream {
        &mut self.capsule_stream
    }

    fn on_response_headers(
        &mut self, headers: Vec<quiche::h3::Header>, stream_open: bool,
        _: client::SharedContext,
    ) -> super::SessionResult<()> {
        check_capsule_stream_response_headers(
            &headers,
            stream_open,
            self.capsule_stream_confirmed,
        )?;
        self.capsule_stream_confirmed = true;
        Ok(())
    }

    fn on_datagram(&self, dgram: &[u8]) -> super::SessionResult<()> {
        if dgram.is_empty() || dgram[0] != 0 {
            warn!("Received datagram with invalid context id.");
            return Ok(());
        }
        self.ip_proxy.on_datagram(&dgram[1..], &self.stream_id);
        Ok(())
    }

    fn on_close(self: Box<Self>, graceful: bool, _: client::SharedContext) {
        if graceful {
            info!("Connect-UDP stream closed gracefully");
        } else {
            warn!("Connect-UDP stream closed ungracefully");
        }
        // as ownership of self is taken, this struct ist dropped at the end of
        // the function
    }

    fn on_capsule(
        &mut self, capsule: Capsule, context: &mut client::SharedContext,
    ) -> super::SessionResult<()> {
        match capsule {
            Capsule::AddressAssign { addresses } => {
                if addresses.len() != 1 {
                    warn!("Received more than one address or no address at all!");
                    return Err(super::SessionError::ProtocolError {
                        description:
                            "Received more than one address or no address at all!"
                                .into(),
                    });
                }
                let address = addresses[0].ip_address;
                self.ip_proxy.create_tun_device(
                    address,
                    false,
                    ClientTaskSender::new(context.sender_copy.clone()),
                )?;
                self.ip_proxy.on_address_assign(addresses);
            },
            Capsule::RouteAdvertisment { routes } =>
                self.ip_proxy.on_route_advertisment(routes, &self.stream_id),
	    Capsule::Datagram { payload } => {
		self.on_datagram(&payload)?;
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
        warn!("Connect-IP currently does not support any tasks");
    }

    fn on_send_datagram(
        &mut self, mut dgram: crate::tasks::DatagramPayload,
        mut context: client::SharedContext,
    ) -> super::SessionResult<()> {
	if self.use_capsules {
	    let capsule = Capsule::Datagram{ payload: dgram.get_vec() };
	    match self.capsule_stream.send_capsule(&mut context.peer, capsule) {
		Ok(()) => {
		    debug!("Sent H3 datagram capsule");
		},
		Err(e) => {
		    warn!("Failed to send capsule");
		    return Err(super::SessionError::H3Error { err: e });
		}
	    };
	} else {
            dgram.prepend_context_id(0);
            context.peer.send_dgram(&self.stream_id, dgram);
	}
	Ok(())
    }
}

#[derive(Debug)]
pub struct ConnectIpServerSession {
    stream_id: StreamIdentifier,
    capsule_stream: Stream,
    use_capsules: bool,
}

impl ConnectIpServerSession {
    pub fn new(stream_id: u64, context: server::SharedContext, use_capsules: bool,) -> Self {
        Self {
            stream_id: StreamIdentifier::new(
                context.peer.conn_id.clone(),
                stream_id,            ),
            capsule_stream: Stream::new(stream_id),
	    use_capsules,
        }
    }
}

impl ServerCapsuleSession for ConnectIpServerSession {
    fn get_stream_id(&self) -> u64 {
        self.stream_id.get_stream_id()
    }

    fn get_capsule_stream(&mut self) -> &mut Stream {
        &mut self.capsule_stream
    }

    // i do not need on headers here. Request should be done
    fn on_datagram(
        &mut self, dgram: &[u8], context: &server::SharedContext,
    ) -> super::SessionResult<()> {
        if dgram.is_empty() || dgram[0] != 0 {
            warn!("Received datagarm with invalid context id.");
            return Ok(());
        }
        trace!(
            "Received proxied IP packet on stream {:?} of length {}",
            self.stream_id,
            dgram.len()
        );
        context
            .ip_forwarder
            .on_datagram(&dgram[1..], &self.stream_id);
        Ok(())
    }

    fn on_send_datagram(
        &mut self, mut dgram: crate::tasks::DatagramPayload,
        mut context: server::SharedContext, _: &mut dyn Socket,
    ) -> super::SessionResult<()> {
	if self.use_capsules {
	    let capsule = Capsule::Datagram{ payload: dgram.get_vec() };
	    match self.capsule_stream.send_capsule(&mut context.peer, capsule) {
		Ok(()) => {
		    debug!("Sent H3 datagram capsule");
		},
		Err(e) => {
		    warn!("Failed to send capsule");
		    return Err(super::SessionError::H3Error { err: e });
		}
	    }
	} else { 
            dgram.prepend_context_id(0);
            context.peer.send_dgram(&self.stream_id, dgram);
	}
        Ok(())
    }

    fn on_close(self: Box<Self>, graceful: bool, context: server::SharedContext) {
        if graceful {
            info!("Connect-UDP stream closed gracefully");
        } else {
            warn!("Connect-UDP stream closed ungracefully");
        }
        context.ip_forwarder.on_close(&self.stream_id);
        // as ownership of self is taken, this struct ist dropped at the end of
        // the function
    }

    fn on_capsule(
        &mut self, capsule: Capsule, context: &mut server::SharedContext,
    ) -> super::SessionResult<()> {
        match capsule {
            Capsule::AddressRequest { addresses } => {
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
	    Capsule::Datagram { payload } => {
		self.on_datagram(&payload, context)?;
	    },
            _ => {
                warn!("Unknown or unexpected capsule: {:?}, ignoring!", capsule);
            },
        };
        Ok(())
    }
}
