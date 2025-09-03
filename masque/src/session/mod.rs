use std::error::Error;
use std::fmt::Debug;
use std::fmt::Display;

use crate::capsule::capsules::Capsule;
use crate::capsule::stream::Stream;
use num_enum::TryFromPrimitiveError;

use crate::client;
use crate::connection::Http3Connection;
use crate::header::has_capsule_protocol;
use crate::header::is_positive_response;
use crate::server;
use crate::socket::Socket;
use crate::tasks::DatagramPayload;

#[derive(Debug)]
pub enum SessionError {
    /// Server rejected the initial request
    RequestRejected,
    /// Server did not respond correctly to the request
    IncompatibleResponse { description: String },
    /// Error in the protocol used as part of the capsule stream.
    ProtocolError { description: String },
    /// H3 Error
    H3Error { err: quiche::h3::Error },
    /// Local error when performing any action related to the capsule session
    LocalError { description: String },
    /// The referenced stream does not exist
    InvalidStreamIdentifier,
}

impl From<quiche::h3::Error> for SessionError {
    fn from(err: quiche::h3::Error) -> Self {
        Self::H3Error { err }
    }
}

impl<T: num_enum::TryFromPrimitive> From<TryFromPrimitiveError<T>>
    for SessionError
{
    fn from(err: TryFromPrimitiveError<T>) -> Self {
        Self::ProtocolError {
            description: err.to_string(),
        }
    }
}

// for now, we map box dyn error to local errors, but we might want to map those
// explicitly
impl From<Box<dyn Error>> for SessionError {
    fn from(err: Box<dyn Error>) -> Self {
        Self::LocalError {
            description: err.to_string(),
        }
    }
}

impl Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::RequestRejected => write!(f, "Request rejected"),
            SessionError::IncompatibleResponse { description } => {
                write!(f, "Incompatible response to request: {}", description)
            },
            SessionError::ProtocolError { description } => {
                write!(f, "Capsule protocol error: {}", description)
            },
            SessionError::H3Error { err } => write!(f, "H3 error: {}", err),
            SessionError::LocalError { description } => {
                write!(f, "Local error: {}", description)
            },
            SessionError::InvalidStreamIdentifier => {
                write!(f, "Invalid stream identifier")
            },
        }
    }
}

impl Error for SessionError {}

pub type SessionResult<T> = Result<T, SessionError>;

pub trait CapsuleSession: Send + Debug {
    fn on_datagram(
        &self, dgram: Vec<u8>, peer: &Http3Connection,
    ) -> SessionResult<()>;
    /// Called when a capsule is received. Datagram capsules are not included
    /// and passed into on_datagram instead.
    fn on_capsule(
        &mut self, capsule: Capsule, peer: &mut Http3Connection,
    ) -> SessionResult<()>;
    fn on_close(self: Box<Self>, graceful: bool, peer: &mut Http3Connection);
}

pub trait ClientCapsuleSession: Send + Debug {
    fn get_stream_id(&self) -> u64;
    fn get_capsule_stream(&mut self) -> &mut Stream;
    fn on_response_headers(
        &mut self, headers: Vec<quiche::h3::Header>, stream_open: bool,
        context: client::SharedContext,
    ) -> SessionResult<()>;
    fn on_datagram(&self, dgram: &[u8]) -> SessionResult<()>;
    fn on_send_datagram(
        &mut self, dgram: DatagramPayload, context: client::SharedContext,
    ) -> SessionResult<()>;
    fn on_close(self: Box<Self>, graceful: bool, context: client::SharedContext);
    fn on_capsule(
        &mut self, capsule: Capsule, context: &mut client::SharedContext,
    ) -> SessionResult<()>;
    fn handle_task(
        &mut self, task: crate::tasks::ClientStreamTask,
        context: client::SharedContext,
    );

    fn on_stream_data(
        &mut self, context: &mut client::SharedContext,
    ) -> SessionResult<()> {
        loop {
            let capsule_stream = self.get_capsule_stream();
            match capsule_stream.on_data(context.peer) {
                Ok(Capsule::Datagram { payload }) =>
                    self.on_datagram(&payload)?,
                Ok(capsule) => {
                    info!("Received capsule: {:?}", capsule);
                    self.on_capsule(capsule, context)?;
                },
                Err(quiche::h3::Error::Done) => {
                    break;
                },
                Err(e) => {
                    error!("Error while reading capsule stream: {}", e);
                },
            }
        }
        Ok(())
    }
}

pub trait ServerCapsuleSession: Send + Debug {
    fn get_stream_id(&self) -> u64;
    fn get_capsule_stream(&mut self) -> &mut Stream;
    fn on_datagram(
        &mut self, dgram: &[u8], context: &server::SharedContext,
    ) -> SessionResult<()>;
    fn on_send_datagram(
        &mut self, dgram: DatagramPayload, context: server::SharedContext,
        socket: &mut dyn Socket,
    ) -> SessionResult<()>;
    fn on_close(self: Box<Self>, graceful: bool, context: server::SharedContext);
    fn on_capsule(
        &mut self, capsule: Capsule, context: &mut server::SharedContext,
    ) -> SessionResult<()>;

    fn on_stream_data(
        &mut self, context: &mut server::SharedContext,
    ) -> SessionResult<()> {
        loop {
            let capsule_stream = self.get_capsule_stream();
            match capsule_stream.on_data(context.peer) {
                Ok(Capsule::Datagram { payload }) =>
                    self.on_datagram(&payload, context)?,
                Ok(capsule) => {
                    info!("Received capsule: {:?}", capsule);
                    self.on_capsule(capsule, context)?;
                },
                Err(quiche::h3::Error::Done) => {
                    break;
                },
                Err(e) => {
                    return Err(e.into());
                },
            }
        }
        Ok(())
    }
}

fn check_capsule_stream_response_headers(
    headers: &[quiche::h3::Header], stream_open: bool,
    capsule_stream_active: bool,
) -> SessionResult<()> {
    if !is_positive_response(headers) {
        return Err(SessionError::RequestRejected);
    }
    if !stream_open {
        return Err(SessionError::IncompatibleResponse {
            description: "Capsule stream not opened".into(),
        });
    }
    if !has_capsule_protocol(headers) {
        return Err(SessionError::IncompatibleResponse {
            description: "Capsule stream not enabled in Response Header".into(),
        });
    }
    if capsule_stream_active {
        return Err(SessionError::ProtocolError {
            description:
                "Got response despite capsule stream already being active".into(),
        });
    }
    Ok(())
}

pub mod connect_ip;
pub mod connect_udp;
pub mod connect_ethernet;
// shared resources:
// - quic_aware_proxying mappings
// - [udp forwarder] (only at creation)
// - [ip forwarder]
// - socket (can use functions for that)
