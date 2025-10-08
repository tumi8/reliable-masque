use std::fmt::Debug;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc::error::SendError;

use ip_network::IpNetwork;

use crate::capsule::capsules::ConnectionIdCapsule;
use crate::capsule::capsules::VirtualConnectionIdCapsule;
use quiche::h3::Header;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tokio::sync::oneshot::error::RecvError;
use tokio::sync::oneshot::Sender;
use tokio::time;

use crate::identifier::*;
use crate::layered_encryption;
use crate::session::connect_udp;
use crate::session::SessionError;
use crate::socket::LayeredSocket;

/// wrapper around unbounded receiver. Buffers received results before
/// forwarding them. Does NOT inform user of closed or unclosed channels. Simply
/// waits for ever in this case.
///
/// This is useful if we do not replace the channel at all and use it in a
/// select with other sources.
#[derive(Debug)]
pub struct ReadynessCheckableUnboundedReceiver<T> {
    receiver: UnboundedReceiver<T>,
    bufferd_value: Option<T>,
}

impl<T> From<UnboundedReceiver<T>> for ReadynessCheckableUnboundedReceiver<T> {
    fn from(receiver: UnboundedReceiver<T>) -> Self {
        Self {
            receiver,
            bufferd_value: None,
        }
    }
}

impl<T> ReadynessCheckableUnboundedReceiver<T> {
    /// blocks forever, if the sender closed the channel
    pub async fn ready(&mut self) {
        if self.bufferd_value.is_some() {
            return;
        }
        self.bufferd_value = self.receiver.recv().await;
        if self.bufferd_value.is_none() {
            time::sleep(Duration::MAX).await;
        }
    }

    pub fn try_recv(&mut self) -> Option<T> {
        match self.bufferd_value.take() {
            Some(t) => Some(t),
            None => self.receiver.try_recv().ok(),
        }
    }
}

/// DatagramPayload is a class to always allocate the same sized buffer for all
/// sent datagrams.
/// Potentially extended with custom allocator for more performant hot path.
/// Also has some space at the beginning of each payload to prepend context
/// identifiers or similar.
#[derive(Debug)]
pub struct DatagramPayload {
    payload: Vec<u8>,
    start_index: usize,
    end_index: usize,
}

const DATAGRAM_CONTEXT_SPACE: usize = 16;
impl DatagramPayload {
    pub fn new(size: usize) -> Self {
        Self {
            payload: vec![0; size + DATAGRAM_CONTEXT_SPACE],
            start_index: DATAGRAM_CONTEXT_SPACE,
            end_index: size + DATAGRAM_CONTEXT_SPACE,
        }
    }

    pub fn len(&self) -> usize {
        self.end_index - self.start_index
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn has_prepended_context(&self) -> bool {
        self.start_index < DATAGRAM_CONTEXT_SPACE
    }

    pub fn truncate_payload(&mut self, new_size: usize) {
        self.end_index = DATAGRAM_CONTEXT_SPACE + new_size;
    }

    fn prepend_varint(&mut self, varint: u64) {
        let len = octets::varint_len(varint);
        let mut b = octets::OctetsMut::with_slice(
            &mut self.payload[self.start_index - len..self.start_index],
        );
        b.put_varint(varint).unwrap();
        self.start_index -= len;
    }

    pub fn prepend_context_id(&mut self, context_id: u64) {
        if self.has_prepended_context() {
            warn!("DatagramPayload already has a context id prepended");
        }
        self.prepend_varint(context_id);
    }

    pub fn prepend_flow_id(&mut self, flow_id: u64) {
        self.prepend_varint(flow_id);
    }

    pub fn get_vec(self) -> Vec<u8> {
	self.as_ref().to_vec()
    }
}

impl AsRef<[u8]> for DatagramPayload {
    fn as_ref(&self) -> &[u8] {
        &self.payload[self.start_index..self.end_index]
    }
}

impl AsMut<[u8]> for DatagramPayload {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.payload[self.start_index..self.end_index]
    }
}
// impl From<Vec<u8>> for DatagramPayload {
//     fn from(payload: Vec<u8>) -> Self {
//         Self { payload }
//     }
// }

impl From<&[u8]> for DatagramPayload {
    fn from(payload: &[u8]) -> Self {
        let mut d = Self::new(payload.len());
        d.as_mut().copy_from_slice(payload);
        d
    }
}

pub type TaskResult<T> = Result<T, SessionError>;
type ConnId = ConnectionIdentifier;

pub trait GetRequestDataWriter: Send + Debug {
    fn write(&mut self, data: &[u8]);
}

#[derive(Debug)]
pub enum CommonTask {
    Close {
        response_sender: Sender<()>,
        conn_id: ConnId,
    },
    SendDatagram {
        response_sender: Sender<TaskResult<()>>,
        stream_id: StreamIdentifier,
        payload: DatagramPayload,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum QuicAwareInfo {
    Proxying(connect_udp::QuicAwareProxyingMode),
    Layered(layered_encryption::EncryptMode),
}

impl From<QuicAwareInfo> for connect_udp::QuicAwareProxyingMode {
    fn from(value: QuicAwareInfo) -> Self {
        match value {
            QuicAwareInfo::Proxying(mode) => mode,
            QuicAwareInfo::Layered(_) =>
                connect_udp::QuicAwareProxyingMode::Layered,
        }
    }
}

#[derive(Debug)]
pub enum ClientTask {
    CommonTask(CommonTask),
    Connect {
        response_sender: Sender<ConnId>,
        peer_addr: SocketAddr,
        domain: Option<String>,
    },
    Request {
        response_sender: Sender<u64>,
        conn_id: ConnId,
        headers: Vec<Header>,
    },
    GetRequest {
        response_sender: Sender<u64>,
        conn_id: ConnId,
        path: String,
        authority: String,
        data_writer: Box<dyn GetRequestDataWriter>,
    },
    ConnectUDP {
        response_sender: Sender<LayeredSocket>,
        conn_id: ConnId,
        path: String,
        quic_aware_info: QuicAwareInfo,
    },
    ConnectIP {
        response_sender: Sender<u64>,
        conn_id: ConnId,
        path: String,
        preferred_address_range: Option<IpNetwork>,
    },
    ConnectEthernet {
        response_sender: Sender<u64>,
        conn_id: ConnId,
        path: String,
    },
    H3Ready {
        response_sender: Sender<()>,
        conn_id: ConnId,
    },
    StreamTask {
        stream_id: StreamIdentifier,
        task: ClientStreamTask,
    },
}

#[derive(Debug)]
pub enum ClientStreamTask {
    RegisterClientCID {
        response_sender: Sender<TaskResult<ConnectionIdCapsule>>,
        registered_conn_id: ConnId,
        // I do not care which virtual_conn_id is created
        // virtual_conn_id: ConnId,
    },
    RegisterTargetCID {
        response_sender: Sender<TaskResult<VirtualConnectionIdCapsule>>,
        registered_conn_id: ConnId,
    },
}

#[derive(Debug)]
pub enum ServerTask {
    CommonTask(CommonTask),
}

#[derive(Debug)]
pub enum TaskError {
    RecvError(RecvError),
    SendError,
}

impl From<RecvError> for TaskError {
    fn from(e: RecvError) -> Self {
        Self::RecvError(e)
    }
}

impl<T> From<SendError<T>> for TaskError {
    fn from(_e: SendError<T>) -> Self {
        Self::SendError
    }
}

type RecvResult<T> = Result<T, TaskError>;

#[derive(Debug, Clone)]
pub struct ServerTaskSender {
    task_sender: UnboundedSender<ServerTask>,
}

#[derive(Debug, Clone)]
pub struct ClientTaskSender {
    task_sender: UnboundedSender<ClientTask>,
}

impl ServerTaskSender {
    pub fn new(task_sender: UnboundedSender<ServerTask>) -> Self {
        Self { task_sender }
    }
}

pub trait CommonTaskSender: Clone + Send {
    /// send a common task without waiting for the answer
    fn send_common_task(&self, task: CommonTask);
}

impl CommonTaskSender for ServerTaskSender {
    fn send_common_task(&self, task: CommonTask) {
        self.task_sender.send(ServerTask::CommonTask(task)).unwrap();
    }
}

impl CommonTaskSender for ClientTaskSender {
    fn send_common_task(&self, task: CommonTask) {
        self.task_sender.send(ClientTask::CommonTask(task)).unwrap();
    }
}

macro_rules! send {
    ($self:expr, $task_type:ident, $task_name:ident  $(, $task_args:ident )*) => {{
        let (response_sender, response_rx) = oneshot::channel();
        $self.task_sender.send($task_type::$task_name {
            response_sender,
            $(
                $task_args,
            )*
        })?;
        Ok(response_rx.await?)
    }};
}

macro_rules! send_common {
    ($self:expr, $task_type:ident, $task_name:ident  $(, $task_args:ident )*) => {{
        let (response_sender, response_rx) = oneshot::channel();
        $self.task_sender.send($task_type::CommonTask(CommonTask::$task_name {
            response_sender,
            $(
                $task_args,
            )*
        }))?;
        Ok(response_rx.await?)
    }};
}

#[allow(unused)]
macro_rules! send_stream {
    ($self:expr, $task_type:ident, $task_name:ident, $conn_id:ident, $stream_id:ident  $(, $task_args:ident )*) => {{
        let (response_sender, response_rx) = oneshot::channel();
        $self.task_sender.send($task_type::StreamTask {
            $conn_id,
            $stream_id,
            task: ClientStreamTask::$task_name {
                response_sender,
                $(
                    $task_args,
                )*
            }
        }).unwrap();
        response_rx.await
    }};
}

impl ClientTaskSender {
    pub fn new(task_sender: UnboundedSender<ClientTask>) -> Self {
        Self { task_sender }
    }

    pub async fn send_dgram(
        &mut self, stream_id: StreamIdentifier, payload: DatagramPayload,
    ) -> RecvResult<TaskResult<()>> {
        send_common!(self, ClientTask, SendDatagram, stream_id, payload)
    }

    pub async fn close_connection(&mut self, conn_id: ConnId) -> RecvResult<()> {
        send_common!(self, ClientTask, Close, conn_id)
    }

    pub async fn connect(
        &mut self, peer_addr: SocketAddr, domain: Option<String>,
    ) -> RecvResult<ConnId> {
        send!(self, ClientTask, Connect, peer_addr, domain)
    }

    pub async fn request(
        &mut self, conn_id: ConnId, headers: Vec<Header>,
    ) -> RecvResult<u64> {
        send!(self, ClientTask, Request, conn_id, headers)
    }

    pub async fn get_request(
        &mut self, conn_id: ConnId, path: String, authority: String,
        data_writer: Box<dyn GetRequestDataWriter>,
    ) -> RecvResult<u64> {
        send!(
            self,
            ClientTask,
            GetRequest,
            conn_id,
            path,
            authority,
            data_writer
        )
    }

    pub async fn connect_udp(
        &mut self, conn_id: ConnId, path: String, quic_aware_info: QuicAwareInfo,
    ) -> RecvResult<LayeredSocket> {
        send!(self, ClientTask, ConnectUDP, conn_id, path, quic_aware_info)
    }

    pub async fn connect_ip(
        &mut self, conn_id: ConnId, path: String,
        preferred_address_range: Option<IpNetwork>,
    ) -> RecvResult<u64> {
        send!(
            self,
            ClientTask,
            ConnectIP,
            conn_id,
            path,
            preferred_address_range
        )
    }

    pub async fn connect_ethernet(
        &mut self, conn_id: ConnId, path: String,
    ) -> RecvResult<u64> {
        send!(
            self,
            ClientTask,
            ConnectEthernet,
            conn_id,
            path
        )
    }


    pub async fn h3_ready(&mut self, conn_id: ConnId) -> RecvResult<()> {
        send!(self, ClientTask, H3Ready, conn_id)
    }
}
