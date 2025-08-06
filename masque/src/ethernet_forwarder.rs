use std::fmt::Debug;

use crate::identifier::StreamIdentifier;
use crate::tasks::CommonTask;
use crate::tasks::CommonTaskSender;

use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::io::ReadHalf;
use tokio::io::WriteHalf;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;
use tokio_tun::Tun;
use tokio_tun::TunBuilder;


#[derive(Default)]
pub struct EthernetProxy {
    tap: Option<tokio_tun::Tun>, // TAP device
    read_handle: Option<JoinHandle<()>>, // join handle of read_loop
    write_handle: Option<JoinHandle<()>>, // join handle of write_loop
    sender_to_tap: Option<UnboundedSender<Vec<u8>>>, // sender to write_loop
    mtu: Option<i32>,
}

impl Debug for EthernetProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EthernetProxy")
            .field("tap", &self.tap.as_ref().map(|t| t.name().to_string()))
            .finish()
    }
}

impl Drop for EthernetProxy {
    fn drop(&mut self) {
        if let Some(read_handle) = self.read_handle.take() {
            read_handle.abort();
        }
        if let Some(write_handle) = self.write_handle.take() {
            write_handle.abort();
        }
    }
}


impl EthernetProxy {
    pub fn set_mtu(&mut self, mtu: Option<i32>) {
        self.mtu = mtu;
    }

    pub fn on_close(&mut self, _stream_id: &StreamIdentifier) {

    }

    pub fn on_datagram(&self, datagram: &[u8], _stream_id: &StreamIdentifier) {
        debug!("got ethernet datagram");
        debug!("{:02X?}" ,datagram);

        match self.sender_to_tap.as_ref().unwrap().send(datagram.to_vec()) {
            Ok(_) => (),
            Err(e) =>
                error!("Sending IP packet to TAP device loop failed: {}", e),
        }
    }

    pub fn create_tap_device(
        &mut self, server: bool,
        sender: impl CommonTaskSender + 'static,
        stream_id: StreamIdentifier
    ) -> tokio_tun::result::Result<()> {
        let tun = TunBuilder::new()
            .tap(true)
            .packet_info(false)
            .mtu(if let Some(mtu) = self.mtu { mtu } else { 1200 })
            .up();
        let tap = if server {
            tun.name("")
        } else {
            tun.name("tap_client")
        };
        let tap = tap.try_build()?;
        info!("TAP device created.");
        let (reader, writer) = tokio::io::split(tap);
        let join_handle = tokio::spawn(tap_read_loop(
            reader,
            sender.clone(),
            stream_id
        ));
        self.read_handle = Some(join_handle);
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let join_handle = tokio::spawn(tap_write_loop(writer, receiver));
        self.write_handle = Some(join_handle);
        self.sender_to_tap = Some(sender);
        info!("Created TAP device and listening 'threads'");
        Ok(())
    }
}

async fn tap_write_loop(
    mut tap_writer: WriteHalf<Tun>, mut receiver: UnboundedReceiver<Vec<u8>>,
) {
    while let Some(packet) = receiver.recv().await {
        debug!("TAP: Proxy is sending packet of size: {}", packet.len());
        tap_writer.write_all(&packet).await.unwrap()
    }
}

async fn tap_read_loop<Sender: CommonTaskSender>(
    mut tap_reader: ReadHalf<Tun>,
    sender: Sender,
    stream_id: StreamIdentifier,
) {
    let mut buf = [0u8; 4000];
    loop {
        let n = tap_reader.read(&mut buf).await.unwrap();
        debug!("TAP: Proxy is receiving packet of size: {}", n);

        // get destination stream based on TAP device
        let (response_sender, _) = tokio::sync::oneshot::channel();
        sender.send_common_task(CommonTask::SendDatagram {
            response_sender,
            stream_id: stream_id.clone(),
            payload: buf[..n].into(),
        });
    }
}
