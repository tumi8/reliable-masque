use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;

use crate::capsule::capsules::ConnectionIdCapsule;
use crate::capsule::capsules::ConnectionIdCapsuleType;
use crate::capsule::capsules::VirtualConnectionIdCapsule;
use serde::Deserialize;
use serde::Serialize;
use std::io::Write;
use tokio::sync::oneshot::Sender;

use crate::identifier::*;
use crate::layered_encryption::LayeredEncryptionKey;
use crate::layered_encryption::LayeredEncryptionKeys;
use crate::tasks::TaskResult;

type TaskResultSender<T> = Sender<TaskResult<T>>;

#[derive(Debug, Serialize, Deserialize)]
pub struct QuicAwareConnIDMappings {
    /// Connection ID of the connection using these mappings
    mapping_id: usize,
    /// File to log the mappings to
    #[serde(skip)]
    log_file: Option<String>,
    /// Maps the actual connection ID to the virtual connection ID.
    // StreamIdentifier is only used as verification. As the Connection ID should
    // uniquely identify a mapping.
    id_to_virtual_id: HashMap<
        ConnectionIdentifier,
        (
            StreamIdentifier,
            ConnectionIdentifier,
            Option<Arc<LayeredEncryptionKey>>,
        ),
    >,
    /// Maps the received virtual connection ID to the actual connection ID
    virtual_id_to_id: HashMap<
        ConnectionIdentifier,
        (
            StreamIdentifier,
            ConnectionIdentifier,
            Option<Arc<LayeredEncryptionKey>>,
        ),
    >,

    /// remember the mapping keys per stream to be able to easily remove them
    /// when the stream is closed
    #[serde(skip)]
    stream_to_mapping_keys: HashMap<StreamIdentifier, Vec<ConnectionIdentifier>>,
}

impl Default for QuicAwareConnIDMappings {
    fn default() -> Self {
        static mut MAPPING_COUNT: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let mapping_id = unsafe {
            MAPPING_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        };
        Self {
            mapping_id,
            log_file: None,
            id_to_virtual_id: Default::default(),
            virtual_id_to_id: Default::default(),
            stream_to_mapping_keys: Default::default(),
        }
    }
}

impl QuicAwareConnIDMappings {
    pub fn id(&self) -> usize {
        self.mapping_id
    }

    #[inline]
    pub fn get_virtual_id<'a, C: ?Sized>(
        &'a self, stream_id: &StreamIdentifier, conn_id: &C,
    ) -> Option<(
        &'a ConnectionIdentifier,
        &'a Option<Arc<LayeredEncryptionKey>>,
    )>
    where
        ConnectionIdentifier: Borrow<C>,
        C: Hash + Eq,
    {
        let (stream_id_lookup, conn_id, key) =
            self.id_to_virtual_id.get(conn_id)?;
        if stream_id != stream_id_lookup {
            warn!(
                "Recieved connection ID on unexpected stream: {:?} != {:?}",
                stream_id, stream_id_lookup
            );
            None
        } else {
            Some((conn_id, key))
        }
    }

    pub fn get_virtual_id_unverified<'a, C: ?Sized>(
        &'a self, conn_id: &C,
    ) -> Option<(
        &'a ConnectionIdentifier,
        &'a Option<Arc<LayeredEncryptionKey>>,
    )>
    where
        ConnectionIdentifier: Borrow<C>,
        C: Hash + Eq,
    {
        let (_stream_id_lookup, conn_id, key) =
            self.id_to_virtual_id.get(conn_id)?;
        Some((conn_id, key))
    }

    #[inline]
    pub fn get_actual_id<'a>(
        &'a self, virtual_id: &'a ConnectionIdentifier,
    ) -> Option<&'a (
        StreamIdentifier,
        ConnectionIdentifier,
        Option<Arc<LayeredEncryptionKey>>,
    )> {
        self.virtual_id_to_id.get(virtual_id)
    }

    fn log_update(&self) -> Result<(), std::io::Error> {
        if let Some(log_file) = &self.log_file {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(log_file)?;
            file.write_fmt(format_args!("{}\n", serde_json::to_string(self)?))?;
        }
        Ok(())
    }

    pub fn log_file(&mut self, log_file: String) {
        self.log_file = Some(log_file);
    }

    /// add virtual to actual id mappings for server side mappings
    pub fn add_virtual_id_to_id(
        &mut self, virtual_id: ConnectionIdentifier,
        actual_id: ConnectionIdentifier, stream_id: StreamIdentifier,
        key: Option<Arc<LayeredEncryptionKeys>>,
    ) {
        self.virtual_id_to_id.insert(
            virtual_id.clone(),
            (
                stream_id.clone(),
                actual_id.clone(),
                key.map(|k| k.client_to_target.clone()),
            ),
        );
        self.add_stream_mapping(stream_id, virtual_id.clone());
    }

    /// add actual to virtual id mappings for server side mappings
    pub fn add_id_to_virtual_id(
        &mut self, actual_id: ConnectionIdentifier,
        virtual_id: ConnectionIdentifier, stream_id: StreamIdentifier,
        key: Option<Arc<LayeredEncryptionKeys>>,
    ) {
        self.id_to_virtual_id.insert(
            actual_id.clone(),
            (
                stream_id.clone(),
                virtual_id.clone(),
                key.map(|k| k.target_to_client.clone()),
            ),
        );
        self.add_stream_mapping(stream_id, actual_id);
    }

    fn add_stream_mapping(
        &mut self, stream_id: StreamIdentifier, conn_id: ConnectionIdentifier,
    ) {
        if let Err(e) = self.log_update() {
            error!("Failed to log mapping update: {}", e);
        }
        if let Some(conn_ids) = self.stream_to_mapping_keys.get_mut(&stream_id) {
            conn_ids.push(conn_id);
        } else {
            self.stream_to_mapping_keys.insert(stream_id, vec![conn_id]);
        }
    }

    pub fn remove_stream_mappings(&mut self, stream_id: &StreamIdentifier) {
        if let Some(conn_ids) = self.stream_to_mapping_keys.remove(stream_id) {
            for conn_id in conn_ids {
                // FIXME:
                // technically, I would need seperate lists of mappings to be 100%
                // sure, that no mapping is accidentally removed
                // (dest CID can be the same as source CID of
                // another mapping)
                // But this is very unlikely, so I will ignore it for now
                self.id_to_virtual_id.remove(&conn_id);
                self.virtual_id_to_id.remove(&conn_id);
            }
        } else {
            info!(
                "No mappings found for stream {:?}. Removing nothing.",
                stream_id
            );
        }
    }
}

#[derive(Debug, Default)]
pub struct QuicAwareClientMappings {
    base: QuicAwareConnIDMappings,
    target_id_waiting: HashMap<
        ConnectionIdentifier,
        TaskResultSender<VirtualConnectionIdCapsule>,
    >,
    client_id_waiting: HashMap<
        (StreamIdentifier, ConnectionIdentifier),
        (ConnectionIdentifier, TaskResultSender<ConnectionIdCapsule>),
    >,
}

impl QuicAwareClientMappings {
    pub fn base(&self) -> &QuicAwareConnIDMappings {
        &self.base
    }

    pub fn log_file(&mut self, log_file: String) {
        self.base.log_file(log_file);
    }

    pub fn register_client_cid(
        &mut self, stream_id: StreamIdentifier, client_id: ConnectionIdentifier,
        virtual_client_id: ConnectionIdentifier,
        response_sender: TaskResultSender<ConnectionIdCapsule>,
    ) {
        self.client_id_waiting
            .insert((stream_id, client_id), (virtual_client_id, response_sender));
    }

    pub fn register_target_cid(
        &mut self, target_conn_id: ConnectionIdentifier,
        response_sender: TaskResultSender<VirtualConnectionIdCapsule>,
    ) {
        self.target_id_waiting
            .insert(target_conn_id, response_sender);
    }

    // the base class assumes keys for server mappings and assigns them
    // accordingly
    // So, for the client we swap them
    fn swap_keys_for_registration(
        keys: Option<Arc<LayeredEncryptionKeys>>,
    ) -> Option<Arc<LayeredEncryptionKeys>> {
        keys.map(|k| {
            Arc::new(LayeredEncryptionKeys {
                client_to_target: k.target_to_client.clone(),
                target_to_client: k.client_to_target.clone(),
            })
        })
    }

    pub fn ack_client(
        &mut self, stream_id: StreamIdentifier, conn_id: ConnectionIdCapsule,
        keys: Option<Arc<LayeredEncryptionKeys>>,
    ) {
        assert_eq!(conn_id.id_type, ConnectionIdCapsuleType::AckClientCID);
        if let Some((virtual_conn_id, sender)) = self
            .client_id_waiting
            .remove(&(stream_id.clone(), conn_id.connection_id.clone().into()))
        {
            self.base.add_virtual_id_to_id(
                virtual_conn_id,
                conn_id.connection_id.clone().into(),
                stream_id,
                Self::swap_keys_for_registration(keys),
            );
            sender.send(Ok(conn_id)).ok();
        } else {
            warn!("Received unexpected ACK for client CID: {:?}", conn_id);
        }
    }

    pub fn ack_target(
        &mut self, stream_id: StreamIdentifier,
        virt_conn_id_capsule: VirtualConnectionIdCapsule,
        keys: Option<Arc<LayeredEncryptionKeys>>,
    ) {
        assert_eq!(
            virt_conn_id_capsule.id_type,
            ConnectionIdCapsuleType::AckTargetCID
        );
        let virt_conn_id_ref: &[u8] = virt_conn_id_capsule.connection_id.as_ref();
        if let Some(sender) = self.target_id_waiting.remove(virt_conn_id_ref) {
            self.base.add_id_to_virtual_id(
                virt_conn_id_capsule.connection_id.clone().into(),
                virt_conn_id_capsule.virtual_connection_id.clone().into(),
                stream_id,
                Self::swap_keys_for_registration(keys),
            );
            sender.send(Ok(virt_conn_id_capsule)).ok();
        } else {
            warn!(
                "Received unexpected ACK for client CID: {:?}",
                virt_conn_id_capsule
            );
        }
    }

    #[inline]
    pub fn remove_stream_mappings(&mut self, stream_id: &StreamIdentifier) {
        self.base.remove_stream_mappings(stream_id);
    }
}
