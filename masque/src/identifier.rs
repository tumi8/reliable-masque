use std::borrow::Borrow;
use std::fmt::Display;
use std::str::FromStr;

use quiche::ConnectionId;
use quiche::MAX_CONN_ID_LEN;
use ring::rand::*;
use serde::Deserialize;
use serde::Serialize;

/// Connection identifier, using the bytes type to avoid copying.
/// Represents identical information to quiche::ConnectionId.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionIdentifier {
    conn_id: bytes::Bytes,
}

impl Display for ConnectionIdentifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.conn_id))
    }
}

impl FromStr for ConnectionIdentifier {
    type Err = hex::FromHexError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let conn_id = hex::decode(s)?;
        Ok(Self {
            conn_id: conn_id.into(),
        })
    }
}

impl Serialize for ConnectionIdentifier {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(format!("{}", self).as_str())
    }
}

impl<'de> Deserialize<'de> for ConnectionIdentifier {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ConnectionIdentifier;

            fn expecting(
                &self, formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str(
                    "a string containing a hex-encoded connection identifier",
                )
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                ConnectionIdentifier::from_str(s)
                    .map_err(serde::de::Error::custom)
            }
        }
        deserializer.deserialize_string(Visitor)
    }
}

impl<'a> From<ConnectionId<'a>> for ConnectionIdentifier {
    fn from(conn_id: ConnectionId) -> Self {
        let vec: Vec<u8> = conn_id.into();
        Self {
            conn_id: vec.into(),
        }
    }
}

impl From<ConnectionIdentifier> for ConnectionId<'static> {
    fn from(conn_id: ConnectionIdentifier) -> Self {
        let vec: Vec<u8> = conn_id.conn_id.into();
        Self::from(vec)
    }
}

impl From<Vec<u8>> for ConnectionIdentifier {
    fn from(conn_id: Vec<u8>) -> Self {
        Self {
            conn_id: conn_id.into(),
        }
    }
}

impl From<ConnectionIdentifier> for Vec<u8> {
    fn from(conn_id: ConnectionIdentifier) -> Self {
        conn_id.conn_id.to_vec()
    }
}

impl Borrow<[u8]> for ConnectionIdentifier {
    fn borrow(&self) -> &[u8] {
        self.conn_id.borrow()
    }
}

impl AsRef<[u8]> for ConnectionIdentifier {
    fn as_ref(&self) -> &[u8] {
        self.conn_id.as_ref()
    }
}

impl ConnectionIdentifier {
    pub fn random() -> Self {
        let mut conn_id = vec![42; MAX_CONN_ID_LEN];
        SystemRandom::new().fill(&mut conn_id).unwrap();
        Self::from(conn_id)
    }
}

/// StreamIdentifier is a unique identifier for a stream in a connection.
/// Uses ConnectionIdentifier and stream ID and avoids copying.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub struct StreamIdentifier {
    conn_id: ConnectionIdentifier,
    stream_id: u64,
}

impl StreamIdentifier {
    pub fn new(conn_id: ConnectionIdentifier, stream_id: u64) -> Self {
        Self { conn_id, stream_id }
    }

    pub fn get_conn_id(&self) -> &ConnectionIdentifier {
        &self.conn_id
    }

    pub fn clone_conn_id(&self) -> ConnectionIdentifier {
        self.conn_id.clone()
    }

    pub fn get_stream_id(&self) -> u64 {
        self.stream_id
    }

    pub fn get_flow_id(&self) -> u64 {
        self.stream_id / 4
    }
}
