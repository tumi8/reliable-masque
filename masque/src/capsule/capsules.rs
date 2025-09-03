use octets::varint_len;
use octets::Octets;
use octets::OctetsMut;
use quiche::h3::Error;
use quiche::h3::Result;
use quiche::ConnectionId;
use std::convert::TryFrom;
use std::convert::TryInto;
use std::fmt::Debug;
use std::net::IpAddr;

pub(crate) type CapsuleFrameType = u64;

const CAPSULE_FRAME_TYPE_DATA: CapsuleFrameType = 0x0;
const CAPSULE_FRAME_TYPE_ADDRESS_ASSIGN: CapsuleFrameType = 0x1eca6a00;
const CAPSULE_FRAME_TYPE_ADDRESS_REQUEST: CapsuleFrameType = 0x1eca6a01;
const CAPSULE_FRAME_TYPE_ROUTE_ADVERTISMENT: CapsuleFrameType = 0x1eca6a02;

const CAPSULE_FRAME_TYPE_REGISTER_CLIENT_CID: CapsuleFrameType = 0xffe300;
const CAPSULE_FRAME_TYPE_REGISTER_TARGET_CID: CapsuleFrameType = 0xffe301;
const CAPSULE_FRAME_TYPE_ACK_CLIENT_CID: CapsuleFrameType = 0xffe302;
const CAPSULE_FRAME_TYPE_ACK_TARGET_CID: CapsuleFrameType = 0xffe303;
const CAPSULE_FRAME_TYPE_CLOSE_CLIENT_CID: CapsuleFrameType = 0xffe304;
const CAPSULE_FRAME_TYPE_CLOSE_TARGET_CID: CapsuleFrameType = 0xffe305;

// use these capsule types for now. Can be udpated in the future
const CAPSULE_FRAME_TYPE_KEY_AGREEMENT_REQUEST: CapsuleFrameType = 0xdfdf000;
const CAPSULE_FRAME_TYPE_KEY_AGREEMENT_RESPONSE: CapsuleFrameType = 0xdfdf001;

/// Stream Types for Capsule Streams.
/// For now, only ConnectIP and ConnectUDP exist.
///
/// Webtransport also uses the capsule protocol and might be extended in the
/// future
///
/// Except for Data capsules, only connect ip defines new capsule types:
#[derive(Debug)]
pub enum CapsuleStreamType {
    /// Connect UDP capsule stream. See https://www.rfc-editor.org/info/rfc9298
    ConnectUDP,
    /// Connect IP capsule stream. See https://datatracker.ietf.org/doc/draft-ietf-masque-connect-ip/04/
    ConnectIP,
    /// Connect ETHERNET capsule stream
    ConnectEthernet,
}

fn decode_ipaddr(ip_version: u8, b: &mut Octets) -> Result<IpAddr> {
    Ok(match ip_version {
        4 => IpAddr::V4(b.get_u32()?.into()),
        6 => {
            let bytes: &[u8] = b.get_bytes(16)?.buf();
            let b: [u8; 16] = bytes.try_into().unwrap();
            IpAddr::V6(b.into())
        },
        _ => return Err(Error::FrameError),
    })
}

fn encode_ipaddr(ip_addr: &IpAddr, b: &mut OctetsMut) -> Result<()> {
    match ip_addr {
        IpAddr::V4(a) => b.put_bytes(&a.octets()),
        IpAddr::V6(a) => b.put_bytes(&a.octets()),
    }?;
    Ok(())
}

/// Address definition as used in the RequestAddress and Address Assign
/// Capsules.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Address {
    /// Identification for the request or response.
    pub request_id: u64,
    /// IP version. Must be either 4 or 6 for IPv4 or IPv6
    pub ip_version: u8,
    /// Requested or assigned IP address. The IP version must be identical to
    /// the ip_version field.
    pub ip_address: IpAddr,
    /// Length of the subnet mask of the assigned address space
    pub ip_prefix_len: u8,
}

impl Default for Address {
    fn default() -> Self {
        Self {
            request_id: Default::default(),
            ip_version: 4,
            ip_address: IpAddr::V4(0.into()),
            ip_prefix_len: Default::default(),
        }
    }
}

impl From<IpAddr> for Address {
    fn from(ip_addr: IpAddr) -> Self {
        Self {
            request_id: Default::default(),
            ip_version: match ip_addr {
                IpAddr::V4(_) => 4,
                IpAddr::V6(_) => 6,
            },
            ip_address: ip_addr,
            ip_prefix_len: match ip_addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            },
        }
    }
}

impl Address {
    fn decode(&mut self, b: &mut Octets) -> Result<()> {
        self.request_id = b.get_varint()?;
        self.ip_version = b.get_u8()?;
        self.ip_address = decode_ipaddr(self.ip_version, b)?;
        self.ip_prefix_len = b.get_u8()?;
        Ok(())
    }

    fn decode_sequence(b: &mut Octets) -> Result<Vec<Self>> {
        let mut addresses = Vec::new();
        while b.off() < b.len() {
            let mut address = Self::default();
            address.decode(b)?;
            addresses.push(address);
        }
        Ok(addresses)
    }

    fn encode(&self, b: &mut OctetsMut) -> Result<()> {
        b.put_varint(self.request_id)?;
        b.put_u8(self.ip_version)?;
        encode_ipaddr(&self.ip_address, b)?;
        b.put_u8(self.ip_prefix_len)?;
        Ok(())
    }

    fn byte_len(&self) -> usize {
        octets::varint_len(self.request_id) +
            1 +
            1 +
            match self.ip_address {
                IpAddr::V4(_) => 4,
                IpAddr::V6(_) => 16,
            }
    }
}

/// Address Range as used in the RouteAdvertisment Capsule
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AddressRange {
    /// IP version. Must be either 4 or 6 for IPv4 or IPv6
    pub ip_version: u8,
    /// Start of the IP address range. Type must match the ip_version field.
    pub start_address: IpAddr,
    /// End of the IP address range. Type must match the ip_version field.
    pub end_address: IpAddr,
    /// Protocol after (as layer 4) the IP header. Set to to allow any protocol.
    pub ip_protocol: u8,
}

impl Default for AddressRange {
    fn default() -> Self {
        Self {
            ip_version: 4,
            start_address: IpAddr::V4(0.into()),
            end_address: IpAddr::V4(0xffffffff.into()),
            ip_protocol: Default::default(),
        }
    }
}

impl AddressRange {
    fn decode(&mut self, b: &mut Octets) -> Result<()> {
        self.ip_version = b.get_u8()?;
        if !(self.ip_version == 4 || self.ip_version == 6) {
            return Err(Error::FrameError);
        }
        self.start_address = decode_ipaddr(self.ip_version, b)?;
        self.end_address = decode_ipaddr(self.ip_version, b)?;
        self.ip_protocol = b.get_u8()?;
        Ok(())
    }

    fn decode_sequence(b: &mut Octets) -> Result<Vec<Self>> {
        let mut ranges = Vec::new();
        while b.off() < b.len() {
            let mut address_range = Self::default();
            address_range.decode(b)?;
            ranges.push(address_range);
        }
        Ok(ranges)
    }

    fn encode(&self, b: &mut OctetsMut) -> Result<()> {
        b.put_u8(self.ip_version)?;
        encode_ipaddr(&self.start_address, b)?;
        encode_ipaddr(&self.end_address, b)?;
        b.put_u8(self.ip_protocol)?;
        Ok(())
    }

    fn byte_len(&self) -> usize {
        2 * match self.start_address {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 16,
        } + 1 +
            1
    }
}

/// Capsule types as defined in https://www.rfc-editor.org/info/rfc9297
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Capsule {
    /// Datagram Capsule for carrying datagrams in a reliable way.
    Datagram {
        /// Payload
        payload: Vec<u8>,
    },
    // connect-ip capsules
    /// Address Request for a peer of a connect-ip stream.
    AddressRequest {
        /// List of requested addresses.
        addresses: Vec<Address>,
    },
    /// Address Assignment for a peer of a connect-ip stream.
    AddressAssign {
        /// List of assigned addresses
        addresses: Vec<Address>,
    },
    /// Route Advertisement for a peer of a connect-ip stream.
    RouteAdvertisment {
        /// List of assigned addresses.
        /// Always carries the complete list of active routes.
        /// Missing routes must be considered deleted.
        routes: Vec<AddressRange>,
    },
    // quic-aware proxying capsules
    /// Used for requesting or closing a virtual connection ID for quic-aware
    /// proxying.
    ConnId(ConnectionIdCapsule),
    /// Used for inforing about a virtual connection ID for quic-aware
    /// proxying.
    VirtualConnId(VirtualConnectionIdCapsule),
    /// Key Agreement Request Capsule for negotiating a shared secret.
    KeyAgreementRequest {
        /// Bytes of the key agreement material.
        key_agreement_material: Vec<u8>,
    },
    /// Key Agreement Request Capsule for negotiating a shared secret.
    KeyAgreementResponse {
        /// Bytes of the key agreement material.
        key_agreement_material: Vec<u8>,
    },
    /// Fallback capusle for unkown capsules.
    Unknown {
        /// capsule type
        raw_type: u64,
        /// raw payload
        payload: Vec<u8>,
    },
}

/// Types used for quic-aware proxing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnectionIdCapsuleType {
    ///
    RegisterClientCID,
    ///
    RegisterTargetCID,
    ///
    AckClientCID,
    ///
    AckTargetCID,
    ///
    CloseClientCID,
    ///
    CloseTargetCID,
}

impl From<ConnectionIdCapsuleType> for u64 {
    fn from(t: ConnectionIdCapsuleType) -> Self {
        match t {
            ConnectionIdCapsuleType::RegisterClientCID =>
                CAPSULE_FRAME_TYPE_REGISTER_CLIENT_CID,
            ConnectionIdCapsuleType::RegisterTargetCID =>
                CAPSULE_FRAME_TYPE_REGISTER_TARGET_CID,
            ConnectionIdCapsuleType::AckClientCID =>
                CAPSULE_FRAME_TYPE_ACK_CLIENT_CID,
            ConnectionIdCapsuleType::AckTargetCID =>
                CAPSULE_FRAME_TYPE_ACK_TARGET_CID,
            ConnectionIdCapsuleType::CloseClientCID =>
                CAPSULE_FRAME_TYPE_CLOSE_CLIENT_CID,
            ConnectionIdCapsuleType::CloseTargetCID =>
                CAPSULE_FRAME_TYPE_CLOSE_TARGET_CID,
        }
    }
}

impl TryFrom<u64> for ConnectionIdCapsuleType {
    type Error = Error;

    fn try_from(value: u64) -> std::result::Result<Self, Self::Error> {
        match value {
            CAPSULE_FRAME_TYPE_REGISTER_CLIENT_CID =>
                Ok(ConnectionIdCapsuleType::RegisterClientCID),
            CAPSULE_FRAME_TYPE_REGISTER_TARGET_CID =>
                Ok(ConnectionIdCapsuleType::RegisterTargetCID),
            CAPSULE_FRAME_TYPE_ACK_CLIENT_CID =>
                Ok(ConnectionIdCapsuleType::AckClientCID),
            CAPSULE_FRAME_TYPE_ACK_TARGET_CID =>
                Ok(ConnectionIdCapsuleType::AckTargetCID),
            CAPSULE_FRAME_TYPE_CLOSE_CLIENT_CID =>
                Ok(ConnectionIdCapsuleType::CloseClientCID),
            CAPSULE_FRAME_TYPE_CLOSE_TARGET_CID =>
                Ok(ConnectionIdCapsuleType::CloseTargetCID),
            _ => Err(Error::FrameError),
        }
    }
}

/// Capsule type for quic-aware connect-udp as defined in https://datatracker.ietf.org/doc/draft-pauly-masque-quic-proxy/
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionIdCapsule {
    /// type of the connection id capsule.
    pub id_type: ConnectionIdCapsuleType,
    /// the connection id
    pub connection_id: Vec<u8>,
}

impl Debug for ConnectionIdCapsule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionIdCapsule")
            .field("id_type", &self.id_type)
            .field(
                "connection_id",
                &ConnectionId::from_ref(&self.connection_id),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
/// Capsule type for quic-aware connect-udp as defined in https://datatracker.ietf.org/doc/draft-pauly-masque-quic-proxy/
pub struct VirtualConnectionIdCapsule {
    /// type of the connection id capsule.
    pub id_type: ConnectionIdCapsuleType,
    /// the connection id
    pub connection_id: Vec<u8>,
    /// the mapping to a virtual connection id
    pub virtual_connection_id: Vec<u8>,
    /// reset token used to terminate the end to end connection on problems
    pub stateless_reset_token: Vec<u8>,
}

impl Debug for VirtualConnectionIdCapsule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualConnectionIdCapsule")
            .field("id_type", &self.id_type)
            .field(
                "connection_id",
                &ConnectionId::from_ref(&self.connection_id),
            )
            .field(
                "virtual_connection_id",
                &ConnectionId::from_ref(&self.virtual_connection_id),
            )
            .field("stateless_reset_token", &self.stateless_reset_token)
            .finish()
    }
}

impl VirtualConnectionIdCapsule {
    fn from_octets(frame_type: u64, b: &mut Octets) -> Result<Self> {
        let connection_id_len = b.get_varint()?;
        let connection_id = b.get_bytes(connection_id_len as usize)?;
        let virtual_connection_id_len = b.get_varint()?;
        let virtual_connection_id =
            b.get_bytes(virtual_connection_id_len as usize)?;
        let stateless_reset_token_len = b.get_varint()?;
        let stateless_reset_token =
            b.get_bytes(stateless_reset_token_len as usize)?;
        Ok(Self {
            id_type: ConnectionIdCapsuleType::try_from(frame_type)?,
            connection_id: connection_id.to_vec(),
            virtual_connection_id: virtual_connection_id.to_vec(),
            stateless_reset_token: stateless_reset_token.to_vec(),
        })
    }
}

// they follow Capsule Protocol encoding
impl Capsule {
    /// Get the type of the capsule
    pub fn get_type(&self) -> CapsuleFrameType {
        match self {
            Self::Datagram { .. } => CAPSULE_FRAME_TYPE_DATA,
            Self::AddressAssign { .. } => CAPSULE_FRAME_TYPE_ADDRESS_ASSIGN,
            Self::AddressRequest { .. } => CAPSULE_FRAME_TYPE_ADDRESS_REQUEST,
            Self::RouteAdvertisment { .. } =>
                CAPSULE_FRAME_TYPE_ROUTE_ADVERTISMENT,
            Self::ConnId(ConnectionIdCapsule { id_type, .. }) =>
                u64::from(*id_type),
            Self::VirtualConnId(VirtualConnectionIdCapsule {
                id_type, ..
            }) => u64::from(*id_type),
            Self::KeyAgreementRequest { .. } =>
                CAPSULE_FRAME_TYPE_KEY_AGREEMENT_REQUEST,
            Self::KeyAgreementResponse { .. } =>
                CAPSULE_FRAME_TYPE_KEY_AGREEMENT_RESPONSE,
            Self::Unknown { raw_type, .. } => *raw_type,
        }
    }

    /// Get the length of the payload of the capsule
    pub fn content_length(&self) -> u64 {
        match self {
            Self::Datagram { payload } => payload.len() as u64,
            Self::AddressAssign { addresses } =>
                addresses.iter().map(|a| a.byte_len() as u64).sum(),
            Self::AddressRequest { addresses } =>
                addresses.iter().map(|a| a.byte_len() as u64).sum(),
            Self::RouteAdvertisment { routes } =>
                routes.iter().map(|a| a.byte_len() as u64).sum(),
            Self::ConnId(ConnectionIdCapsule { connection_id, .. }) =>
                connection_id.len() as u64,
            Self::VirtualConnId(VirtualConnectionIdCapsule {
                connection_id,
                virtual_connection_id,
                stateless_reset_token,
                ..
            }) =>
                (octets::varint_len(connection_id.len() as u64) +
                    octets::varint_len(virtual_connection_id.len() as u64) +
                    octets::varint_len(stateless_reset_token.len() as u64) +
                    connection_id.len() +
                    virtual_connection_id.len() +
                    stateless_reset_token.len()) as u64,
            Self::KeyAgreementRequest {
                key_agreement_material,
            } => key_agreement_material.len() as u64,
            Self::KeyAgreementResponse {
                key_agreement_material,
            } => key_agreement_material.len() as u64,
            Self::Unknown { payload, .. } => payload.len() as u64,
        }
    }

    /// Get the total length of the capsule (header + payload)
    pub fn total_length(&self) -> usize {
        varint_len(self.get_type()) +
            varint_len(self.content_length()) +
            self.content_length() as usize
    }

    /// Serialize the capsule into the given buffer.
    pub fn to_bytes(&self, b: &mut OctetsMut) -> Result<usize> {
        let before = b.cap();
        b.put_varint(self.get_type())?;
        b.put_varint(self.content_length())?;
        match self {
            Self::Datagram { payload } => {
                b.put_bytes(payload)?;
            },
            Self::AddressAssign { addresses } =>
                for addr in addresses.iter() {
                    addr.encode(b)?;
                },
            Self::AddressRequest { addresses } =>
                for addr in addresses.iter() {
                    addr.encode(b)?;
                },
            Self::RouteAdvertisment { routes } =>
                for route in routes {
                    route.encode(b)?;
                },
            Self::ConnId(ConnectionIdCapsule { connection_id, .. }) => {
                b.put_bytes(connection_id)?;
            },
            Self::VirtualConnId(VirtualConnectionIdCapsule {
                connection_id,
                virtual_connection_id,
                stateless_reset_token,
                ..
            }) => {
                b.put_varint(connection_id.len() as u64)?;
                b.put_bytes(connection_id)?;
                b.put_varint(virtual_connection_id.len() as u64)?;
                b.put_bytes(virtual_connection_id)?;
                b.put_varint(stateless_reset_token.len() as u64)?;
                b.put_bytes(stateless_reset_token)?;
            },
            Self::KeyAgreementRequest {
                key_agreement_material,
            } => {
                b.put_bytes(key_agreement_material)?;
            },
            Self::KeyAgreementResponse {
                key_agreement_material,
            } => {
                b.put_bytes(key_agreement_material)?;
            },
            Self::Unknown { raw_type, payload } => {
                b.put_varint(*raw_type)?;
                b.put_varint(payload.len() as u64)?;
                b.put_bytes(payload)?;
            },
        };

        Ok(before - b.cap())
    }

    /// Read the capsule with the given frame type and payload length out of the
    /// buffer.
    pub fn from_bytes(
        frame_type: u64, payload_length: u64, bytes: &[u8],
    ) -> Result<Capsule> {
        let mut b = octets::Octets::with_slice(bytes);

        let frame = match frame_type {
            CAPSULE_FRAME_TYPE_DATA => Capsule::Datagram {
                payload: b.get_bytes(payload_length as usize)?.to_vec(),
            },
            CAPSULE_FRAME_TYPE_ADDRESS_ASSIGN => Self::AddressAssign {
                addresses: Address::decode_sequence(&mut b)?,
            },
            CAPSULE_FRAME_TYPE_ADDRESS_REQUEST => Self::AddressRequest {
                addresses: Address::decode_sequence(&mut b)?,
            },
            CAPSULE_FRAME_TYPE_ROUTE_ADVERTISMENT => Self::RouteAdvertisment {
                routes: AddressRange::decode_sequence(&mut b)?,
            },

            CAPSULE_FRAME_TYPE_REGISTER_CLIENT_CID |
            CAPSULE_FRAME_TYPE_ACK_TARGET_CID => Self::VirtualConnId(
                VirtualConnectionIdCapsule::from_octets(frame_type, &mut b)?,
            ),
            CAPSULE_FRAME_TYPE_REGISTER_TARGET_CID |
            CAPSULE_FRAME_TYPE_ACK_CLIENT_CID |
            CAPSULE_FRAME_TYPE_CLOSE_CLIENT_CID |
            CAPSULE_FRAME_TYPE_CLOSE_TARGET_CID =>
                Self::ConnId(ConnectionIdCapsule {
                    id_type: frame_type.try_into()?,
                    connection_id: b.get_bytes(payload_length as usize)?.to_vec(),
                }),
            CAPSULE_FRAME_TYPE_KEY_AGREEMENT_REQUEST =>
                Self::KeyAgreementRequest {
                    key_agreement_material: b
                        .get_bytes(payload_length as usize)?
                        .to_vec(),
                },
            CAPSULE_FRAME_TYPE_KEY_AGREEMENT_RESPONSE =>
                Self::KeyAgreementResponse {
                    key_agreement_material: b
                        .get_bytes(payload_length as usize)?
                        .to_vec(),
                },

            _ => Capsule::Unknown {
                raw_type: frame_type,
                payload: b.get_bytes(payload_length as usize)?.to_vec(),
            },
        };
        Ok(frame)
    }

    /// Check if the frame type is a known capsule type.
    pub fn is_known_type(frame_type: u64) -> bool {
        frame_type == CAPSULE_FRAME_TYPE_DATA
            || frame_type == CAPSULE_FRAME_TYPE_ADDRESS_ASSIGN
            || frame_type == CAPSULE_FRAME_TYPE_ADDRESS_REQUEST
            || frame_type == CAPSULE_FRAME_TYPE_ROUTE_ADVERTISMENT
            // for quic aware proxying
            || frame_type == CAPSULE_FRAME_TYPE_REGISTER_CLIENT_CID
            || frame_type == CAPSULE_FRAME_TYPE_REGISTER_TARGET_CID
            || frame_type == CAPSULE_FRAME_TYPE_ACK_CLIENT_CID
            || frame_type == CAPSULE_FRAME_TYPE_ACK_TARGET_CID
            || frame_type == CAPSULE_FRAME_TYPE_CLOSE_CLIENT_CID
            || frame_type == CAPSULE_FRAME_TYPE_CLOSE_TARGET_CID
            // for layered quic aware proxying
            || frame_type == CAPSULE_FRAME_TYPE_KEY_AGREEMENT_REQUEST
            || frame_type == CAPSULE_FRAME_TYPE_KEY_AGREEMENT_RESPONSE
    }
}

#[test]
fn test_address_encode_decode() {
    let mut d = [42; 128];
    let addr = Address::default();
    addr.encode(&mut octets::OctetsMut::with_slice(&mut d))
        .unwrap();
    let mut addr_new = Address::default();
    addr_new
        .decode(&mut octets::Octets::with_slice(&d))
        .unwrap();
    assert_eq!(addr, addr_new);
}

#[test]
fn test_address_range_encode_decode() {
    let mut d = [42; 128];
    let range = AddressRange::default();
    range
        .encode(&mut octets::OctetsMut::with_slice(&mut d))
        .unwrap();
    let mut range_new = AddressRange::default();
    range_new
        .decode(&mut octets::Octets::with_slice(&d))
        .unwrap();
    assert_eq!(range, range_new);
}

#[cfg(test)]
fn preprocess_buf_reading(buf: &[u8]) -> (u64, u64, &[u8]) {
    let mut octets = octets::Octets::with_slice(buf);
    let frame_type = octets.get_varint().unwrap();
    let payload_length = octets.get_varint().unwrap();
    let offset = octets.off();
    (
        frame_type,
        payload_length,
        &buf[offset..payload_length as usize + offset],
    )
}

#[test]
fn test_address_assign_capsule() {
    let mut d = [42; 1500];
    let capsule = Capsule::AddressAssign {
        addresses: vec![Address::default()],
    };
    capsule
        .to_bytes(&mut octets::OctetsMut::with_slice(&mut d))
        .unwrap();
    let ty = CAPSULE_FRAME_TYPE_ADDRESS_ASSIGN;
    let (frame_type, payload_length, payload) = preprocess_buf_reading(&d);

    assert_eq!(frame_type, ty);
    let capsule_new =
        Capsule::from_bytes(frame_type, payload_length, payload).unwrap();
    assert_eq!(capsule, capsule_new);
}

#[test]
fn test_conn_id_capsule() {
    let mut d = [42; 1500];
    let ty = ConnectionIdCapsuleType::RegisterTargetCID;
    let conn_id = ConnectionIdCapsule {
        id_type: ty,
        connection_id: vec![42; 20],
    };
    let capsule = Capsule::ConnId(conn_id.clone());
    capsule
        .to_bytes(&mut octets::OctetsMut::with_slice(&mut d))
        .unwrap();
    let (frame_type, payload_length, payload) = preprocess_buf_reading(&d);
    let capsule_new =
        Capsule::from_bytes(frame_type, payload_length, payload).unwrap();
    assert_eq!(capsule, capsule_new);
}

// TODO: more tests
