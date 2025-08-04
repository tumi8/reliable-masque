use core::fmt;
use std::sync::Arc;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::KeyInit;
use aes::Aes128;
use boring::symm::Cipher;
use boring::symm::Crypter;
use boring::symm::Mode;
use num_enum::TryFromPrimitive;
use num_enum::TryFromPrimitiveError;
use ring::agreement;
use ring::agreement::agree_ephemeral;
use ring::hkdf;
use ring::rand;
use serde::Deserialize;
use serde::Serialize;
use std::convert::TryFrom;

const BLOCK_SIZE: usize = 16;
const KEY_SIZE: usize = 16;

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    TryFromPrimitive,
    Serialize,
    Deserialize,
)]
#[repr(u8)]
pub enum EncryptMode {
    AesCbcHash,
    #[default]
    AesCbcSample,
    AesHctr2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(PartialEq))]
pub struct LayeredEncryptionKeys {
    pub client_to_target: Arc<LayeredEncryptionKey>,
    pub target_to_client: Arc<LayeredEncryptionKey>,
}

impl LayeredEncryptionKeys {
    fn from_prk(
        prk: &hkdf::Prk, mode: EncryptMode,
    ) -> Result<Self, ring::error::Unspecified> {
        let client_to_target = Arc::new({
            let mut payload_protection_key = vec![0u8; KEY_SIZE];
            hkdf_expand_label(prk, b"pp_ct", &mut payload_protection_key)?;

            let mut header_protection_key = vec![0u8; KEY_SIZE];
            hkdf_expand_label(prk, b"hp_ct", &mut header_protection_key)?;

            let mut iv = vec![0u8; KEY_SIZE];
            hkdf_expand_label(prk, b"iv_ct", &mut iv)?;
            LayeredEncryptionKey {
                mode,
                payload_protection_key: payload_protection_key.into(),
                header_protection_key: header_protection_key.into(),
                iv: iv.into(),
            }
        });
        let target_to_client = Arc::new({
            let mut payload_protection_key = vec![0u8; KEY_SIZE];
            hkdf_expand_label(prk, b"pp_tc", &mut payload_protection_key)?;

            let mut header_protection_key = vec![0u8; KEY_SIZE];
            hkdf_expand_label(prk, b"hp_tc", &mut header_protection_key)?;

            let mut iv = vec![0u8; KEY_SIZE];
            hkdf_expand_label(prk, b"iv_tc", &mut iv)?;
            LayeredEncryptionKey {
                mode,
                payload_protection_key: payload_protection_key.into(),
                header_protection_key: header_protection_key.into(),
                iv: iv.into(),
            }
        });

        Ok(Self {
            client_to_target,
            target_to_client,
        })
    }
}

#[derive(Debug)]
pub struct KeyAgreement {
    private_key: agreement::EphemeralPrivateKey,
    mode: EncryptMode,
}

// taken from quiche crypto implementation
// The ring HKDF expand() API does not accept an arbitrary output length, so we
// need to hide the `usize` length as part of a type that implements the trait
// `ring::hkdf::KeyType` in order to trick ring into accepting it.
struct ArbitraryOutputLen(usize);

impl hkdf::KeyType for ArbitraryOutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Deserialize, Serialize)]
pub struct LayeredEncryptionKey {
    mode: EncryptMode,
    payload_protection_key: bytes::Bytes,
    header_protection_key: bytes::Bytes,
    iv: bytes::Bytes,
}

impl fmt::Debug for LayeredEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // use redacted to hide key
        f.debug_struct("LayeredEncryptionKey")
            .field("payload_protection_key", &"redacted")
            .field("header_protection_key", &"redacted")
            .finish()
    }
}

// Adapted quiche, see the hkdf_expand_label function in quiche/src/crypto.rs
fn hkdf_expand_label(
    prk: &hkdf::Prk, label: &[u8], out: &mut [u8],
) -> Result<(), ring::error::Unspecified> {
    const LABEL_PREFIX: &[u8] = b"masque_layered_encryption ";

    let out_len = (out.len() as u16).to_be_bytes();
    let label_len = (LABEL_PREFIX.len() + label.len()) as u8;

    let info = [&out_len, &[label_len][..], LABEL_PREFIX, label, &[0][..]];

    prk.expand(&info, ArbitraryOutputLen(out.len()))?
        .fill(out)?;

    Ok(())
}

impl KeyAgreement {
    pub fn new(mode: EncryptMode) -> Self {
        let rng = rand::SystemRandom::new();
        let private_key =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
                .unwrap();
        Self { private_key, mode }
    }

    pub fn from_request(
        first_byte: u8,
    ) -> Result<KeyAgreement, TryFromPrimitiveError<EncryptMode>> {
        let mode: EncryptMode = EncryptMode::try_from(first_byte)?;
        let rng = rand::SystemRandom::new();
        let private_key =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
                .unwrap();
        Ok(Self { private_key, mode })
    }

    pub fn public_key(&self) -> Vec<u8> {
        let public_key = self.private_key.compute_public_key().unwrap();
        let mut bytes = vec![0u8; public_key.as_ref().len() + 1];
        bytes[1..].copy_from_slice(public_key.as_ref());
        bytes[0] = self.mode as u8;
        bytes
    }

    pub fn agree(
        self, peer_public_key: &[u8],
    ) -> Result<LayeredEncryptionKeys, ring::error::Unspecified> {
        let mode = EncryptMode::try_from(peer_public_key[0])
            .map_err(|_| ring::error::Unspecified)?;
        if mode != self.mode {
            return Err(ring::error::Unspecified);
        }
        let peer_public_key = agreement::UnparsedPublicKey::new(
            &agreement::X25519,
            &peer_public_key[1..],
        );
        let agreement = agree_ephemeral(
            self.private_key,
            &peer_public_key,
            ring::error::Unspecified,
            |key_material| {
                let prk =
                    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, key_material);
                LayeredEncryptionKeys::from_prk(&prk, mode)
            },
        )?;
        info!("Agreed to use {:?}", self.mode);
        Ok(agreement)
    }
}

pub fn decrypt_packet(
    key: &LayeredEncryptionKey, packet: &mut [u8], conn_id_len: usize,
) {
    let (first_byte, header_part, fixed_block) =
        split_packet(packet, conn_id_len);
    handle_header(key, first_byte, header_part, fixed_block);
    let iv = get_iv_from_header(key, first_byte, header_part);
    match key.mode {
        EncryptMode::AesHctr2 => {
            process_block_hctr2(
                Mode::Decrypt,
                &key.payload_protection_key,
                fixed_block,
                &iv,
            );
        },
        _ => process_block_aes_cbc(
            Mode::Decrypt,
            &key.payload_protection_key,
            fixed_block,
            Some(&iv),
        ),
    }
}

pub fn encrypt_packet(
    key: &LayeredEncryptionKey, packet: &mut [u8], conn_id_len: usize,
) {
    let (first_byte, header_part, fixed_block) =
        split_packet(packet, conn_id_len);
    let iv = get_iv_from_header(key, first_byte, header_part);
    match key.mode {
        EncryptMode::AesHctr2 => {
            process_block_hctr2(
                Mode::Encrypt,
                &key.payload_protection_key,
                fixed_block,
                &iv,
            );
        },
        _ => process_block_aes_cbc(
            Mode::Encrypt,
            &key.payload_protection_key,
            fixed_block,
            Some(&iv),
        ),
    }
    handle_header(key, first_byte, header_part, fixed_block);
}

#[inline]
fn split_packet(
    packet: &mut [u8], conn_id_len: usize,
) -> (&mut [u8], &mut [u8], &mut [u8]) {
    let (first_byte, pn_payload) = packet.split_at_mut(1 + conn_id_len);
    let full_blocks = pn_payload.len() / BLOCK_SIZE;
    let full_block_size = full_blocks * BLOCK_SIZE;
    let (header_part, fixed_block) =
        pn_payload.split_at_mut(pn_payload.len() - full_block_size);
    assert!(fixed_block.len() >= BLOCK_SIZE);
    (first_byte, header_part, fixed_block)
}

fn process_block_aes_cbc(
    mode: Mode, key: &[u8], block: &mut [u8], iv: Option<&[u8]>,
) {
    let mut crypter = Crypter::new(Cipher::aes_128_ecb(), mode, key, iv).unwrap();
    crypter.pad(false);
    let mut processed_block = vec![0u8; block.len() + BLOCK_SIZE];
    let mut count = crypter.update(block, &mut processed_block).unwrap();
    count += crypter.finalize(&mut processed_block).unwrap();
    assert_eq!(count, block.len());
    block.copy_from_slice(&processed_block[..block.len()]);
}

fn process_block_hctr2(mode: Mode, key: &[u8], block: &mut [u8], iv: &[u8]) {
    let mut cipher = hctr2::Cipher::<Aes128>::new(GenericArray::from_slice(key));
    match mode {
        Mode::Encrypt => cipher.encrypt_in_place(block, iv),
        Mode::Decrypt => cipher.decrypt_in_place(block, iv),
    }
}

fn handle_header(
    key: &LayeredEncryptionKey, first_byte: &mut [u8], header_part: &mut [u8],
    cipher_block: &[u8],
) -> u8 {
    let hp_key = &key.header_protection_key;
    let mut sample = [0u8; BLOCK_SIZE];
    match key.mode {
        EncryptMode::AesCbcHash => {
            let hash = boring::hash::hash(
                boring::hash::MessageDigest::sha256(),
                cipher_block,
            )
            .unwrap();
            sample.copy_from_slice(hash[..BLOCK_SIZE].as_ref());
        },
        _ => sample.copy_from_slice(&cipher_block[..BLOCK_SIZE]),
    };
    process_block_aes_cbc(Mode::Encrypt, hp_key, &mut sample[..BLOCK_SIZE], None);
    let mask = &sample[..BLOCK_SIZE];
    assert_eq!(mask.len(), BLOCK_SIZE);
    assert!(header_part.len() < mask.len());
    for i in 0..header_part.len() {
        header_part[i] ^= mask[i + 1];
    }
    first_byte[0] ^ (mask[0] & 0x1f)
}

fn get_iv_from_header(
    key: &LayeredEncryptionKey, first_byte: &[u8], header_part: &[u8],
) -> [u8; 16] {
    let mut iv = [0u8; BLOCK_SIZE];
    iv.copy_from_slice(&key.iv);
    iv[0] ^= first_byte[0];
    for (i, b) in header_part.iter().enumerate() {
        iv[i + 1] ^= b;
    }
    iv
}

#[cfg(test)]
mod tests {
    use super::*;
    impl LayeredEncryptionKey {
        fn from_bytes(pp_key: &[u8], hp_key: &[u8], iv: &[u8]) -> Self {
            assert_eq!(pp_key.len(), KEY_SIZE);
            assert_eq!(hp_key.len(), KEY_SIZE);
            Self {
                mode: EncryptMode::AesCbcHash,
                payload_protection_key: pp_key.to_vec().into(),
                header_protection_key: hp_key.to_vec().into(),
                iv: iv.to_vec().into(),
            }
        }
    }

    impl PartialEq for LayeredEncryptionKey {
        fn eq(&self, other: &Self) -> bool {
            self.payload_protection_key == other.payload_protection_key
        }
    }

    #[test]
    fn test_key_agreement() {
        let client_agreement = KeyAgreement::new(EncryptMode::default());
        let client_public = client_agreement.public_key();

        // capsule client --> server
        let server_received: Vec<u8> = client_public.clone();
        let server_agreement = KeyAgreement::new(EncryptMode::default());
        let server_public = server_agreement.public_key();

        // capsule server --> client
        let client_received = server_public.clone();

        assert_eq!(
            client_agreement.agree(&client_received).unwrap(),
            server_agreement.agree(&server_received).unwrap()
        );
    }

    #[cfg(test)]
    fn create_key() -> LayeredEncryptionKey {
        let hp_key = &[1; 16];
        let pp_key = &[2; 16];
        let iv = &[3; 16];
        LayeredEncryptionKey::from_bytes(hp_key, pp_key, iv)
    }

    #[test]
    fn test_encryption_short() {
        let key = &create_key();

        let packet_original = vec![42; 19];
        let mut packet = vec![42; 19];
        encrypt_packet(key, &mut packet, 2);
        assert_ne!(packet, packet_original);
        decrypt_packet(key, &mut packet, 2);
        assert_eq!(packet, packet_original);
    }

    #[test]
    fn test_encryption_long() {
        let key = &create_key();

        let packet_original = vec![42; 1100];
        let mut packet = vec![42; 1100];
        encrypt_packet(key, &mut packet, 2);
        assert_ne!(packet, packet_original);
        decrypt_packet(key, &mut packet, 2);
        assert_eq!(packet, packet_original);
    }

    #[test]
    fn test_encryption_payload_blocksized() {
        let key = &create_key();

        let packet_original = vec![42; 69];
        let mut packet = vec![42; 69];
        encrypt_packet(key, &mut packet, 20);
        assert_ne!(packet, packet_original);
        decrypt_packet(key, &mut packet, 20);
        assert_eq!(packet, packet_original);
    }
}
