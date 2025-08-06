use quiche;
use quiche::h3::Header;
use quiche::h3::NameValue;

use crate::identifier::ConnectionIdentifier;

const FORM_BIT: u8 = 0x80;

// function taken from quiche::Header
pub fn is_long(b: u8) -> bool {
    b & FORM_BIT != 0
}

// replace the connection id in the packet buffer. Assumes that the buffer is a
// short header packet.
pub fn replace_cid(buf: &mut [u8], new: &ConnectionIdentifier, dcid_len: usize) {
    // quiche::Header::from_slice(buf, dcid_len).expect("parsing should have
    // been successful before passing it into this function");
    buf[1..dcid_len + 1].copy_from_slice(new.as_ref());
}

#[derive(Debug, Default)]
pub struct RequestPseudoHeaders {
    /*
    HEADERS CONNECT-IP
    
    :method = CONNECT
    :protocol = connect-ip
    :scheme = https
    :path = /.well-known/masque/ip/<asterisks>/<asterisks>/
    :authority = example.org
    capsule-protocol = ?1
     */
    
    /*
    HEADERS CONNECT-ETHERNET
    
    :method = CONNECT
    :protocol = connect-ethernet
    :scheme = https
    :path = /.well-known/masque/ethernet/
    :authority = example.org
    capsule-protocol = ?1
     */

    pub method: Option<String>,
    pub protocol: Option<String>,
    pub scheme: Option<String>,
    pub path: Option<String>,
    pub authority: Option<String>,
}

impl From<RequestPseudoHeaders> for Vec<quiche::h3::Header> {
    fn from(mut pseudo_headers: RequestPseudoHeaders) -> Self {
        let mut headers = Vec::new();
        if let Some(val) = pseudo_headers.method.take() {
            headers.push(quiche::h3::Header::new(b":method", val.as_bytes()));
        }
        if let Some(val) = pseudo_headers.protocol.take() {
            headers.push(quiche::h3::Header::new(b":protocol", val.as_bytes()));
        }
        if let Some(val) = pseudo_headers.scheme.take() {
            headers.push(quiche::h3::Header::new(b":scheme", val.as_bytes()));
        }
        if let Some(val) = pseudo_headers.path.take() {
            headers.push(quiche::h3::Header::new(b":path", val.as_bytes()));
        }
        if let Some(val) = pseudo_headers.authority.take() {
            headers.push(quiche::h3::Header::new(b":authority", val.as_bytes()));
        }
        headers
    }
}

impl<T: NameValue> From<&Vec<T>> for RequestPseudoHeaders {
    fn from(headers: &Vec<T>) -> Self {
        let mut pseudo_headers = RequestPseudoHeaders::default();
        for hdr in headers {
            match hdr.name() {
                b":method" =>
                    pseudo_headers.method =
                        Some(String::from_utf8_lossy(hdr.value()).into()),
                b":protocol" =>
                    pseudo_headers.protocol =
                        Some(String::from_utf8_lossy(hdr.value()).into()),
                b":scheme" =>
                    pseudo_headers.scheme =
                        Some(String::from_utf8_lossy(hdr.value()).into()),
                b":path" =>
                    pseudo_headers.path =
                        Some(String::from_utf8_lossy(hdr.value()).into()),
                b":authority" =>
                    pseudo_headers.authority =
                        Some(String::from_utf8_lossy(hdr.value()).into()),
                _ => {},
            }
        }
        pseudo_headers
    }
}

impl RequestPseudoHeaders {
    pub fn is_method(&self, method: &str) -> bool {
        match &self.method {
            Some(m) => m == method,
            None => false,
        }
    }

    pub fn is_protocol(&self, protocol: &str) -> bool {
        match &self.protocol {
            Some(p) => p == protocol,
            None => false,
        }
    }

    pub fn is_scheme(&self, scheme: &str) -> bool {
        match &self.scheme {
            Some(s) => s == scheme,
            None => false,
        }
    }

    pub fn is_path(&self, path: &str) -> bool {
        match &self.path {
            Some(p) => p == path,
            None => false,
        }
    }

    pub fn is_authority(&self, authority: &str) -> bool {
        match &self.authority {
            Some(a) => a == authority,
            None => false,
        }
    }

    pub fn connect_ip(path: String, authority: String) -> Self {
        Self {
            method: Some("CONNECT".to_string()),
            protocol: Some("connect-ip".to_string()),
            scheme: Some("https".to_string()),
            path: Some(path),
            authority: Some(authority),
        }
    }

    pub fn connect_udp(path: String, authority: String) -> Self {
        Self {
            method: Some("CONNECT".to_string()),
            protocol: Some("connect-udp".to_string()),
            scheme: Some("https".to_string()),
            path: Some(path),
            authority: Some(authority),
        }
    }

    pub fn connect_ethernet(path: String, authority: String) -> Self {
        Self {
            method: Some("CONNECT".to_string()),
            protocol: Some("connect-ethernet".to_string()),
            scheme: Some("https".to_string()),
            path: Some(path),
            authority: Some(authority),
        }
    }

    pub fn with_capsule_protocol(self) -> Vec<Header> {
        let mut headers: Vec<quiche::h3::Header> = self.into();
        headers.push(Header::new(b"capsule-protocol", b"?1"));
        headers
    }

    pub fn with_quic_aware_proxying(self) -> Vec<Header> {
        let mut headers = self.with_capsule_protocol();
        headers.push(Header::new(b"quic-aware-proxying", b"?1"));
        headers
    }

    pub fn with_layered_quic_aware_proxying(self) -> Vec<Header> {
        let mut headers = self.with_quic_aware_proxying();
        headers.push(Header::new(b"layered-quic-aware-proxying", b"?1"));
        headers
    }
}

pub fn has_capsule_protocol(headers: &[Header]) -> bool {
    headers
        .iter()
        .any(|h| h.name() == b"capsule-protocol" && h.value() == b"?1")
}

pub fn has_quic_aware_proxying(headers: &[Header]) -> bool {
    headers
        .iter()
        .any(|h| h.name() == b"quic-aware-proxying" && h.value() == b"?1")
}

pub fn has_layered_quic_aware_proxying(headers: &[Header]) -> bool {
    headers
        .iter()
        .any(|h| h.name() == b"layered-quic-aware-proxying" && h.value() == b"?1")
}

pub fn is_positive_response(headers: &[Header]) -> bool {
    headers
        .iter()
        .any(|h| h.name() == b":status" && h.value() == b"200")
}

pub fn get_status_code(headers: &[Header]) -> Option<u64> {
    let mut status = None;
    for h in headers.iter() {
        if h.name() == b":status" {
            if let Ok(s) = std::str::from_utf8(h.value()) {
                if let Ok(s) = s.parse::<u64>() {
                    status = Some(s);
                }
            }
        }
    }
    status
}

pub fn positive_capsule_response() -> Vec<Header> {
    vec![
        Header::new(b":status", b"200"),
        Header::new(b"capsule-protocol", b"?1"),
    ]
}

#[test]
pub fn test_replace_cid() {
    // some random short packet captured from a real QUIC connection
    let mut packet = [
        95, 171, 250, 227, 132, 5, 228, 104, 254, 234, 198, 244, 94, 135, 249,
        10, 68, 42, 251, 37, 203, 85, 135, 0, 61, 106, 114, 169, 157, 77, 228,
        240, 34, 72, 230, 224, 49, 33, 222, 208, 31, 99, 190, 123, 130, 190, 255,
        60, 110, 9, 173, 175, 243, 171, 245, 12, 238, 64, 152, 128, 244, 239, 45,
        49, 238, 10, 144, 247, 161, 114, 18, 213, 73, 36, 36, 241, 36, 224, 182,
        61, 187, 206, 44, 46, 8, 230, 218, 116, 35, 239, 40, 139, 141, 237, 158,
        21, 188, 236, 3, 177, 223, 64, 170, 188, 39, 15, 137, 127, 144, 75, 244,
        71, 127, 224, 146, 145, 226, 105, 192, 30, 52, 42, 71, 253, 53, 109, 216,
        127, 171, 23, 60, 119, 123, 112, 164, 8, 125, 51, 235, 184, 116, 172,
        233, 118, 202, 34, 137, 84, 250, 130, 189, 145, 233, 111, 231, 212, 241,
        198, 20, 63, 123, 20, 125, 192, 32, 83, 172, 118, 212, 154, 232, 163,
        192, 17, 215, 35, 33, 26, 29, 222, 34, 164, 77, 235, 158, 147, 10, 155,
        155, 120, 127, 115, 248, 92, 140, 72, 135, 162, 189, 223, 129, 97, 195,
        244, 224, 161, 255, 39, 83, 169, 108, 88, 62, 246, 57, 38, 64, 255, 142,
        72, 198, 179, 122, 16, 60, 84, 147, 109, 135, 151, 44, 27, 143, 189, 92,
        111, 173, 104, 133, 195, 76, 61, 201, 114, 72, 220, 86, 6, 26, 173, 116,
        74, 121, 59, 73, 153, 22, 63, 33, 48, 117, 64, 97, 18, 77, 91, 232, 66,
        81, 95, 132, 40, 195, 154, 81, 47, 244, 124, 81, 110, 13, 127, 83, 137,
        110, 191, 79, 90, 23, 180, 121, 125, 91, 89, 214, 210, 153, 127, 39, 96,
        228, 182, 69, 136, 203, 224, 126, 61, 215, 73, 76, 175, 41, 231, 233,
        234, 52, 34, 173, 176, 246, 163, 210, 110, 142, 141, 110, 58, 6, 206,
        206, 238, 136, 4, 194, 169, 205, 65, 113, 113, 200, 52, 41, 125, 238, 0,
        100, 8, 175, 12, 174, 241, 130, 118, 200, 50, 172, 205, 229, 133, 97,
        152, 78, 79, 211, 178, 155, 202, 241, 251, 75, 33, 184, 58, 77, 35, 196,
        49, 124, 37, 20, 162, 254, 130, 105, 87, 25, 172, 185, 43, 111, 106, 192,
        160, 59, 89, 228, 251, 174, 85, 216, 62, 36, 15, 52, 170, 200, 163, 178,
        112, 175, 237, 68, 23, 207, 183, 236, 49, 13, 103, 46, 137, 183, 94, 41,
        111, 13, 132, 246, 137, 164, 81, 8, 20, 12, 234, 67, 206, 213, 241, 252,
        80, 125, 108, 150, 172, 229, 219, 35, 132, 130, 38, 214, 24, 72, 90, 161,
        12, 60, 18, 139, 25, 191, 91, 121, 71, 153, 212, 43, 13, 246, 70, 85, 25,
        8, 131, 30, 225, 242, 38, 192, 195, 85, 149, 51, 31, 97, 76, 253, 199,
        27, 52, 224, 163, 73, 145, 64, 6, 18, 141, 177, 163, 212, 155, 131, 253,
        114, 89, 19, 156, 83, 47, 12, 21, 185, 39, 168, 130, 149, 201, 39, 131,
        243, 38, 67, 200, 204, 170, 193, 166, 144, 13, 237, 12, 18, 253, 138,
        136, 220, 46, 144, 74, 132, 128, 121, 253, 101, 15, 68, 188, 16, 3, 17,
        70, 176, 170, 22, 213, 17, 129, 51, 185, 247, 18, 45, 133, 208, 182, 220,
        107, 164, 182, 129, 245, 50, 190, 77, 57, 15, 71, 248, 114, 197, 42, 204,
        192, 133, 234, 12, 77, 66, 55, 167, 92, 43, 89, 108, 37, 231, 25, 227,
        135, 54, 89, 73, 163, 119, 192, 247, 127, 13, 68, 9, 50, 213, 195, 159,
        116, 176, 40, 221, 132, 145, 216, 74, 36, 246, 191, 252, 232, 156, 12,
        251, 142, 45, 158, 55, 93, 218, 24, 183, 135, 214, 253, 203, 233, 249,
        72, 230, 194, 170, 4, 85, 189, 114, 233, 191, 53, 213, 100, 225, 93, 102,
        231, 223, 56, 18, 27, 239, 159, 40, 200, 156, 244, 109, 227, 222, 153,
        82, 147, 136, 221, 44, 193, 69, 122, 199, 139, 146, 152, 73, 28, 240,
        121, 145, 118, 178, 145, 187, 43, 91, 187, 92, 244, 147, 168, 183, 40,
        91, 164, 6, 161, 181, 98, 36, 206, 28, 191, 237, 249, 238, 248, 164, 239,
        252, 21, 30, 82, 42, 109, 109, 33, 178, 105, 136, 131, 252, 75, 51, 202,
        191, 151, 224, 226, 218, 104, 33, 206, 87, 210, 244, 151, 213, 81, 30,
        93, 125, 30, 51, 66, 14, 47, 255, 16, 74, 192, 139, 177, 139, 226, 219,
        49, 68, 176, 229, 19, 148, 120, 86, 171, 210, 84, 99, 174, 117, 248, 164,
        245, 46, 38, 131, 246, 194, 254, 129, 104, 20, 180, 108, 160, 232, 42,
        166, 5, 167, 56, 174, 38, 239, 93, 115, 21, 119, 74, 235, 211, 90, 246,
        9, 212, 214, 199, 255, 136, 171, 37, 83, 63, 24, 189, 189, 193, 65, 241,
        44, 171, 239, 194, 72, 110, 80, 244, 96, 189, 123, 180, 84, 119, 176,
        156, 11, 100, 41, 19, 163, 185, 49, 194, 200, 1, 90, 96, 213, 138, 132,
        51, 130, 143, 43, 44, 59, 16, 190, 154, 226, 255, 14, 228, 84, 48, 10,
        181, 143, 218, 231, 161, 129, 78, 100, 221, 18, 15, 21, 76, 0, 80, 43,
        20, 218, 83, 12, 142, 142, 120, 121, 155, 125, 170, 207, 74, 36, 63, 248,
        95, 33, 150, 132, 6, 117, 249, 248, 90, 65, 236, 129, 80, 205, 80, 174,
        101, 214, 37, 29, 94, 56, 142, 79, 238, 103, 21, 115, 236, 45, 32, 159,
        193, 151, 165, 166, 35, 24, 178, 55, 186, 239, 41, 21, 84, 0, 235, 54,
        103, 24, 187, 144, 201, 247, 58, 34, 71, 8, 95, 139, 114, 177, 30, 59,
        86, 235, 91, 126, 142, 214, 21, 210, 143, 100, 56, 144, 239, 254, 223,
        169, 180, 216, 218, 51, 100, 43, 65, 241, 60, 137, 74, 184, 64, 104, 40,
        144, 151, 120, 255, 85, 240, 77, 65, 233, 140, 88, 68, 174, 73, 51, 180,
        160, 191, 143, 169, 203, 227, 157, 30, 153, 136, 18, 214, 248, 105, 53,
        58, 229, 203, 152, 208, 133, 10, 105, 157, 18, 175, 254, 195, 230, 147,
        83, 101, 200, 42, 68, 24, 28, 4, 46, 171, 128, 165, 177, 74, 151, 50, 54,
        37, 29, 166, 237, 61, 12, 175, 254, 138, 232, 135, 137, 2, 196, 61, 109,
        38, 48, 99, 7, 165, 67, 132, 4, 204, 90, 114, 15, 70, 217, 13, 254, 154,
        224, 142, 128, 161, 197, 214, 212, 140, 196, 169, 211, 28, 198, 48, 159,
        81, 207, 76, 249, 166, 67, 178, 79, 181, 132, 152, 61, 224, 181, 182,
        220, 196, 226, 192, 251, 147, 242, 204, 136, 160, 10, 96, 199, 76, 165,
        1, 136, 178, 88, 120, 183, 119, 133, 5, 42, 57, 158, 59, 138, 224, 34,
        207, 168, 89, 12, 55, 156, 74, 45, 143, 130, 40, 68, 166, 83, 118, 254,
        217, 112, 11, 190, 147, 71, 116, 164, 14, 150, 155, 230, 111, 13, 95, 19,
        36, 33, 75, 97, 72, 253, 178, 210, 110, 201, 202, 227, 51, 21, 52, 6,
        206, 62, 155, 67, 18, 216, 191, 100, 220, 163, 113, 72, 0, 238, 235, 244,
        193, 21, 177, 170, 11, 75, 99, 138, 19, 42, 227, 143, 62,
    ];
    use quiche::MAX_CONN_ID_LEN;

    let conn_id_new = vec![42; 20];
    let hdr = quiche::Header::from_slice(&mut packet, MAX_CONN_ID_LEN).unwrap();
    assert_eq!(hdr.ty, quiche::Type::Short);
    replace_cid(&mut packet, &conn_id_new.clone().into(), MAX_CONN_ID_LEN);
    let hdr_new =
        quiche::Header::from_slice(&mut packet, MAX_CONN_ID_LEN).unwrap();
    assert_eq!(hdr.ty, quiche::Type::Short);
    assert_eq!(&hdr_new.dcid.to_vec(), &conn_id_new);
}
