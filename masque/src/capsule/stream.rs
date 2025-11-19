use quiche::h3;

use crate::connection::{Http3Connection, PartialResponse};

use super::capsules::Capsule;

use std::collections::VecDeque;

/// all states require at least one byte
#[derive(Debug)]
enum State {
    CapsuleType,
    CapuleLength,
    CapsulePayload,
}

#[derive(Debug)]
pub enum Event {
    Done,
    Capsule(Capsule),
}

#[derive(Debug)]
pub struct Stream {
    id: u64,

    state: State,

    capsule_type: u64,

    state_buf: Vec<u8>,

    state_off: usize,
}

impl Stream {
    pub fn new(id: u64) -> Self {
        Stream {
            id,
            state: State::CapsuleType,
            state_buf: vec![0],
            capsule_type: 0,
            state_off: 0,
        }
    }

    /// consumes all data frames from the HTTP stream.
    /// returns h3::Event::Done when everything is consumed.
    /// If a capsule is found, it returns the capsule.
    /// In this case, the caller MUST repeate calling on data
    pub fn on_data(&mut self, peer: &mut Http3Connection) -> h3::Result<Capsule> {
        loop {
            self.try_fill_buffer(peer)?;
            match self.state {
                // State::Finished => return Err(h3::Event::Done),
                State::CapsuleType => {
                    if let Some(capsule_type) = self.try_read_varint()? {
                        self.capsule_type = capsule_type;
                        self.state_transition(State::CapuleLength, 1)
                    }
                },
                State::CapuleLength => {
                    if let Some(len) = self.try_read_varint()? {
                        self.state_transition(State::CapsulePayload, len as usize)
                    }
                },
                State::CapsulePayload =>
                    if self.state_buffer_complete() {
                        let capsule = Capsule::from_bytes(
                            self.capsule_type,
                            self.state_buf.len() as u64,
                            &self.state_buf,
                        )?;
                        self.state_transition(State::CapsuleType, 1);
                        return Ok(capsule);
                    },
            }
        }
    }

    fn state_transition(&mut self, state: State, initial_len: usize) {
        self.state = state;
        self.state_buf.resize(initial_len, 0);
        self.state_off = 0;
    }

    // assumes that the state buffer is filled
    fn try_read_varint(&mut self) -> h3::Result<Option<u64>> {
        // first byte read from stream to get varint length
        if self.state_off == 1 && self.state_buf.len() == 1 {
            let varint_len = octets::varint_parse_len(self.state_buf[0]);
            self.state_buf.resize(varint_len, 0);
        }
        // varint of 1 byte length or finished varint
        if self.state_buffer_complete() {
            let mut buf = octets::Octets::with_slice(&self.state_buf);
            let varint = buf.get_varint()?;
            Ok(Some(varint))
        } else {
            Ok(None)
        }
    }

    fn try_fill_buffer(&mut self, peer: &mut Http3Connection) -> h3::Result<()> {
        if self.state_buffer_complete() {
            return Ok(());
        }

        let buf = &mut self.state_buf[self.state_off..];
        match peer.h3_conn.recv_body(&mut peer.quic_conn, self.id, buf) {
            Ok(read) => {
                self.state_off += read;
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Returns true if the state buffer has enough data to complete the state.
    fn state_buffer_complete(&self) -> bool {
        self.state_off == self.state_buf.len()
    }

    /// Send the capsule on the specified capsule stream. For now, the capsule
    /// must be sent atomically, meaning that the QUIC connection has enough
    /// bytes to write the capsule.
    ///
    /// If the stream does not have enough capacity to write the capsule,
    /// Err(StreamBlocked) is returned.
    ///
    /// This may change in the future, if needed.
    ///
    /// panics if the stream is not a capsule stream.
    pub fn send_capsule(
        &mut self, peer: &mut Http3Connection, capsule: Capsule,
    ) -> h3::Result<()> {

        // potentially huge buffer, might limit this. However, capsules should not
        // have that large of a size
        let capsule_length = capsule.total_length();
	
	trace!("Trying to send a capsule of length {capsule_length} on stream {}", self.id);
	
        let mut buf = vec![42; capsule_length];
        let mut d = octets::OctetsMut::with_slice(buf.as_mut_slice());
        capsule.to_bytes(&mut d)?;

	// insert or update
	let mut to_append = VecDeque::from(buf);
	peer.partial_responses
	    .entry(self.id)
	    .and_modify(|resp| resp.body.append(&mut to_append))
	    .or_insert( PartialResponse {
		headers: None,
		body: to_append,
		written: 0,
		fin: false,
	    });
        // // FIXME: partial write support
	// if !peer.quic_conn.stream_writable(self.id,
	// 				   // add some bytes for headers
	// 				   capsule_length + 100)? {
	//     warn!("Not enough capacity for requested {}B in stream {}", capsule_length, self.id);
	//     return Err(h3::Error::StreamBlocked);
	// }
        // match peer
        //     .h3_conn
        //     .send_body(&mut peer.quic_conn, self.id, &buf, false)
        // {
        //     Ok(written) => {
	// 	// this should not panic in practice since caught above
        //         assert_eq!(written, capsule_length);
        //     },
        //     Err(h3::Error::Done) => {
	// 	warn!("Could not send capsule, stream might be blocked");
	// 	return Err(h3::Error::Done);
	//     },
        //     Err(e) => return Err(e),
        // }
        Ok(())
    }
}
