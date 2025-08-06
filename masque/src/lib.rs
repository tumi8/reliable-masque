#[macro_use]
extern crate log;
#[macro_use]
extern crate async_trait;
extern crate tun;

// TODO: Most oneshot channels use ok() on the sender side to ignore any error.
// Errors could occur, if the main thread or user of the library drops the
// receiver side. Future version may want to clean up this error handling.

pub mod capsule;

// they are public for now to disable the unused code warning
pub mod args;
pub mod client;
pub mod connection;
pub mod ethernet_forwarder;
pub mod header;

pub mod identifier;
pub mod ip_forwarder;
pub mod layered_encryption;
pub mod quic_aware_forwarding;
pub mod server;
pub mod session;
pub mod socket;
pub mod tasks;
pub mod udp_forwarder;
