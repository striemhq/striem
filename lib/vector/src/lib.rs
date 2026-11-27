//! Vector gRPC protocol for StrIEM.
//!
//! Implements Vector's event protocol ([`event`]/[`vector`]), which StrIEM
//! uses to receive and forward logs. It provides a reusable [`Server`], a
//! [`Client`], and the generated service stubs; the caller runs the service.
//! The detection-admin protocol lives in the `striem_detection` crate.

mod convert;

mod client;
mod server;

#[allow(unused)]
pub mod event {
    include!(concat!(env!("OUT_DIR"), "/proto/event.rs"));
}

#[allow(unused)]
pub mod vector {
    include!(concat!(env!("OUT_DIR"), "/proto/vector.rs"));
}

pub use client::Client;
pub use server::{Server, VectorService};
