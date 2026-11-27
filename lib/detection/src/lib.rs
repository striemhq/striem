//! # detection
//!
//! StrIEM's detection service, built on the rsigma engine.
//!
//! ```text
//!   Vector ──gRPC PushEvents──▶ [striem_vector server] ──▶ Processor / RuntimeEngine
//!                                                                 │  logsource_compatible
//!                                                                 │  conflict pruning
//!                                                                 ▼
//!   Vector ◀─gRPC PushEvents── [striem_vector client] ◀── OCSF Detection Findings (2004)
//! ```
//!
//! This crate reuses StrIEM's Vector input and output ([`striem_vector`]) and
//! event model ([`striem_common`]) unchanged, and replaces the `sigmars` engine
//! with rsigma: a [`Processor`](engine::Processor) around a
//! [`RuntimeEngine`](engine::RuntimeEngine), modeled on rsigma-runtime's. Each
//! match becomes an OCSF `Detection Finding` (class_uid 2004), which the
//! service sends to a downstream Vector.
//!
//! ## The pruning path
//!
//! StrIEM's `detection` service selects rules with a logsource **subset**
//! filter: a rule runs only if its logsource is a subset of the event's. This
//! service instead installs a [`VectorLogSourceExtractor`] on the engine, which
//! turns on rsigma's **conflict-based** `logsource_compatible` evaluation:
//! - A rule is skipped only when one of its logsource dimensions *conflicts*
//!   with the event's.
//! - Every other rule runs, including one with no logsource.
//! - An event with no logsource is evaluated against every rule (fail-open).
//!
//! See [`config`] for the configuration of the extractor.

pub mod admin;
pub mod config;
pub mod detection;
pub mod engine;
pub mod event;
pub mod logsource;
pub mod ocsf;
pub mod service;
mod proto;
mod rulefile;

pub use config::{Config, LogsourceConfig};
pub use detection::DetectionHandler;
pub use engine::{EngineStats, Processor, RuntimeEngine};
pub use logsource::VectorLogSourceExtractor;
pub use service::DetectionService;
pub use proto::*;
