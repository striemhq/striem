//! The detection worker: input events → rsigma engine → OCSF findings.
//!
//! This worker matches StrIEM's `DetectionHandler` but evaluates through the
//! [`RuntimeEngine`](crate::engine::RuntimeEngine). A [`Processor`] holds the
//! engine so it can be hot-reloaded atomically, and the engine's
//! [`VectorLogSourceExtractor`](crate::VectorLogSourceExtractor) drives
//! `logsource_compatible` conflict pruning.
//!
//! The worker passes each event to the engine as a [`LogSourceEvent`]: rules
//! match on the log body (`Event.data`), and only the extractor sees the
//! logsource from `Event.metadata["logsource"]`. Each match becomes an OCSF
//! Detection Finding that links back to the event that caused it, and the
//! worker sends it to the Vector output client.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use log::{debug, error, info};
use serde_json::Value;
use striem_common::{SysMessage, event::Event};
use uuid::Uuid;

use crate::engine::Processor;
use crate::event::{LogSourceEvent, logsource_from_metadata};
use crate::ocsf::result_to_ocsf;
use tokio::sync::{broadcast, mpsc};

/// The background task that changes batches of input events into OCSF findings.
pub struct DetectionHandler {
    /// The raw events from the Vector server (one consumer).
    src: mpsc::Receiver<Vec<Event>>,
    /// Sends findings to the downstream Vector output client.
    dest: broadcast::Sender<Arc<Vec<Event>>>,
    processor: Arc<Processor>,
    batch_size: usize,
    shutdown: broadcast::Receiver<SysMessage>,
}

impl DetectionHandler {
    pub fn new(
        src: mpsc::Receiver<Vec<Event>>,
        dest: broadcast::Sender<Arc<Vec<Event>>>,
        processor: Arc<Processor>,
        batch_size: usize,
        shutdown: broadcast::Receiver<SysMessage>,
    ) -> Self {
        Self {
            src,
            dest,
            processor,
            batch_size: batch_size.max(1),
            shutdown,
        }
    }

    /// Runs the main loop until shutdown. A failed batch is logged and skipped;
    /// it doesn't stop the worker.
    pub async fn run(&mut self) {
        loop {
            tokio::select! {
                msg = self.shutdown.recv() => {
                    match msg {
                        Ok(SysMessage::Shutdown) => {
                            info!("detection worker shutting down");
                            return;
                        }
                        Ok(_) => continue,
                        Err(_) => {
                            info!("shutdown channel closed, exiting detection worker");
                            return;
                        }
                    }
                },
                batch = self.src.recv() => {
                    match batch {
                        Some(events) => self.apply_batch(events),
                        None => {
                            info!("ingest channel closed, exiting detection worker");
                            return;
                        }
                    }
                }
            }
        }
    }

    /// Evaluates a batch of input events and makes the findings.
    fn apply_batch(&self, events: Vec<Event>) {
        striem_telemetry::metrics().incr_events("ingested", events.len() as u64);
        for chunk in events.chunks(self.batch_size) {
            // Build the values that the rules match against. For an event that
            // StrIEM normalized to OCSF (`metadata.ocsf` set) but kept a
            // `raw_data` string for, match the original vendor log, so Sigma
            // rules written for the vendor format still fire. The values are
            // owned here so the `LogSourceEvent`s below can borrow them for the
            // whole batch.
            let payloads: Vec<Value> = chunk.iter().map(payload_value).collect();

            // Join each payload with the logsource from its metadata. The
            // LogSourceEvent shows this logsource only to the extractor.
            let sigma_events: Vec<LogSourceEvent> = chunk
                .iter()
                .zip(&payloads)
                .map(|(event, data)| {
                    LogSourceEvent::new(data, logsource_from_metadata(&event.metadata))
                })
                .collect();
            let refs: Vec<&LogSourceEvent> = sigma_events.iter().collect();

            // Evaluate through the runtime engine (detection and correlation).
            // A concurrent reload swaps in a new engine, but this batch finishes
            // on the one it started with.
            let results = self.processor.process_batch(&refs);

            let mut findings: Vec<Event> = Vec::new();
            for (event, result) in chunk.iter().zip(results) {
                if result.is_empty() {
                    continue;
                }

                let correlation_uid = correlation_uid(event);
                let time_millis = event_time_millis(event);

                for r in &result {
                    let finding_id = Uuid::now_v7();
                    let data =
                        result_to_ocsf(r, &finding_id.to_string(), &correlation_uid, time_millis);

                    let mut finding = Event {
                        id: finding_id,
                        data,
                        // Copy the source event's Vector metadata, so the
                        // output client can restore the source_type and
                        // timestamps downstream.
                        metadata: event.metadata.clone(),
                    };
                    // Also put the finding's uid in the wire metadata, so a
                    // Vector transform can use it without parsing the OCSF
                    // body.
                    finding
                        .metadata
                        .insert("uid".to_string(), finding_id.to_string().into());
                    findings.push(finding);
                }
            }

            if findings.is_empty() {
                continue;
            }

            debug!("emitting {} OCSF finding(s)", findings.len());
            striem_telemetry::metrics().incr_events("findings", findings.len() as u64);
            // A send error means no output client is subscribed, as when no
            // output is configured. Not fatal: the findings are still logged.
            if let Err(e) = self.dest.send(Arc::new(findings)) {
                error!("no active finding subscriber: {e}");
            }
        }
    }
}

/// The JSON value that the engine evaluates an event against.
fn payload_value(event: &Event) -> Value {
    if event.metadata.contains_key("ocsf")
        && let Some(Value::String(raw)) = event.data.get("raw_data")
        && let Ok(parsed) = serde_json::from_str::<Value>(raw)
    {
        return parsed;
    }
    event.data.clone()
}

/// Returns the correlation id that links a finding to its source event: the
/// event's OCSF `metadata.uid` if it has one, else the event's own id.
fn correlation_uid(event: &Event) -> String {
    event
        .data
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| event.id.to_string())
}

/// Returns the event time in epoch milliseconds: Vector's `ingest_timestamp`
/// if present, else the current time.
fn event_time_millis(event: &Event) -> i64 {
    event
        .metadata
        .get("vector")
        .and_then(|v| v.as_object())
        .and_then(|v| v.get("ingest_timestamp"))
        .and_then(|v| v.as_str())
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|dt| dt.with_timezone(&Utc).timestamp_millis())
        .unwrap_or_else(|| Utc::now().timestamp_millis())
}
