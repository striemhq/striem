//! Vector gRPC server.
//!
//! Implements Vector's protocol for receiving events over gRPC. It accepts only
//! log events and rejects metric and trace events.
//!
//! # Protocol
//! Vector sends a PushEventsRequest with a batch of events. The server passes
//! each batch to a single consumer, the detection engine. It needs no fan-out,
//! because Vector itself writes the Parquet storage.

use anyhow::{Result, anyhow};
use log::debug;
use striem_common::event::Event;
use tokio::sync::mpsc;

use crate::{
    event::event_wrapper::Event as VectorEventWrapper,
    vector::{
        self,
        vector_server::{Vector, VectorServer},
    },
};

/// Receives batches of events over gRPC and passes them to a single consumer,
/// the detection engine.
pub struct VectorService {
    channel: mpsc::Sender<Vec<Event>>,
}

#[tonic::async_trait]
impl Vector for VectorService {
    /// Receives log events and sends them to the detection engine.
    ///
    /// # Event Types
    /// The server accepts only log events. It rejects metric and trace events
    /// with `UNIMPLEMENTED`, so a misrouted stream fails loudly instead of being
    /// dropped silently.
    ///
    /// # Backpressure
    /// The server moves each batch into the channel without copying it. `send`
    /// waits for space, so a slow detection engine applies backpressure to
    /// Vector instead of losing events.
    async fn push_events(
        &self,
        request: tonic::Request<vector::PushEventsRequest>,
    ) -> Result<tonic::Response<vector::PushEventsResponse>, tonic::Status> {
        let events = request
            .into_inner()
            .events
            .iter_mut()
            .map(|wrapped| {
                let event = wrapped
                    .event
                    .take()
                    .ok_or_else(|| tonic::Status::invalid_argument("missing event"))?;
                match event {
                    VectorEventWrapper::Log(e) => {
                        debug!("received log event: {:?}", e);
                        Ok(e.into())
                    }
                    _ => Err(tonic::Status::unimplemented(
                        "only log events are supported by this server",
                    )),
                }
            })
            .collect::<Result<Vec<Event>, tonic::Status>>()?;

        self.channel
            .send(events)
            .await
            .map_err(|e| tonic::Status::internal(e.to_string()))?;

        Ok(tonic::Response::new(vector::PushEventsResponse {}))
    }

    async fn health_check(
        &self,
        _: tonic::Request<vector::HealthCheckRequest>,
    ) -> Result<tonic::Response<vector::HealthCheckResponse>, tonic::Status> {
        Ok(tonic::Response::new(vector::HealthCheckResponse {
            status: vector::ServingStatus::Serving.into(),
        }))
    }
}

/// Vector gRPC server. It holds the input channel to the detection engine.
/// `Server::new` creates the channel, `Server::subscribe` hands the receiver to
/// the consumer, and `Server::service` returns the tonic service, which holds
/// the sender.
pub struct Server {
    service: Option<VectorService>,
    rx: Option<mpsc::Receiver<Vec<Event>>>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    /// Makes a server with a buffer for 256 batches.
    ///
    /// # Buffer Size
    /// The 256-slot buffer absorbs bursts while the consumer is slow, without
    /// using much memory. When it's full, `push_events` waits for space.
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(256);
        Self {
            service: Some(VectorService { channel: tx }),
            rx: Some(rx),
        }
    }

    /// Returns the tonic service, for the caller to mount on a
    /// [`tonic::transport::Server`] alongside other services such as
    /// detection-admin. It can be taken only once; call [`Server::subscribe`]
    /// first to get the event receiver.
    ///
    /// The service accepts gzip, which matches Vector's default client
    /// compression.
    pub fn service(&mut self) -> Result<VectorServer<VectorService>> {
        let service = self
            .service
            .take()
            .ok_or_else(|| anyhow!("service already taken"))?;

        Ok(VectorServer::new(service).accept_compressed(tonic::codec::CompressionEncoding::Gzip))
    }

    /// Takes the input receiver. There is only one consumer, so it can be
    /// called only once.
    pub fn subscribe(&mut self) -> Result<mpsc::Receiver<Vec<Event>>> {
        self.rx
            .take()
            .ok_or_else(|| anyhow!("event receiver already taken"))
    }
}
