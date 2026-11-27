//! The Vector-facing gRPC service, and the run loop.
//!
//! Unlike `striem_vector::Server`, which acknowledges a batch once it is
//! queued (right for detection), this service acknowledges a batch only after
//! the DuckLake write has committed. If the write fails, Vector gets an error
//! and keeps the batch in its buffer to send again, so a failed or unreachable
//! DuckLake does not lose events.

use anyhow::{Context, Result};
use log::{info, warn};
use striem_common::{SysMessage, event::Event};
use striem_vector::event::event_wrapper::Event as VectorEventWrapper;
use striem_vector::vector::{
    self, HealthCheckRequest, HealthCheckResponse, PushEventsRequest, PushEventsResponse,
    vector_server::{Vector, VectorServer},
};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::config::Config;
use crate::writer::{Outcome, Writer};

/// One batch for the writer, and where to send its result.
pub(crate) struct Job {
    pub events: Vec<Event>,
    pub done: oneshot::Sender<Result<Outcome>>,
}

pub(crate) struct Service {
    jobs: mpsc::Sender<Job>,
}

#[tonic::async_trait]
impl Vector for Service {
    async fn push_events(
        &self,
        request: tonic::Request<PushEventsRequest>,
    ) -> Result<tonic::Response<PushEventsResponse>, tonic::Status> {
        let wrapped = request.into_inner().events;
        let mut events = Vec::with_capacity(wrapped.len());
        for event in wrapped {
            match event.event {
                Some(VectorEventWrapper::Log(log)) => events.push(Event::from(log)),
                Some(_) => {
                    return Err(tonic::Status::unimplemented(
                        "duckvector accepts only log events",
                    ));
                }
                None => return Err(tonic::Status::invalid_argument("missing event")),
            }
        }
        if events.is_empty() {
            return Ok(tonic::Response::new(PushEventsResponse {}));
        }

        // From arrival to answer: the wait for the writer included, so this is
        // the time Vector waits on each batch.
        let started = std::time::Instant::now();
        let record = |status: u16| {
            striem_telemetry::metrics().record_latency(
                "vector",
                "push_events",
                status,
                started.elapsed().as_secs_f64(),
            );
        };
        let (done, result) = oneshot::channel();
        self.jobs
            .send(Job { events, done })
            .await
            .map_err(|_| tonic::Status::unavailable("duckvector is shutting down"))?;
        match result.await {
            Ok(Ok(outcome)) => {
                let metrics = striem_telemetry::metrics();
                metrics.incr_events("duckvector_ocsf", outcome.ocsf as u64);
                metrics.incr_events("duckvector_unknown", outcome.unknown as u64);
                record(200);
                Ok(tonic::Response::new(PushEventsResponse {}))
            }
            Ok(Err(e)) => {
                warn!("batch not written, Vector will retry it: {e:#}");
                record(503);
                Err(tonic::Status::unavailable(format!("{e:#}")))
            }
            Err(_) => {
                record(503);
                Err(tonic::Status::unavailable("the writer stopped"))
            }
        }
    }

    async fn health_check(
        &self,
        _: tonic::Request<HealthCheckRequest>,
    ) -> Result<tonic::Response<HealthCheckResponse>, tonic::Status> {
        Ok(tonic::Response::new(HealthCheckResponse {
            status: vector::ServingStatus::Serving.into(),
        }))
    }
}

/// Connects to the Quack server, then serves the Vector protocol until a
/// [`SysMessage::Shutdown`].
pub async fn run(config: Config, sys: broadcast::Sender<SysMessage>) -> Result<()> {
    let schemas = crate::schema::load_dir(&config.schemas)
        .with_context(|| format!("loading the OCSF schemas from {}", config.schemas.display()))?;
    info!("... loaded {} OCSF class schemas", schemas.len());

    // DuckDB's connection is blocking, so the writer has its own thread. It
    // connects (with retries) before the service starts to listen, so Vector
    // does not send to a sink that cannot write.
    let (jobs, rx) = mpsc::channel::<Job>(16);
    let writer_config = config.clone();
    let (ready_tx, ready) = oneshot::channel();
    std::thread::Builder::new()
        .name("duckvector-writer".into())
        .spawn(move || {
            let writer = Writer::connect_with_retry(writer_config, schemas);
            let _ = ready_tx.send(());
            writer.run(rx);
        })
        .context("starting the writer thread")?;
    let mut shutdown = sys.subscribe();
    tokio::select! {
        r = ready => r.context("the writer thread stopped")?,
        _ = shutdown.recv() => {
            info!("shutdown before the server was reachable");
            return Ok(());
        }
    }
    info!("... connected to {} (catalog {})", config.server, config.catalog);

    let service = VectorServer::new(Service { jobs })
        .accept_compressed(tonic::codec::CompressionEncoding::Gzip);
    info!("... duckvector listening on {}", config.input);
    tonic::transport::Server::builder()
        .add_service(service)
        .serve_with_shutdown(config.input, async move {
            loop {
                match shutdown.recv().await {
                    Ok(SysMessage::Shutdown) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            info!("duckvector shutting down...");
        })
        .await
        .context("Vector ingest server failed")?;
    // Dropping the service closes the job channel; the writer finishes the
    // batch in progress and stops.
    Ok(())
}
