# ducklake chart

DuckLake storage for StrIEM, as two services:

- **ducklake** (`extra/Dockerfile.ducklake`) serves a DuckLake over DuckDB's
  Quack protocol. Its metadata is a DuckDB database (`catalog.duckdb`) and its
  data is Parquet files (`parquet/`), both in `/data`.
- **duckvector** (`extra/Dockerfile.duckvector`) takes OCSF events over the
  Vector protocol and upserts them into the lake: one table per OCSF class,
  keyed on `metadata.uid`, and an `unknown` table (`data JSON`) for events that
  do not fit.

The server also answers SQL over HTTP(S) on port 9495, which is simpler for
the API to query than Quack: POST a query, get its rows back as JSON lines.

```bash
curl -H "X-API-Key: $TOKEN" --data-binary "SELECT count(*) FROM lake.main.unknown" \
  https://<server>:9495/
```

Each request is its own session, so name tables with the catalog. At most
`ducklake.http.maxQueries` run at once, and each request gets
`ducklake.http.timeoutSeconds` (waiting for a slot included): one that waits
out its time answers `503`, and a query still running then is stopped and
answers `504`. It can write
the lake as well as read it; set `ducklake.http.enabled=false` to turn it off.

## Install

Build and push the two images, then:

```bash
helm install ducklake deploy/helm/ducklake \
  --set ducklake.image.repository=<registry>/striem-ducklake \
  --set duckvector.image.repository=<registry>/striem-duckvector
```

Point a Vector `vector` sink at the duckvector Service (port 9200); the install
notes print the address.

## Metrics

Both services serve Prometheus metrics at `/metrics`: the server on
`ducklake.metricsPort` (9103) and duckvector on `duckvector.ports.metrics`
(9102). To see how SQL over HTTP affects writes, compare:

- duckvector's commit time over Quack,
  `striem_request_duration_seconds{kind="quack",route="commit"}`, and the time
  Vector waits per batch, `{kind="vector",route="push_events"}`;
  `striem_events_total{kind="quack_commit_conflicts"|"quack_commit_failures"}`;
- the server's HTTP load: `striem_gauge{name="http_queries_running"}`,
  `striem_request_duration_seconds{kind="http"}` by `route` (`wait`, `run`,
  `request`), and `striem_events_total{kind="http_timeouts"|"http_busy"}`;
- DuckDB's memory, which Quack and HTTP share:
  `striem_gauge{name="duckdb_memory_bytes"|"duckdb_temporary_storage_bytes"}`.

## Storage

By default `/data` is a directory on the node (`ducklake.hostPath.path`,
`/var/lib/striem/ducklake`), so the metadata database and Parquet files are
plain files on that host. On a multi-node cluster, set `ducklake.hostPath.node`
to pin the server to the node that has them. Set `ducklake.hostPath.path=""` to
use a PersistentVolumeClaim instead (`ducklake.persistence`); the claim is kept
on `helm uninstall`.

The server runs as one replica with the `Recreate` strategy: the metadata
database is a DuckDB file that one process opens at a time.

## Token

duckvector authenticates to the server with a Quack token, and HTTP clients
send the same token as `X-API-Key`. Set `auth.token`,
or `auth.existingSecret` (and `auth.existingSecretKey`), or leave both empty to
have the chart generate one and keep it across upgrades.

## TLS

Quack and HTTP use TLS on every address but localhost, with the same
certificate. By default the chart makes a
self-signed certificate (a `kubernetes.io/tls` Secret, kept across upgrades)
and duckvector pins it, so no CA is involved. To use your own, set
`tls.existingSecret` to a `kubernetes.io/tls` Secret. `tls.enabled=false`
serves plain HTTP: the token and data then cross the network in the clear.

## Values

| Value | Default | |
|---|---|---|
| `ducklake.port` | `9494` | Quack port |
| `ducklake.http.enabled` | `true` | SQL over HTTP(S) |
| `ducklake.http.port` | `9495` | its port |
| `ducklake.http.timeoutSeconds` | `30` | the most time a request gets |
| `ducklake.http.maxQueries` | `4` | the most queries that run at once |
| `ducklake.metricsPort` | `9103` | Prometheus metrics |
| `ducklake.name` | `lake` | catalog name clients see |
| `ducklake.catalogDb` | `catalog.duckdb` | metadata database, under `/data` |
| `ducklake.dataPath` | `parquet` | Parquet directory, under `/data` |
| `ducklake.hostPath.path` | `/var/lib/striem/ducklake` | node directory for `/data`; empty for a PVC |
| `tls.enabled` | `true` | TLS for Quack; duckvector pins the certificate |
| `tls.existingSecret` | `""` | a `kubernetes.io/tls` Secret instead of a generated one |
| `duckvector.replicas` | `1` | writers to one table can conflict and retry |
| `duckvector.schema` | `main` | schema in the catalog for the tables |
| `duckvector.ports.ingest` | `9200` | Vector protocol ingest |
| `duckvector.ports.metrics` | `9102` | Prometheus |
