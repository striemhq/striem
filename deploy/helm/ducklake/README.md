# ducklake chart

DuckLake storage for StrIEM, as two services:

- **ducklake** (`extra/Dockerfile.ducklake`) serves a DuckLake over DuckDB's
  Quack protocol. Its metadata is a DuckDB database (`catalog.duckdb`) and its
  data is Parquet files (`parquet/`), both in `/data`.
- **duckvector** (`extra/Dockerfile.duckvector`) takes OCSF events over the
  Vector protocol and upserts them into the lake: one table per OCSF class,
  keyed on `metadata.uid`, and an `unknown` table (`data JSON`) for events that
  do not fit.

## Install

Build and push the two images, then:

```bash
helm install ducklake deploy/helm/ducklake \
  --set ducklake.image.repository=<registry>/striem-ducklake \
  --set duckvector.image.repository=<registry>/striem-duckvector
```

Point a Vector `vector` sink at the duckvector Service (port 9200); the install
notes print the address.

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

duckvector authenticates to the server with a Quack token. Set `auth.token`,
or `auth.existingSecret` (and `auth.existingSecretKey`), or leave both empty to
have the chart generate one and keep it across upgrades.

## TLS

Quack uses TLS on every address but localhost. By default the chart makes a
self-signed certificate (a `kubernetes.io/tls` Secret, kept across upgrades)
and duckvector pins it, so no CA is involved. To use your own, set
`tls.existingSecret` to a `kubernetes.io/tls` Secret. `tls.enabled=false`
serves plain HTTP: the token and data then cross the network in the clear.

## Values

| Value | Default | |
|---|---|---|
| `ducklake.port` | `9494` | Quack port |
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
