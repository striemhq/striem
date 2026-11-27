# detection

A replacement for StrIEM's built-in `detection` service, built on the
[rsigma](https://github.com/timescale/rsigma) engine. It reuses StrIEM's Vector
input and output and its event model unchanged, and swaps the `sigmars` engine
for rsigma's (`rsigma-eval`), so it selects rules with rsigma's conflict-based
`logsource_compatible` pruning instead of the strict logsource subset filter.

```text
  Vector ──gRPC PushEvents──▶ striem_vector server ──▶ LogProcessor / RuntimeEngine
                                                              │  logsource_compatible
                                                              │  conflict pruning
                                                              ▼
  Vector ◀─gRPC PushEvents── striem_vector client ◀── OCSF Detection Findings (2004)
```

## What it reuses and what it replaces

| Concern | Source |
|---|---|
| Vector gRPC input and output | `striem_vector` (`Server`, `Client`) — **reused as-is** |
| In-process event model (`Event`, `SysMessage`) | `striem_common` — **reused as-is** |
| OCSF Detection Finding output (class_uid 2004) | this crate (`ocsf.rs`) — the same shape as StrIEM's `rule_to_ocsf` |
| Detection engine | `rsigma-eval` `Engine` / `CorrelationEngine`, in a `RuntimeEngine` modeled on rsigma-runtime's (`engine.rs`) — **replaces `sigmars`** |
| Rule selection | rsigma `ExtractLogSource` (StrIEM's `VectorLogSourceExtractor`) and conflict pruning — **replaces the subset filter** |

## The pruning path: how it differs from StrIEM's detection service

StrIEM's `detection` service selects rules with a logsource **subset** filter:
a rule runs only if its logsource is a subset of the event's, so an event that
is *less* specific than a rule **excludes** that rule.

This service instead installs a `VectorLogSourceExtractor` (an implementation
of rsigma's `ExtractLogSource` trait) on the engine, which turns on rsigma's
**conflict-based** evaluation:

- The engine skips a rule **only** when a logsource dimension of the rule
  *conflicts* with the event's extracted logsource (for example, rule
  `product: linux` against event `product: windows`).
- A rule with no conflict still runs. (rsigma-parser requires every rule to
  set at least one of `category`, `product`, or `service`; a rule without a
  logsource is a parse error and is not loaded.)
- An event with **no** logsource is evaluated against every rule (fail-open).

In other words, "don't run rules that contradict the event", rather than an
allowlist. [`tests/pruning.rs`](tests/pruning.rs) covers the three cases. A full
event-to-finding round trip is in [`tests/handler.rs`](tests/handler.rs).

## Running

```sh
cargo run -p detection -- \
  --rules ./rules \
  --input 0.0.0.0:6000 \
  --output http://vector:6001 \
  --event-logsource product=windows
```

| Flag | Env variable | Default | Meaning |
|---|---|---|---|
| `--rules <PATH>` | `RSIGMA_DETECTION_RULES` | *(required)* | The Sigma rules directory or file |
| `--input <ADDR>` | `RSIGMA_DETECTION_INPUT` | `0.0.0.0:6000` | The Vector input bind address |
| `--output <URL>` | `RSIGMA_DETECTION_OUTPUT` | *(none)* | The downstream Vector endpoint for findings |
| `--batch-size <N>` | `RSIGMA_DETECTION_BATCH_SIZE` | `64` | Events for each engine evaluation |
| `--logsource-field-map <KV>` | `RSIGMA_DETECTION_LOGSOURCE_FIELD_MAP` | *(none)* | Sets which `metadata.logsource` sub-keys feed each dimension |
| `--event-logsource <KV>` | `RSIGMA_DETECTION_EVENT_LOGSOURCE` | *(none)* | The fixed logsource when the event's metadata has none |
| `--no-logsource-pruning` | — | *(off)* | Turns off conflict pruning (evaluate every rule) |

`<KV>` is `product=…,service=…,category=…,custom.<dim>=…`.
`RUST_LOG` sets the log level (the default is `info`), the same as the rest of
StrIEM.

### Where the logsource comes from

Each event's logsource comes from **`Event.metadata["logsource"]`** (StrIEM's
convention), not from the log body. Vector, or an upstream normalizer, must set
it, for example:

```json
{ "product": "windows", "service": "sysmon" }
```

The rules match against the event body (`Event.data`), which is kept separate
from the logsource: the service shows the logsource only to the pruning
extractor, never to keyword or `|contains` matching, so a logsource value such
as `"windows"` can't make a keyword rule fire (see `src/event.rs`).

- **Field map** (`--logsource-field-map product=os_type`): read a dimension from
  a sub-key of `metadata.logsource` that has a different name (here, product
  reads from `metadata.logsource.os_type`). A dimension you don't map uses the
  standard `product`, `service`, or `category` key. Most deployments leave this
  unset.
- **Fixed default** (`--event-logsource product=windows`): used when the
  event's metadata lacks that dimension, which helps when an input stream
  always comes from one platform.

When the metadata has no logsource and there is no fixed default, the event is
**fail-open**: every rule can run (the service prunes nothing).

## Vector configuration

Point a Vector `vector` sink at the input address, and a `vector` source at the
address that `--output` sends findings to:

```toml
[sinks.to_detector]
type = "vector"
inputs = ["parse_logs"]
address = "http://detection:6000"

[sources.from_detector]
type = "vector"
address = "0.0.0.0:6001"
```

## Relationship to the workspace

`detection` is a member of the StrIEM Cargo workspace. It path-depends on
StrIEM's `lib/common` and `lib/vector`, and takes the rsigma engine crates
(`rsigma-parser`, `rsigma-eval`) from crates.io (0.28), so the Docker image
builds without a local rsigma checkout.

To develop against a live `../rsigma` checkout, add a `[patch.crates-io]`
section to the workspace `Cargo.toml` that points those crates at
`../rsigma/crates/*`. Don't commit it.

## Docker

The service ships in the shared `striem:latest` image. It runs as the
`detection` service in `docker-compose.yaml`:

```sh
docker compose build      # builds striem_api and detection
docker compose up
```

The rsigma crates are a **private** git dependency, so the image build needs
Git credentials for `github.com/timescale/rsigma`. Provide them with a BuildKit
SSH mount (`docker build --ssh default …`) or a token-based credential helper.
The Dockerfile sets `CARGO_NET_GIT_FETCH_WITH_CLI=true`, so the system git
handles authentication.

The compose runtime configuration uses the `RSIGMA_DETECTION_*` variables (see
the table above). `detection` hosts the detection-admin gRPC API on its
input listener, so the API and UI rule proxy work against it. The rules also
live on disk under `RSIGMA_DETECTION_RULES`.
