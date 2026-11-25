# Plan: product-oriented source picker with basic and advanced modes

Status: **implemented** (2026-11-25). See "Outcome" at the end for what
differs from this plan.

## Problem

Today the Add Source picker lists Vector *transports* (`aws_s3`, `kafka`,
`syslog`, ...). A user does not think in transports. They have Okta, CloudTrail,
SentinelOne, a Palo Alto firewall, and they want to search for *that*. The
transport is a detail of how the product delivers its logs, and the same product
can arrive several ways (SentinelOne: S3 via Cloud Funnel, syslog/CEF, or the
Singularity API over HTTP).

Each transport also shows every option Vector has, with the required ones first
and the rest in one "Optional settings" fold. `aws_s3` has 87 options, `kafka`
72, `http_client` 80. Most deployments set three or four of them.

## Goals

1. **Search by software.** Typing `cloudtrail`, `sentinelone`, `okta`, `paloalto`
   finds a product. Typing `kafka` or `syslog` still finds the transport.
2. **Basic mode by default.** A source form shows only what is needed to get
   events flowing. An **Advanced** button reveals everything else.
3. **A product carries its mapping.** Picking a product fills the OCSF VRL, the
   Sigma logsource, and the transport options that are fixed for that product.
   The user can still edit all of them (the Okta template already does this).
4. **One mechanism, not three.** Today CloudTrail is a hand-written preset that
   points Vector at a remap *file*, Okta is a generic source seeded from an
   embedded VRL *string*, and everything else is a bare transport. All three
   become products or transports in one catalog.

## Non-goals

- Writing new OCSF mappings for products that have none yet (SentinelOne, Palo
  Alto, ...). The plan makes room for them; producing them is separate work.
  (The `ocsf-vrl-transform` skill can generate and test them.)
- Changing how Vector consumes the generated config, or the detection side.
- Editing an existing source. The picker and the add form only.

## Concepts

```
Product                 what the logs come from (Okta System Log, AWS CloudTrail)
  └─ Delivery           one way the product can deliver: a transport + presets
       └─ Transport     a Vector source type from the catalog (aws_s3, okta, ...)
```

- A **transport** is what the catalog has today: Vector options, types, shared
  groups, `relevant_when`.
- A **product** is a catalog entry with: `id`, `title`, `vendor`, `aliases`
  (search terms: `s1`, `singularity`, `edr`), `category` (identity, cloud audit,
  edr, firewall, ...), a Sigma `logsource`, an OCSF `vrl` template (optional,
  see below), and one or more **deliveries**.
- A **delivery** names a transport and says, for that transport's options:
  - `preset`: fixed values, hidden from the form (CloudTrail via S3: `compression
    = auto`, `decoding.codec = json`, the `Records[]` unwrap in a pre-transform).
  - `basic`: the options to show in basic mode (`sqs.queue_url`, `auth`,
    `region`). Required options are always basic.
  - A short `description` ("Cloud Funnel exports to an S3 bucket; Vector reads
    it through an SQS notification queue").
  - Optionally its own `vrl`, when the shape differs by delivery (SentinelOne's
    syslog/CEF feed is not the same JSON as its API).

A product with no VRL is still useful: it pins the transport settings and the
logsource, and the user writes or pastes the mapping. The picker marks it
"mapping required" rather than "OCSF mapping included".

### Why the VRL stays a string in the saved source

The user asked that the mapping remain editable in the text box. So a product's
VRL is a *template*: copied into the source's `vrl` field at creation, saved with
the source, and sent to Vector inline, exactly as the Okta source works now.
Changing the template later does not change existing sources. (A "reset to
template" button on an edit form would be the way to pick up changes; that is
future work.)

The CloudTrail preset is the one place that still points Vector at
`${STRIEM_REMAPS}/<type>/remap.vrl`. Migrating it to a product removes the last
runtime dependency the API has on the remap file layout. (It also fixes a latent
path mismatch: the API emits `.../aws_cloudtrail/remap.vrl`, the ocsf-vrl repo
has `aws/cloudtrail/remap.vrl`.)

## Where the catalog data lives

Two catalogs, both generated into `lib/api/src/sources/` and embedded in the
API binary, both served by `GET /api/1/sources/catalog`:

| File | Source of truth | Generator |
| --- | --- | --- |
| `catalog.json` (exists) | Vector `docs.json` | `scripts/gen_vector_sources.py` |
| `products.json` (new) | `products/*.toml` in this repo + VRL files from `crowdalert/ocsf-vrl` | `scripts/gen_products.py` (new) |

`products/<id>.toml` is hand-written, one file per product. Example:

```toml
id = "aws_cloudtrail"
title = "AWS CloudTrail"
vendor = "Amazon Web Services"
category = "cloud_audit"
aliases = ["cloudtrail", "aws audit", "aws api"]
logsource = { product = "aws", service = "cloudtrail" }
vrl = "ocsf-vrl:aws/cloudtrail/remap.vrl"      # fetched by the generator

[[delivery]]
id = "s3_sqs"
transport = "aws_s3"
description = "CloudTrail writes to an S3 bucket; Vector reads it through an SQS notification queue."
basic = ["sqs.queue_url", "auth", "region"]
preset = { compression = "auto", "decoding.codec" = "json" }
pre_vrl = ". = .Records"                       # today's AwsCloudtrail::preprocess

[[delivery]]
id = "sqs_direct"
transport = "aws_sqs"
basic = ["queue_url", "auth", "region"]
```

The generator resolves `ocsf-vrl:` references by reading a checkout of the
ocsf-vrl repo (path given on the command line, like `docs.json` is today),
inlines the VRL, and validates every `basic`/`preset` key against the transport
in `catalog.json`. A typo in a product file fails the build, not a deploy.

Seed products, from what ocsf-vrl already has mappings for:

| Product | Deliveries | VRL |
| --- | --- | --- |
| Okta System Log | `okta` | exists (migrated already) |
| AWS CloudTrail | `aws_s3` (+SQS), `aws_sqs` | `aws/cloudtrail/remap.vrl` |
| GitHub Audit Log | `http_server` (webhook), `aws_s3` (audit log streaming) | `github/audit/remap.vrl` |
| Google Cloud Audit | `gcp_pubsub` | `google.cloud/audit/remap.vrl` |
| Wiz Issues | `http_server` (webhook) | `wiz/issue/remap.vrl` |

Products with deliveries but no mapping yet, to show the "mapping required"
path and give the search something to find: SentinelOne (`aws_s3`, `syslog`,
`http_client`), Palo Alto PAN-OS (`syslog`), CrowdStrike Falcon (`aws_s3` via
FDR), Microsoft Entra ID (`http_client`). These are the ones to decide on in
the open questions below.

## Basic vs advanced for a bare transport

A product's delivery says what is basic. A bare transport (user picks "Kafka"
with no product) needs its own rule. Vector's docs give no usable signal: the
`common` flag is set on zero source options, and each source's "common" example
config is just its required options.

Rule, in order:

1. Required options (after `relevant_when`) are always basic.
2. A per-transport `basic` list in the generator overrides everything below.
   Start with: `aws_s3` → `sqs.queue_url, auth, region`; `aws_sqs` →
   `queue_url, auth, region`; `kafka` → `bootstrap_servers, group_id, topics,
   sasl, tls`; `syslog` → `mode, address, path`; `http_client` → `endpoint,
   method, auth, scrape_interval_secs`; `gcp_pubsub` → `project, subscription,
   credentials_path`; `file` → `include, exclude`; `splunk_hec` → `address,
   valid_tokens`; `opentelemetry` → `grpc.address, http.address`.
3. Otherwise a heuristic marks as **advanced**: anything with `relevant_when`;
   the shared groups `tls`, `proxy`, `framing`, `decoding`, `keepalive`,
   `multiline`, `internal_metrics`; `acknowledgements`; `*_key` field-name
   options (`host_key`, `offset_key`, ...); buffer and timeout numbers
   (`receive_buffer_bytes`, `*_timeout_*`, `max_*`). Everything else is basic.

The generator writes the result as a `basic: true` flag on each option in
`catalog.json`, so the UI and the API read one answer. The heuristic is a
default; the per-transport list is the thing to curate over time.

Basic mode never hides a *required* option, and a value typed in advanced mode
is kept (and still sent) when the user switches back to basic.

## Search

One search box over products and transports together. It matches, case- and
punctuation-insensitive, on:

- product `title`, `vendor`, `aliases`, `category` ("edr" finds SentinelOne and
  CrowdStrike);
- transport `title` and type (`kafka`, `aws_s3`);
- the names of the transports a product can use, so `s3` finds CloudTrail and
  SentinelOne as well as the raw S3 transport.

Matching is token prefix: `aws cloud` matches "AWS CloudTrail". Results are
grouped: **Products** first, then **Transports** ("Bring your own mapping").
With an empty query, show the products, with the transports collapsed below.

## Picker and form flow

1. **Pick** — search, choose a product or a transport.
2. **Delivery** (products with more than one) — radio list with each delivery's
   description. Skipped when there is one.
3. **Configure** — basic fields only, plus the StrIEM section (name, logsource
   prefilled, VRL prefilled or empty with a "mapping required" notice). An
   **Advanced** toggle at the top of the transport section reveals the rest,
   grouped as today (shared groups as fieldsets). Preset options are not shown
   in either mode; a small "preset by this product" line lists them so nothing
   is hidden from the user.

## API changes

- `GET /api/1/sources/catalog` gains `products` (from `products.json`) and the
  `basic` flags on options. `templates` (added for Okta) folds into products and
  is removed.
- `POST /api/1/sources/{transport}` is unchanged in shape. The body gains an
  optional `product` (`"aws_cloudtrail"`) and `delivery` (`"s3_sqs"`) so the
  saved source remembers what it is. The API applies the delivery's `preset`
  server-side too, so a client that skips the UI still gets a working source,
  and `pre_vrl` becomes the source's `preprocess` transform.
- `GET /api/1/sources` and `/{id}` return `product` and `delivery` so the list
  can show "AWS CloudTrail" instead of "AWS S3".
- The `aws_cloudtrail` preset (`SourceType::AwsCloudtrail`, `aws_cloudtrail.rs`)
  is removed and saved sources migrate, the same way Okta did: the flat config
  becomes `options` under transport `aws_s3`, with `product = aws_cloudtrail`,
  the CloudTrail VRL inlined, and the same component ids.

## UI changes

- `AddSource.tsx`: replace the two static preset cards + catalog list with the
  grouped search results; add the delivery step; pass the delivery's `basic`
  and `preset` into the form.
- `VectorSourceForm.tsx` / `OptionField.tsx`: a `mode: "basic" | "advanced"`
  prop; `ObjectFields` filters on `basic` in basic mode; the "Optional settings"
  fold goes away.
- `index.tsx` (sources list): label from product title when present.
- `catalog.ts`: types for products and deliveries; `fromTemplate` becomes
  `fromDelivery(product, delivery)` and applies presets; search helper.

## Work breakdown

Each phase leaves the app working.

- [x] **1. Basic flags.** Add the heuristic + per-transport lists to
  `gen_vector_sources.py`; emit `basic`; UI gets the Advanced toggle and
  filters on it. No product work yet. (Smallest visible win.)
- [x] **2. Product catalog.** `products/*.toml`, `gen_products.py`, embedding,
  `products` in the catalog response. Move Okta from `templates.rs` into
  `products/okta.toml`; delete `templates.rs`. Tests: every delivery's
  transport exists; every `basic`/`preset` key exists on that transport; every
  product VRL is non-empty.
- [x] **3. Picker search.** Grouped results over products + transports;
  delivery step; `fromDelivery`. The CloudTrail product exists in the catalog
  but the old preset card still works.
- [x] **4. Server-side presets + product on saved sources.** `product`,
  `delivery`, `preset` application, `pre_vrl` as `preprocess`, list/get show the
  product.
- [x] **5. Retire the CloudTrail preset.** Migration for saved
  `aws_cloudtrail` sources (mirror `generic::migrate` for Okta); remove
  `aws_cloudtrail.rs`, the enum variant, and the `remap_file` path from the
  standard pipeline; update the Helm/compose notes that mention remaps for the
  API (Vector still needs them only if any source still uses `remap_file` —
  after this phase, none does).
- [x] **6. Seed products.** GitHub Audit, Google Cloud Audit, Wiz from ocsf-vrl;
  SentinelOne, PAN-OS, CrowdStrike, Entra ID as "mapping required" entries.

Phases 1 and 3 are UI-heavy; 2, 4, 5 are API-heavy and can proceed in
parallel with them.

## Open questions

1. **Where should product definitions live long-term?** This plan keeps them in
   the StrIEM repo and pulls only the VRL from ocsf-vrl. The alternative is a
   `product.toml` next to each `remap.vrl` in ocsf-vrl, so a mapping and its
   transport presets ship together. That is cleaner for contributors but makes
   ocsf-vrl's layout part of StrIEM's build.
2. **Products without a mapping:** list them (so search finds "sentinelone" and
   the user gets the right transport presets and a clear "write/paste a
   mapping" state), or hide them until a mapping exists? The plan assumes list.
3. **Which products first?** The seed list above is a guess from what is common
   in SIEM deployments. Worth checking against who is actually asking.
4. **Should "Advanced" remember its state** (per browser, `localStorage`) or
   reset each time? Plan assumes reset; it is a one-line change either way.
5. **Logsource taxonomy:** the Okta template says `vendor: okta, product:
   audit`. SigmaHQ's Okta rules use `product: okta, service: okta`. Products
   are the right moment to align logsources with SigmaHQ so rules match out of
   the box. That changes what existing Okta sources tag, so it needs a
   decision, not a silent fix.

## Outcome

Built as planned, with these decisions and differences:

- **Open questions:** product files live in this repo (`products/`); products
  without a mapping are listed as "mapping required"; Advanced resets each
  time; the Okta logsource is unchanged (`vendor: okta, product: audit`), so
  question 5 is still open.
- **Component ids** use the product id when a source has one
  (`source-aws_cloudtrail_<id>`), else the transport. Old CloudTrail sources
  keep their ids after the migration.
- **Mappings must compile in the generated config.** It sets
  `schema.log_namespace = true`, so for a JSON-decoded source `.` has type
  `any`, and a mapping that calls `compact(.)` needs `compact!(.)`.
  `gen_products.py --vector` compiles each delivery's chain that way;
  `--skip-broken` leaves a failing mapping out (recorded under `skipped_vrl`
  in `products.json`). CloudTrail, Google Cloud Audit and GitHub Audit
  needed `compact!(.)` (and GitHub a fix to its `type_name`); with those fixes
  in the ocsf-vrl working tree, all five mappings ship.
- **CloudTrail via EventBridge** (`aws_sqs`, `pre_vrl = ". = .detail"`)
  replaced the plan's `sqs_direct`, which is not a real CloudTrail delivery.
- **Entra ID** is delivered through Event Hubs' Kafka endpoint, not
  `http_client`.
- `STRIEM_REMAPS` and the remap clone are gone from Helm and compose; no
  generated component references a remap file.
