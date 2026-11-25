# TODO

Ideas and planned work for StrIEM. Add new items to **Ideas**, move them down
as they progress, and delete or archive them once done.

Entry format:

```markdown
- [ ] **Short title** (`area`) — one-line description.
  - Why: the problem it solves or who asked for it.
  - Notes: links, files, open questions.
```

Areas: `api`, `detection`, `vector`, `ui`, `helm`, `storage`, `docs`, `ops`.

## Ideas

Not yet decided. Anything goes here.

- [ ] **Implement Athena storage** (`storage`) — run queries with
  `StartQueryExecution` / `GetQueryResults` in `lib/api/src/storage/athena.rs`.
  - Notes: it is a stub today; every read gives `501`.
- [ ] **Restore rule files from `.bak` on startup** (`detection`) — if a rule
  file differs from its `.bak`, recover from the backup.
- [ ] **Allow-list the API's `STRIEM_*` config keys** (`api`) — load only known
  keys, so stray env vars cannot break startup.
- [ ] **`ocsf-dummy` seed source** (`vector`) — give `final-ocsf`'s `ocsf-*`
  input a producer when no output is configured.

## Next up

Decided and ready to start.

- [ ] **Commit the ocsf-vrl mapping fixes** (`vector`) — the working tree of
  `../ocsf-vrl` has them (`compact!(.)`, GitHub's `type_name`); StrIEM's
  `products.json` was generated from it (`015d209-dirty`).
- [ ] **Align product logsources with SigmaHQ** (`detection`) — Okta is
  `vendor: okta, product: audit`; SigmaHQ uses `product: okta, service: okta`.
  - Notes: changes the tags of existing Okta sources; open question 5 in
    `docs/plans/source-products-and-basic-mode.md`.

## In progress

- [ ] _Example:_ **Title** (`area`) — who is on it, link to branch or PR.

## Done

- [x] **Product-oriented source picker, basic/advanced mode** (`ui`, `api`) —
  2026-11-25; `docs/plans/source-products-and-basic-mode.md`.
- [x] **Sinks mirror sources: catalog, products, basic/advanced** (`ui`,
  `api`) — 2026-11-25; any Vector sink from `sinks/catalog.json`, sink
  products in `products/sinks/`, old Slack/Email/Webhook/S3 records migrate
  on load, list/get redact secrets.
- [x] **Feed the `alerts` input that notifications read** (`api`) —
  2026-11-25; an `alerts` filter (`class_uid == 2004`) on `final-ocsf`,
  added when a notification exists. Before, Vector rejected the whole config
  once any notification was saved.
- [x] **Vector -> DuckLake** (`vector`, `api`, `ui`) — 2026-11-25: the
  duckvector sink (`lib/duckvector`) and Quack server (`lib/ducklake`), their
  Dockerfiles, the compose `ducklake` profile, the `deploy/helm/ducklake`
  chart, and a DuckLake destination product.
- [x] _Example:_ **Title** (`area`) — date finished, link to PR.
