#!/usr/bin/env python3
"""Generate StrIEM's Vector sink catalog from Vector's generated docs.

Usage:
    python3 scripts/gen_vector_sinks.py <vector>/website/data/docs.json \\
        > lib/api/src/sinks/catalog.json

Uses the same node format, shared groups and `basic` flags as the source
catalog (see gen_vector_sources.py, which this script reuses). The catalog has one
entry for each Vector sink that accepts logs, except the ones StrIEM has its
own destinations for (EXISTING) and the ones that make no sense here
(EXCLUDED). The `inputs` option is left out: StrIEM sets it.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_vector_sources as common  # noqa: E402

# Vector sinks that StrIEM has its own destinations for. Those destinations
# already use these sink type names as their stored type names.
EXISTING = {
    "file": "StrIEM's Local Files destination (parquet, one file set per OCSF class)",
    "clickhouse": "StrIEM's ClickHouse destination (creates the table Explore reads)",
}

EXCLUDED = {
    "blackhole": "drops every event",
}

# Options StrIEM sets itself.
DROPPED_OPTIONS = {"inputs"}

# The options to show in basic mode, by sink (see gen_vector_sources.BASIC).
BASIC = {
    "http": ["uri", "method", "auth", "encoding"],
    "aws_s3": ["bucket", "region", "key_prefix", "auth", "encoding", "compression"],
    "aws_cloudwatch_logs": ["group_name", "stream_name", "region", "auth", "encoding"],
    "aws_sqs": ["queue_url", "region", "auth", "encoding"],
    "splunk_hec_logs": ["endpoint", "default_token", "index", "sourcetype", "encoding"],
    "datadog_logs": ["default_api_key", "site"],
    "elasticsearch": ["endpoints", "auth", "bulk", "mode"],
    "kafka": ["bootstrap_servers", "topic", "encoding", "sasl", "tls"],
    "loki": ["endpoint", "labels", "auth", "encoding"],
    "gcp_cloud_storage": ["bucket", "credentials_path", "encoding"],
    "gcp_pubsub": ["project", "topic", "credentials_path", "encoding"],
    "azure_blob": ["connection_string", "container_name", "encoding"],
    "socket": ["mode", "address", "path", "encoding"],
    "console": ["target", "encoding"],
}

# More advanced-by-default option names for sinks (tuning that every sink has).
ADVANCED_NAMES = {
    "buffer", "batch", "request", "healthcheck", "compression", "payload_prefix", "payload_suffix",
    "request_retry_partial", "pool_size", "connection_retry_options", "ping_interval",
    "missing_field_as", "keep_alive", "clean_session", "quality_of_service", "retain",
}

# More option names that hold credentials, for sinks. The API never gives their
# values back.
SECRET_NAMES = {
    "default_api_key", "default_token", "license_key", "shared_key", "push_api_key",
    "secret_access_key", "password", "token", "api_key", "connection_string",
}


def description(sink, name):
    service = ((sink.get("features") or {}).get("send") or {}).get("to", {}).get("service", {})
    if isinstance(service, dict) and service.get("description"):
        return common.first_paragraph(service["description"])
    return f"Vector's `{name}` sink."


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("docs", help="path to vector/website/data/docs.json")
    args = parser.parse_args()

    with open(args.docs) as f:
        docs = json.load(f)

    common.ADVANCED_NAMES |= ADVANCED_NAMES
    common.SECRET_NAMES |= SECRET_NAMES

    sinks = {}
    skipped = {"existing": EXISTING, "excluded": EXCLUDED, "no_logs": []}
    for name, sink in sorted(docs["components"]["sinks"].items()):
        if name in EXISTING or name in EXCLUDED:
            continue
        if not (sink.get("input") or {}).get("logs"):
            skipped["no_logs"].append(name)
            continue
        config = {k: v for k, v in sink["configuration"].items() if k not in DROPPED_OPTIONS}
        sinks[name] = {
            "title": sink.get("title") or name,
            "description": description(sink, name),
            "options": common.convert_options(config),
        }

    shared = common.share_and_mark(sinks, BASIC, "sinks")

    catalog = {
        "generated_by": "scripts/gen_vector_sinks.py",
        "vector_version": (docs.get("versions") or [None])[0],
        "skipped": skipped,
        "shared": dict(sorted(shared.items())),
        "sinks": sinks,
    }
    json.dump(catalog, sys.stdout, indent=1)
    sys.stdout.write("\n")
    print(f"{len(sinks)} sinks, {len(shared)} shared groups; no_logs={len(skipped['no_logs'])}", file=sys.stderr)


if __name__ == "__main__":
    main()
