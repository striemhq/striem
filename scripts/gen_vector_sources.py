#!/usr/bin/env python3
"""Generate StrIEM's Vector source catalog from Vector's generated docs.

Usage:
    python3 scripts/gen_vector_sources.py <vector>/website/data/docs.json \
        > lib/api/src/sources/catalog.json

Options:
    --include-metrics   Also add the sources that emit only metrics. StrIEM
                        normalizes *log* events to OCSF, so they are left out
                        by default.

The catalog has one entry for each Vector source that emits logs, except the
sources that StrIEM already has its own inputs for (EXISTING). Each option is
trimmed to what the API needs to validate a config and the UI needs to render a
form:

    {
      "type": "string" | "uint" | "float" | "bool" | "char"
            | "array" | "object" | "map",
      "description": "...",          # first paragraph only
      "required": true,              # omitted when false
      "relevant_when": "mode = \"tcp\"",
      "enum": {"value": "description"},
      "default": ..., "example": ..., "unit": "seconds",
      "secret": true,                # never shown back by the API
      "basic": true,                 # shown in the form's basic mode
      "items": {...},                # array element
      "options": {...},              # object fields
      "values": {...},               # map values (free-form keys)
      "variants": {...}              # a union: exactly one variant's options
    }

A top-level option group (an object or a map) with the same structure in two
or more sources (for example `decoding`, `framing`, `tls`, `proxy`) moves to
"shared", and each source refers to it as {"$ref": "<name>"}. The options of the
AWS sources (`auth`, `region`, `endpoint`) are shared as one `aws_*` family. AWS authentication is defined by hand
as a union (see AWS_AUTH_VARIANTS), because the docs flatten its variants and
mark the fields of each variant as required.

Each option that the form shows in basic mode has `"basic": true` (see
`mark_basic`). Required options are always basic. A source in BASIC lists its
basic options by hand; any other option is basic unless an ADVANCED_* rule marks it advanced.
Vector's docs have no usable signal for this: no source option is marked
`common`.
"""

import argparse
import collections
import json
import re
import sys

# Vector sources that StrIEM already has its own inputs for.
EXISTING = {"http_server"}

# Vector sources that cannot work in StrIEM's generated config.
EXCLUDED = {
    # The generated config already reads stdin with its placeholder source
    # (`logsource-dummy`), and Vector lets only one component claim a file
    # descriptor. In a container there is no stdin to read anyway.
    "stdin": "the generated config already uses stdin",
}

# Option names that hold credentials. The API never gives their values back.
SECRET_NAMES = {
    "password",
    "secret_access_key",
    "token",
    "valid_tokens",
    "access_keys",
    "key_pass",
    "seed",
    "connection_string",
    "api_key",
}

# Options whose type in docs.json is wrong. Each fix is checked against
# Vector's source code; `vector validate` rejects the documented type.
TYPE_FIXES = {
    # src/sources/pulsar.rs: `topics: Vec<String>`, documented as a string.
    ("pulsar", "topics"): {"type": "array", "items": {"type": "string"}},
}

# The options to show in basic mode, by source, as dotted paths into inline
# objects (`sqs.queue_url`). For these sources only the listed options and the
# required ones are basic. Inside a listed object with no listed fields, and
# for every other source, the heuristic below decides.
BASIC = {
    "aws_s3": ["sqs.queue_url", "auth", "region"],
    "aws_sqs": ["queue_url", "auth", "region"],
    "kafka": ["bootstrap_servers", "group_id", "topics", "sasl", "tls"],
    "syslog": ["mode", "address", "path"],
    "socket": ["mode", "address", "path", "decoding"],
    "http_client": ["endpoint", "method", "auth", "headers", "scrape_interval_secs"],
    "gcp_pubsub": ["project", "subscription", "credentials_path"],
    "file": ["include", "exclude"],
    "splunk_hec": ["address", "valid_tokens"],
    "opentelemetry": ["grpc.address", "http.address"],
    "okta": ["domain", "token"],
    "kubernetes_logs": ["extra_label_selector", "extra_namespace_label_selector"],
    "docker_logs": ["docker_host", "include_containers", "exclude_containers"],
    "journald": ["include_units", "exclude_units", "current_boot_only"],
}

# The heuristic: an option is advanced when its name is one of these...
ADVANCED_NAMES = {
    "tls", "tls_options", "proxy", "framing", "decoding", "keepalive", "multiline",
    "internal_metrics", "acknowledgements", "imds", "endpoint", "librdkafka_options",
    "metrics", "data_dir", "fingerprint", "encoding", "line_delimiter", "oldest_first",
    "read_from", "permit_origin", "socket_file_mode", "connection_limit", "force_path_style",
    "auto_partial_merge", "partial_event_marker_field", "timezone", "deferred",
}
# ...or it matches one of these (field-name options, buffers, timeouts, tuning).
ADVANCED_PATTERNS = [
    r"_key$", r"_key_field$", r"^key_field$", r"^store_", r"buffer", r"timeout",
    r"^max_", r"_concurrency$", r"_ms$", r"^retry_", r"^ignore_", r"^glob_",
    r"rotate_wait", r"^remove_after", r"_annotation_fields$", r"^use_apiserver",
    r"^self_node_name$", r"^delay_", r"^drain_", r"^full_response", r"^ack_deadline",
    r"^keepalive_", r"^subscriber_capacity$", r"^client_concurrency$", r"^delete_failed",
    r"^ingestion_timestamp", r"^kube_config", r"^journalctl_path$", r"^extra_args$",
    r"^batch_size$", r"^emit_cursor$", r"^load_timeout",
]


def heuristic_basic(name, node):
    """Decides whether an option with no BASIC entry is basic."""
    if node.get("required"):
        return True
    if node.get("relevant_when"):
        return False
    if node.get("secret"):
        return True
    if name in ADVANCED_NAMES:
        return False
    return not any(re.search(p, name) for p in ADVANCED_PATTERNS)


def mark_basic(options, listed=None, where=""):
    """Sets `basic: true` on the basic options, and recurses into inline
    objects and union variants. `listed` is the BASIC entry for this level, or
    None to use the heuristic."""
    tops = None if listed is None else {p.split(".")[0] for p in listed}
    for name, node in options.items():
        children = None
        if listed is not None:
            basic = bool(node.get("required")) or name in tops
            nested = [p.split(".", 1)[1] for p in listed if p.startswith(name + ".")]
            children = nested or None
        else:
            basic = heuristic_basic(name, node)
        if "$ref" in node:
            if children:
                raise SystemExit(f"{where}{name}: BASIC cannot list fields of the shared group {node['$ref']}")
        if basic:
            node["basic"] = True
        if node.get("options"):
            mark_basic(node["options"], children, f"{where}{name}.")
        elif children:
            raise SystemExit(f"{where}{name}: BASIC lists fields, but it has none")
        for variant in (node.get("variants") or {}).values():
            mark_basic(variant["options"], None, f"{where}{name}.")


# AWS authentication: the variants of Vector's `AwsAuthentication`, in the
# order that the validator tries them. Each lists its fields; `True` marks a
# required field. The field definitions come from the docs.
AWS_AUTH_VARIANTS = {
    "default": {
        "title": "Default credential chain",
        "description": "Environment variables, the shared config files, or the instance/pod role.",
        "fields": {"region": False, "profile": False, "imds": False, "load_timeout_secs": False},
    },
    "access_key": {
        "title": "Access key",
        "description": "A static access key ID and secret access key.",
        "fields": {
            "access_key_id": True,
            "secret_access_key": True,
            "assume_role": False,
            "external_id": False,
            "session_name": False,
            "region": False,
        },
    },
    "credentials_file": {
        "title": "Credentials file",
        "description": "A profile in an AWS credentials file.",
        "fields": {"credentials_file": True, "profile": False, "region": False},
    },
    "assume_role": {
        "title": "Assume role",
        "description": "Assume an IAM role with the default credentials.",
        "fields": {
            "assume_role": True,
            "external_id": False,
            "session_name": False,
            "imds": False,
            "load_timeout_secs": False,
            "region": False,
        },
    },
}


def first_paragraph(text):
    """The first paragraph, as plain text: `[text](url)` and `[text][ref]`
    links keep their text."""
    paragraph = (text or "").strip().split("\n\n")[0].replace("\n", " ").strip()
    paragraph = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", paragraph)
    return re.sub(r"\[([^\]]+)\]\[[^\]]*\]", r"\1", paragraph)


def convert(opt, name):
    """Converts one docs option to a catalog node."""
    kind, spec = next(iter(opt["type"].items()))
    spec = spec or {}
    node = {}
    if opt.get("description"):
        node["description"] = first_paragraph(opt["description"])
    if opt.get("required"):
        node["required"] = True
    if opt.get("relevant_when"):
        node["relevant_when"] = opt["relevant_when"]
    if name in SECRET_NAMES:
        node["secret"] = True

    if kind == "string":
        node["type"] = "string"
        if "enum" in spec:
            node["enum"] = {k: first_paragraph(v) for k, v in spec["enum"].items()}
    elif kind in ("uint", "float", "bool"):
        node["type"] = kind
    elif kind == "ascii_char":
        node["type"] = "char"
    elif kind == "array":
        node["type"] = "array"
        node["items"] = convert({"type": spec["items"]["type"]}, name)
        node["items"].pop("secret", None)
    elif kind == "object":
        options = spec.get("options") or {}
        if not options or "*" in options:
            node["type"] = "map"
            if "*" in options:
                node["values"] = convert(options["*"], name)
                node["values"].pop("description", None)
        else:
            node["type"] = "object"
            node["options"] = convert_options(options)
    else:
        raise SystemExit(f"unknown option type {kind!r} for {name}")

    if "default" in spec:
        node["default"] = spec["default"]
    examples = spec.get("examples")
    if examples and kind != "object":
        node["example"] = examples[0]
    if spec.get("unit"):
        node["unit"] = spec["unit"]
    return node


def convert_options(options):
    return {
        name: convert(opt, name)
        for name, opt in sorted(options.items())
        if name != "type" and not opt.get("deprecated")
    }


def structure(node):
    """Returns the node without its prose, so two options can be compared by shape."""
    if isinstance(node, dict):
        return {k: structure(v) for k, v in node.items() if k not in ("description", "example")}
    if isinstance(node, list):
        return [structure(v) for v in node]
    return node


def source_description(src, name):
    for key in ("receive", "collect"):
        service = ((src.get("features") or {}).get(key) or {}).get("from", {}).get("service", {})
        if isinstance(service, dict) and service.get("description"):
            return first_paragraph(service["description"])
    return f"Vector's `{name}` source."


def group_name(option, sources, taken):
    """Returns a name for a shared option group: `aws_auth` when all its sources are
    AWS sources, else the option name, made unique with the first source."""
    prefixes = {s.split("_")[0] for s in sources}
    base = f"{prefixes.pop()}_{option}" if len(prefixes) == 1 else option
    name = base if base not in taken else f"{base}_{sorted(sources)[0]}"
    taken.add(name)
    return name


def aws_auth(flat):
    """Builds the AWS auth union from the flattened docs fields."""
    fields = flat["options"]
    variants = {}
    for key, variant in AWS_AUTH_VARIANTS.items():
        options = {}
        for field, required in variant["fields"].items():
            if field not in fields:
                raise SystemExit(f"AWS auth field {field!r} is not in the docs")
            node = dict(fields[field])
            node.pop("required", None)
            if required:
                node["required"] = True
            if field == "secret_access_key":
                node["secret"] = True
            options[field] = node
        variants[key] = {
            "title": variant["title"],
            "description": variant["description"],
            "options": options,
        }
    union = {k: v for k, v in flat.items() if k != "options"}
    union["variants"] = variants
    return union


def share_and_mark(components, basic, kind):
    """Moves each top-level option group that two or more components share into
    the shared groups, returns those groups, and sets the `basic` flags. `components`
    maps a name to `{"options": ...}`; `basic` is that kind's BASIC table.
    Also used by gen_vector_sinks.py."""
    by_structure = collections.defaultdict(list)
    for name, comp in components.items():
        for option, node in comp["options"].items():
            key = (option, json.dumps(structure(node), sort_keys=True))
            by_structure[key].append(name)

    shared = {}
    taken = set()
    # When several shared groups have the same option name, the largest keeps
    # the plain name.
    for (option, _), users in sorted(by_structure.items(), key=lambda kv: (kv[0][0], -len(kv[1]))):
        if len(users) < 2:
            continue
        node = components[users[0]]["options"][option]
        aws_family = all(u.startswith("aws_") for u in users)
        if node["type"] not in ("object", "map") and not aws_family:
            continue
        group = group_name(option, users, taken)
        if group == "aws_auth":
            node = aws_auth(node)
        shared[group] = node
        for user in users:
            components[user]["options"][option] = {"$ref": group}

    for name, group in shared.items():
        if group.get("options"):
            mark_basic(group["options"], None, f"shared.{name}.")
        for variant in (group.get("variants") or {}).values():
            mark_basic(variant["options"], None, f"shared.{name}.")
    for name, comp in components.items():
        listed = basic.get(name)
        if listed is not None:
            missing = [p for p in listed if p.split(".")[0] not in comp["options"]]
            if missing:
                raise SystemExit(f"BASIC[{name!r}] names unknown options: {missing}")
        mark_basic(comp["options"], listed, f"{name}.")
    unknown = set(basic) - set(components)
    if unknown:
        raise SystemExit(f"BASIC names unknown {kind}: {sorted(unknown)}")
    return shared


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("docs", help="path to vector/website/data/docs.json")
    parser.add_argument("--include-metrics", action="store_true")
    args = parser.parse_args()

    with open(args.docs) as f:
        docs = json.load(f)
    all_sources = docs["components"]["sources"]

    sources = {}
    skipped = {"existing": [], "metrics_only": []}
    for name, src in sorted(all_sources.items()):
        outputs = sorted((src.get("output") or {}).keys())
        if name in EXISTING:
            skipped["existing"].append(name)
            continue
        if name in EXCLUDED:
            skipped.setdefault("excluded", {})[name] = EXCLUDED[name]
            continue
        if "logs" not in outputs and not args.include_metrics:
            skipped["metrics_only"].append(name)
            continue
        options = convert_options(src["configuration"])
        for (source, option), fix in TYPE_FIXES.items():
            if source == name and option in options:
                node = options[option]
                example = node.pop("example", None)
                node.update(fix)
                if example is not None:
                    node["example"] = [example]
        sources[name] = {
            "title": src.get("title") or name,
            "description": source_description(src, name),
            "outputs": outputs,
            "options": options,
        }
        # A source with no default output stream sends its logs on a named one
        # (for example `opentelemetry`), which StrIEM must read instead.
        ports = [o.get("name") for o in src.get("outputs") or []]
        if ports and "<component_id>" not in ports and "logs" in ports:
            sources[name]["log_output"] = "logs"

    shared = share_and_mark(sources, BASIC, "sources")

    catalog = {
        "generated_by": "scripts/gen_vector_sources.py",
        "vector_version": (docs.get("versions") or [None])[0],
        "skipped": skipped,
        "shared": dict(sorted(shared.items())),
        "sources": sources,
    }
    json.dump(catalog, sys.stdout, indent=1, sort_keys=False)
    sys.stdout.write("\n")
    print(
        f"{len(sources)} sources, {len(shared)} shared groups; "
        f"skipped existing={skipped['existing']} metrics_only={len(skipped['metrics_only'])}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
