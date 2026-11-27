#!/usr/bin/env python3
"""Generate StrIEM's product catalog from products/*.toml.

Usage:
    python3 scripts/gen_products.py --ocsf-vrl ../ocsf-vrl \\
        [--vector /path/to/vector] > lib/api/src/sources/products.json
    python3 scripts/gen_products.py --kind sinks \\
        [--vector /path/to/vector] > lib/api/src/sinks/products.json

A product is the software that logs come from (Okta, AWS CloudTrail, ...).
Each has one or more deliveries: a transport (a source type in catalog.json,
or `http` for StrIEM's own HTTP input), the transport options that the product
fixes (`preset`), and the ones to show in basic mode (`basic`). See
products/README.md for the file format.

The generator:
- reads `vrl = "ocsf-vrl:<path>"` from the ocsf-vrl checkout, and
  `vrl = "file:<path>"` relative to products/, and inlines the text;
- checks every `basic` and `preset` path against the transport's options in
  catalog.json, so a typo fails here, not in a deploy;
- with --vector, compiles each delivery's VRL with `vector validate`, in the
  chain that the API builds ([pre_vrl ->] mapping) and with the generated
  config's log namespace, because Vector rejects its whole config when one
  remap does not compile. In that config the type of `.` comes from the
  source, and is often `any`: then `compact(.)` must be `compact!(.)`.
  A mapping that does not compile fails the run, or with --skip-broken is
  left out (the product shows "mapping required") with a warning.

With --kind sinks it reads products/sinks/*.toml: the services that events
and alerts go to (Slack, Splunk, an S3 archive, ...). A sink product has a
`category` of destination or notification and no logsource. A delivery's
transport is a sink type in lib/api/src/sinks/catalog.json, its `vrl` (from
`file:` only) formats each event before the sink, and its `param`s are the
values that the VRL names as `{{name}}`. StrIEM puts each one in as a VRL
string literal when it renders the config.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Product categories: the key in a product file, and its label in the picker.
# The label is also a search term ("edr" finds SentinelOne).
CATEGORIES = {
    "identity": "Identity",
    "cloud_audit": "Cloud audit",
    "saas_audit": "SaaS audit",
    "edr": "Endpoint (EDR)",
    "firewall": "Firewall",
    "cspm": "Cloud security posture",
}

# The categories of sink products: the UI section that lists them.
SINK_CATEGORIES = {
    "destination": "Destination",
    "notification": "Notification",
}

# StrIEM's own HTTP input. It has no Vector options to set.
HTTP_TRANSPORT = "http"

PLACEHOLDER = re.compile(r"\{\{\s*([a-z0-9_]+)\s*\}\}")

ID = re.compile(r"^[a-z0-9_]+$")


def fail(message):
    raise SystemExit(f"gen_products: {message}")


def resolve(node, shared):
    if "$ref" in node:
        return shared[node["$ref"]]
    return node


def has_path(options, path, shared):
    """Returns whether the dotted `path` names an option, through objects and unions."""
    name, _, rest = path.partition(".")
    node = options.get(name)
    if node is None:
        return False
    node = resolve(node, shared)
    if not rest:
        return True
    if node.get("options"):
        return has_path(node["options"], rest, shared)
    return any(has_path(v["options"], rest, shared) for v in (node.get("variants") or {}).values())


def read_vrl(ref, ocsf_vrl, where):
    scheme, _, path = ref.partition(":")
    if scheme == "ocsf-vrl":
        full = os.path.join(ocsf_vrl, path)
    elif scheme == "file":
        full = os.path.join(ROOT, "products", path)
    else:
        fail(f"{where}: vrl must start with ocsf-vrl: or file:, not {ref!r}")
    try:
        with open(full) as f:
            text = f.read()
    except OSError as e:
        fail(f"{where}: {e}")
    if not text.strip():
        fail(f"{where}: {full} is empty")
    return text


def check_vrl(vector, chains):
    """Compiles each chain of VRL programs (run one after the other) with
    `vector validate`. Returns the failures."""
    failures = {}
    for where, programs in chains.items():
        transforms, previous = {}, "in"
        for i, program in enumerate(programs):
            transforms[f"t{i}"] = {"type": "remap", "inputs": [previous], "source": program}
            previous = f"t{i}"
        config = {
            # As in the generated config: with the log namespace, the type of
            # `.` comes from the source's schema.
            "schema": {"log_namespace": True},
            # JSON decoding leaves the fields of `.` unknown, as with a real
            # transport (aws_s3, kafka, ...) that decodes JSON.
            "sources": {"in": {"type": "demo_logs", "format": "json", "decoding": {"codec": "json"}}},
            "transforms": transforms,
            "sinks": {"out": {"type": "blackhole", "inputs": [previous]}},
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(config, f)
        try:
            result = subprocess.run(
                [vector, "validate", "--no-environment", f.name], capture_output=True, text=True
            )
        finally:
            os.unlink(f.name)
        if result.returncode != 0:
            errors = [l for l in result.stdout.splitlines() + result.stderr.splitlines() if "error[" in l]
            failures[where] = errors or [result.stdout.strip()[-400:]]
    return failures


def load(path, catalog, ocsf_vrl, kind="sources"):
    sinks = kind == "sinks"
    categories = SINK_CATEGORIES if sinks else CATEGORIES
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    stem = os.path.splitext(os.path.basename(path))[0]
    pid = raw.get("id")
    if pid != stem or not ID.match(pid or ""):
        fail(f"{path}: id must be the file name ({stem!r}) and match {ID.pattern}")
    for key in ("title", "vendor", "category"):
        if not raw.get(key):
            fail(f"{pid}: {key} is required")
    if raw["category"] not in categories:
        fail(f"{pid}: unknown category {raw['category']!r}; add it to {'SINK_' if sinks else ''}CATEGORIES")
    known = {"id", "title", "vendor", "category", "aliases", "description", "vrl", "delivery"}
    if not sinks:
        known.add("logsource")
    if set(raw) - known:
        fail(f"{pid}: unknown keys {sorted(set(raw) - known)}")
    logsource = raw.get("logsource") or {}
    if set(logsource) - {"vendor", "product", "service"}:
        fail(f"{pid}: logsource has only vendor, product, service")

    product = {
        "title": raw["title"],
        "vendor": raw["vendor"],
        "category": raw["category"],
        "aliases": raw.get("aliases", []),
        "description": raw.get("description", ""),
        "deliveries": [],
    }
    if not sinks:
        product["logsource"] = logsource
    if raw.get("vrl"):
        product["vrl"] = read_vrl(raw["vrl"], ocsf_vrl, pid)

    deliveries = raw.get("delivery") or []
    if not deliveries:
        fail(f"{pid}: needs at least one [[delivery]]")
    seen = set()
    dkeys = {"id", "title", "transport", "description", "basic", "preset", "vrl"}
    dkeys |= {"param"} if sinks else {"pre_vrl"}
    for d in deliveries:
        did = d.get("id", "")
        where = f"{pid}.{did}"
        if not ID.match(did) or did in seen:
            fail(f"{where}: a delivery id must be unique and match {ID.pattern}")
        seen.add(did)
        if set(d) - dkeys:
            fail(f"{where}: unknown keys {sorted(set(d) - dkeys)}")
        transport = d.get("transport")
        basic = d.get("basic", [])
        preset = d.get("preset", {})
        if transport == HTTP_TRANSPORT and not sinks:
            if basic or preset:
                fail(f"{where}: the http transport has no options for basic or preset")
        else:
            spec = catalog[kind].get(transport)
            if spec is None:
                fail(f"{where}: transport {transport!r} is not in catalog.json")
            for p in basic + list(preset):
                if not has_path(spec["options"], p, catalog["shared"]):
                    fail(f"{where}: {transport} has no option {p!r}")
            for p in preset:
                if p in basic:
                    fail(f"{where}: {p!r} is both basic and preset")
        delivery = {"id": did, "title": d.get("title") or did, "transport": transport}
        for key in ("description", "pre_vrl"):
            if d.get(key):
                delivery[key] = d[key]
        if basic:
            delivery["basic"] = basic
        if preset:
            delivery["preset"] = preset
        if d.get("vrl"):
            delivery["vrl"] = read_vrl(d["vrl"], ocsf_vrl, where)
        if sinks:
            delivery["params"] = load_params(d.get("param") or [], where)
            names = {p["name"] for p in delivery["params"]}
            used = set(PLACEHOLDER.findall(delivery.get("vrl") or product.get("vrl") or ""))
            if used != names:
                fail(f"{where}: the VRL names {sorted(used)}, the params are {sorted(names)}")
        product["deliveries"].append(delivery)
    return pid, product


def load_params(params, where):
    out, seen = [], set()
    for p in params:
        name = p.get("name", "")
        if not ID.match(name) or name in seen:
            fail(f"{where}: a param name must be unique and match {ID.pattern}")
        seen.add(name)
        if set(p) - {"name", "title", "description", "required", "default"}:
            fail(f"{where}.{name}: unknown keys {sorted(set(p) - {'name'})}")
        param = {"name": name, "title": p.get("title") or name}
        for key in ("description", "default"):
            if key in p:
                param[key] = str(p[key])
        if p.get("required"):
            param["required"] = True
        out.append(param)
    return out


def fill_params(vrl, params):
    """Returns the VRL with each placeholder filled in, for a compile check."""
    defaults = {p["name"]: p.get("default", "x") for p in params}
    return PLACEHOLDER.sub(lambda m: json.dumps(defaults[m.group(1)]), vrl)


def git_commit(path):
    try:
        out = subprocess.run(
            ["git", "-C", path, "describe", "--always", "--dirty"], capture_output=True, text=True, check=True
        )
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--kind", choices=["sources", "sinks"], default="sources")
    parser.add_argument("--ocsf-vrl", help="path to a checkout of crowdalert/ocsf-vrl (sources)")
    parser.add_argument("--vector", help="a vector binary, to compile each VRL")
    parser.add_argument(
        "--skip-broken",
        action="store_true",
        help="leave out a mapping that does not compile, in place of failing",
    )
    parser.add_argument("--products")
    parser.add_argument("--catalog")
    args = parser.parse_args()
    sinks = args.kind == "sinks"
    if not sinks and not args.ocsf_vrl:
        parser.error("--ocsf-vrl is required for sources")
    args.products = args.products or os.path.join(ROOT, "products", "sinks" if sinks else "")
    args.catalog = args.catalog or os.path.join(ROOT, f"lib/api/src/{args.kind}/catalog.json")

    with open(args.catalog) as f:
        catalog = json.load(f)

    products = {}
    for name in sorted(os.listdir(args.products)):
        if name.endswith(".toml"):
            pid, product = load(os.path.join(args.products, name), catalog, args.ocsf_vrl, args.kind)
            products[pid] = product

    skipped = {}
    if args.vector:
        # Each delivery as the API builds it: [pre_vrl ->] mapping.
        chains = {}
        for pid, p in products.items():
            for d in p["deliveries"]:
                chain = [d["pre_vrl"]] if d.get("pre_vrl") else []
                mapping = d.get("vrl") or p.get("vrl")
                if mapping:
                    chain.append(fill_params(mapping, d.get("params") or []))
                if chain:
                    chains[(pid, d["id"])] = chain
        failures = check_vrl(args.vector, {f"{pid}.{did}": c for (pid, did), c in chains.items()})
        for where, errors in failures.items():
            print(f"{where}: does not compile", file=sys.stderr)
            for e in errors:
                print(f"    {e}", file=sys.stderr)
        if failures and not args.skip_broken:
            fail("fix the VRL above, or run with --skip-broken to leave those mappings out")
        for where, errors in failures.items():
            pid, did = where.split(".", 1)
            product = products[pid]
            delivery = next(d for d in product["deliveries"] if d["id"] == did)
            if "vrl" in delivery:
                del delivery["vrl"]
            elif "vrl" in product:
                del product["vrl"]
            skipped[where] = errors
            print(f"{where}: mapping left out (--skip-broken)", file=sys.stderr)

    out = {
        "generated_by": "scripts/gen_products.py" + (" --kind sinks" if sinks else ""),
        "ocsf_vrl": git_commit(args.ocsf_vrl) if args.ocsf_vrl else None,
        "categories": SINK_CATEGORIES if sinks else CATEGORIES,
        # Mappings that did not compile and were left out (--skip-broken).
        "skipped_vrl": skipped,
        "products": products,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")
    mapped = sum(1 for p in products.values() if p.get("vrl") or any(d.get("vrl") for d in p["deliveries"]))
    what = "a payload format" if sinks else "an OCSF mapping"
    print(
        f"{len(products)} products ({mapped} with {what}), "
        f"{sum(len(p['deliveries']) for p in products.values())} deliveries"
        + ("; VRL compiled" if args.vector else "; VRL not compiled (no --vector)"),
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
