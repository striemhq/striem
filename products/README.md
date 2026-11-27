# Products

Each file here describes one product, the software that logs come from. The
source picker searches them, and each one says how the product's logs reach
StrIEM.

`scripts/gen_products.py` turns them into `lib/api/src/sources/products.json`,
which the API embeds. After you change a file here, run:

```sh
python3 scripts/gen_products.py --ocsf-vrl ../ocsf-vrl \
    --vector /path/to/vector > lib/api/src/sources/products.json
```

`--vector` compiles each mapping with `vector validate`; leave it out only if
you have no Vector binary at hand.

## Format

```toml
id = "aws_cloudtrail"            # the file name, [a-z0-9_]
title = "AWS CloudTrail"
vendor = "Amazon Web Services"
category = "cloud_audit"         # a key of CATEGORIES in gen_products.py
aliases = ["cloudtrail"]         # more search terms
description = "..."
logsource = { product = "aws", service = "cloudtrail" }   # Sigma logsource
vrl = "ocsf-vrl:aws/cloudtrail/remap.vrl"  # or "file:<path from here>"; omit if none

[[delivery]]
id = "s3_sqs"
title = "S3 bucket + SQS notifications"
transport = "aws_s3"             # a catalog source type, or "http" (StrIEM's HTTP input)
description = "..."
basic = ["sqs.queue_url", "auth", "region"]   # shown in basic mode
preset = { compression = "auto", "decoding.codec" = "json" }  # fixed, hidden
pre_vrl = ". = .Records"         # runs before the logsource tag
# vrl = "..."                    # when this delivery's events differ
```

A product with no `vrl` is listed as "mapping required": the user writes or
pastes the mapping, and still gets the transport presets.

## Sink products

`products/sinks/*.toml` are the services that events and alerts go to: a
destination (the OCSF event stream) or a notification (alerts). The
Destinations and Notifications pickers search them. Generate them with:

```sh
python3 scripts/gen_products.py --kind sinks \
    --vector /path/to/vector > lib/api/src/sinks/products.json
```

The format is the same, with no `logsource` or `pre_vrl`:

```toml
id = "slack"
title = "Slack"
vendor = "Slack"
category = "notification"        # or "destination"
aliases = ["chat"]

[[delivery]]
id = "bot"
title = "Bot token (chat.postMessage)"
transport = "http"               # a sink type in lib/api/src/sinks/catalog.json
basic = ["auth.token"]
preset = { uri = "https://slack.com/api/chat.postMessage", "auth.strategy" = "bearer" }
vrl = "file:sinks/slack_bot.vrl" # formats each event before the sink; optional

[[delivery.param]]               # a value for the VRL's {{channel}} placeholder
name = "channel"
title = "Channel"
required = true
# default = "..."
```

A `{{name}}` in the VRL becomes a VRL string literal of the param's value
when StrIEM renders the config, so write it where a value goes
(`"channel": {{channel}}`), not inside quotes. The generator checks that the
VRL's placeholders and the params match, and with `--vector` compiles each
VRL with the defaults (or `"x"`) put in.
