# Products

One file per product: the software that logs come from. The source picker
searches these, and each product says how its logs reach StrIEM.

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
