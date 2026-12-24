"""Look up ONE indicator with every provider that supports it: a quick check that live lookups really work.

Examples:  python -m phishtriage.lookup file 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
           python -m phishtriage.lookup ip 8.8.8.8
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .cli import build_live_providers
from .config import Secrets, load_dotenv
from .util import defang, redact

KINDS = ("file", "url", "ip", "domain")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phishtriage.lookup", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=KINDS)
    parser.add_argument("indicator")
    args = parser.parse_args(argv)

    load_dotenv()
    secrets = Secrets.from_env()
    providers, _missing = build_live_providers(secrets, float(os.environ.get("VT_RATE_PER_MIN", "4")))
    capable = [p for p in providers if args.kind in p.kinds]
    if not capable:
        print(f"No configured provider can look up this type of indicator ({args.kind}). Run 'Check my API keys'.", file=sys.stderr)
        return 2

    shown = args.indicator if args.kind == "file" else defang(args.indicator)
    print(f"Looking up {args.kind}: {shown}\n")
    worst = 0
    for provider in capable:
        try:
            result = provider.lookup(args.kind, args.indicator)
        except Exception as exc:  # never echo the message: it could contain a secret
            print(f"{provider.name:10s} error    provider failure ({type(exc).__name__})")
            worst = 1
            continue
        print(f"{provider.name:10s} {result.status:9s} {result.level}")
        print(f"           {redact(result.detail, secrets.values())}")
        if result.stats:
            print(f"           {json.dumps(result.stats, sort_keys=True)}")
        worst = max(worst, 1 if result.status in ("error",) else 0)
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
