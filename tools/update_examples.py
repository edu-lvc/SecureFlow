#!/usr/bin/env python3
"""Write the current configuration hash into the example edit requests.

Usage: python tools/update_examples.py [--check]
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "firewall"


def config_of(request: Path) -> Path:
    folder = request.parent.parent
    if request.name.startswith("vdom-"):
        return folder / "multi-vdom.conf"
    return next(path for path in (folder / "config.xml", folder / "config.conf") if path.is_file())


def main() -> int:
    stale = []
    for request in sorted(EXAMPLES.glob("*/edits/*.json")):
        digest = hashlib.sha256(config_of(request).read_bytes()).hexdigest()
        text = request.read_text(encoding="utf-8")
        fresh = re.sub(r'("config_sha256": ")[^"]*', lambda match: match.group(1) + digest, text)
        if fresh != text:
            stale.append(request)
            if "--check" not in sys.argv[1:]:
                request.write_bytes(fresh.encode("utf-8"))
    for request in stale:
        print(("Outdated: %s" if "--check" in sys.argv[1:] else "Updated: %s") % request.relative_to(EXAMPLES))
    return 1 if stale and "--check" in sys.argv[1:] else 0


if __name__ == "__main__":
    sys.exit(main())
