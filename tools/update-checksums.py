#!/usr/bin/env python3
"""Refresh (or check) SCRIPT_CHECKSUMS in tfs_builder/constants.py.

VMs download scripts/setup.sh and scripts/verify.sh from GitHub main and
refuse them unless their SHA256 matches the builder's pinned value. Run this
after every script change and commit the result together with the scripts:

    python tools/update-checksums.py           # rewrite the pinned values
    python tools/update-checksums.py --check   # exit 1 if they are stale (CI)

Hashes are taken over LF line endings, which is what GitHub serves, so a
Windows checkout with CRLF still produces the right value.
"""

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONSTANTS = ROOT / "tfs_builder" / "constants.py"
SCRIPTS = ("setup.sh", "verify.sh")


def script_hash(name: str) -> str:
    data = (ROOT / "scripts" / name).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    text = CONSTANTS.read_text(encoding="utf-8")
    new_text = text
    stale = []
    for name in SCRIPTS:
        pattern = re.compile(rf"('{re.escape(name)}':\s*')([0-9a-f]{{64}})(')")
        m = pattern.search(new_text)
        if not m:
            print(f"ERROR: no SCRIPT_CHECKSUMS entry for {name} in {CONSTANTS}")
            return 2
        actual = script_hash(name)
        if m.group(2) != actual:
            stale.append(name)
            print(f"{name}: {m.group(2)[:12]}... -> {actual[:12]}...")
            new_text = pattern.sub(lambda mm: mm.group(1) + actual + mm.group(3), new_text, count=1)
        else:
            print(f"{name}: up to date ({actual[:12]}...)")

    if not stale:
        return 0
    if check_only:
        print("ERROR: SCRIPT_CHECKSUMS are stale. Run: python tools/update-checksums.py")
        return 1
    CONSTANTS.write_text(new_text, encoding="utf-8", newline="\n")
    print(f"Updated {CONSTANTS.relative_to(ROOT)} - commit it together with the script changes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
