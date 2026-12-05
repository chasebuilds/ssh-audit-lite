"""Evaluate every rule on generated cases (3 seeds by default) and print a markdown table.

Usage: python scripts/eval.py [--seeds 1 2 3] [--cases 60] [--hardened 20] [-o docs/eval.md]
Same as `ssh-audit-lite eval`. The data is synthetic and written by the same
author as the auditor: a perfect score shows the checks fire on the faults they
were built for, not that they find problems in real configs.
"""

from __future__ import annotations

import sys

from ssh_audit_lite.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["eval", *sys.argv[1:]]))
