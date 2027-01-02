#!/usr/bin/env python3
"""Load one catalogue scenario into Security Onion, or describe its data. Runs on Kali.

    python data-fusion-pipeline/data-pipeline.py <scenario-id> <analysis|ingest> [options]
    python data-fusion-pipeline/data-pipeline.py --list

Exit codes: 0 success, 1 verification failed, 2 usage or preflight error, 3 no data yet.
Standard library only (Python 3.9+).
"""
import sys

# Python looks for "pipeline" next to this file, so the command works from any folder.
from pipeline import cli

if __name__ == "__main__":  # true when run as a program, not when imported
    sys.exit(cli.main())
