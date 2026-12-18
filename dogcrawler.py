#!/usr/bin/env python3
"""Executable entry point for DogCrawler v1.0."""

import sys

from dogcrawler.bootstrap import ensure_environment

if __name__ == "__main__":
    ensure_environment()
    from dogcrawler.cli import main

    sys.exit(main())
