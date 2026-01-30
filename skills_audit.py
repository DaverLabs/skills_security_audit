#!/usr/bin/env python3
"""
Convenience script to run Skills Audit from within the package directory.

Usage:
    python run.py /path/to/repo [--mode MODE] [--decision FILTER]
"""

import sys
from pathlib import Path

# Add parent directory to path so package can be imported
parent_dir = Path(__file__).parent.parent
sys.path.insert(0, str(parent_dir))

# Now import and run
from skills_audit.__main__ import main

if __name__ == "__main__":
    main()
