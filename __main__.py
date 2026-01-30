"""
Command-line interface for Skills Audit.

This module can be run directly with: python -m skills_audit
"""

import argparse
import json
from pathlib import Path

from .orchestrator import scan_repo


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="AI Skill Security Auditor - Analyze AI skill repositories for security risks",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modes:
  static   - Regex + AST analysis only
  prompt   - Prompt logic + fuzzing analysis
  runtime  - Runtime behavior analysis
  llm      - LLM-based intent analysis
  all      - All analysis methods (default)

Decision Filters:
  all          - Show all files (default)
  deny         - Show only files marked as deny
  review       - Show only files marked as review
  quarantine   - Show only files marked as quarantine
  deny,review  - Show files marked as deny or review (comma-separated)

Examples:
  %(prog)s /path/to/repo
  %(prog)s /path/to/repo --mode runtime
  %(prog)s /path/to/repo --mode all --decision deny,review
        """
    )

    parser.add_argument(
        "path",
        type=str,
        help="Path to the repository or directory to scan"
    )

    parser.add_argument(
        "--mode",
        type=str,
        choices=["static", "prompt", "runtime", "llm", "all"],
        default="all",
        help="Analysis mode to use (default: all)"
    )

    parser.add_argument(
        "--decision",
        type=str,
        default="all",
        help="Filter results by decision (all, deny, review, quarantine, or comma-separated list)"
    )

    args = parser.parse_args()

    # Validate path exists
    root = Path(args.path).resolve()
    if not root.exists():
        parser.error(f"Path does not exist: {args.path}")
    if not root.is_dir():
        parser.error(f"Path is not a directory: {args.path}")

    # Validate decision filter
    valid_decisions = {"all", "deny", "review", "quarantine", "allow"}
    if args.decision != "all":
        decision_parts = {d.strip() for d in args.decision.split(",")}
        invalid = decision_parts - valid_decisions
        if invalid:
            parser.error(f"Invalid decision value(s): {', '.join(invalid)}")

    # Run the scan
    result = scan_repo(root, args.mode)

    # Apply decision filter
    if args.decision != "all":
        allowed = {d.strip() for d in args.decision.split(",")}
        result["files"] = [
            f for f in result["files"] if f["decision"] in allowed
        ]

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
