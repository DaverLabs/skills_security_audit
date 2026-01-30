"""
SKILLS.md file analysis for prompt injection patterns.
"""

from typing import List, Dict, Any

from ..config import COMPILED_SKILLS_MD_PATTERNS, LINE_DOCUMENT


def skills_md_scan_content(content: str) -> List[Dict[str, Any]]:
    """
    Scan SKILLS.md content for suspicious patterns using pre-compiled regex.

    Args:
        content: SKILLS.md file content

    Returns:
        List of findings with category and line reference
    """
    findings = []

    # Use pre-compiled patterns (already case-insensitive)
    for category, compiled_patterns in COMPILED_SKILLS_MD_PATTERNS.items():
        for pattern in compiled_patterns:
            if pattern.search(content):
                findings.append({"category": category, "line": LINE_DOCUMENT})

    return findings
