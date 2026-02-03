"""
Static code analysis using regex pattern matching.
"""

from typing import List, Dict, Any

from ..config import COMPILED_SUSPICIOUS_PATTERNS


def regex_scan_content(content: str) -> List[Dict[str, Any]]:
    """
    Scan file content for suspicious patterns using pre-compiled regex.

    Args:
        content: File content to scan

    Returns:
        List of findings with category and line number
    """
    findings = []

    # Use pre-compiled patterns for better performance
    for category, compiled_patterns in COMPILED_SUSPICIOUS_PATTERNS.items():
        for pattern in compiled_patterns:
            for m in pattern.finditer(content):
                line = content[:m.start()].count("\n") + 1
                findings.append({"category": category, "line": line})

    return findings
