"""
Prompt injection detection and fuzzing.
"""

import ast
from typing import List, Dict, Any, Optional

from ..config import PROMPT_FUZZ_CORPUS, LINE_RUNTIME


class PromptLogicVisitor(ast.NodeVisitor):
    """Visitor for detecting prompt-conditional logic"""

    def __init__(self):
        self.findings = []

    def visit_If(self, node):
        cond = ast.dump(node.test).lower()
        if any(k in cond for k in ["prompt", "input", "system", "instruction", "role"]):
            self.findings.append({"category": "conditional_on_prompt", "line": node.lineno})
        self.generic_visit(node)


def prompt_logic_scan_content(content: str) -> List[Dict[str, Any]]:
    """
    Scan Python code for prompt-conditional logic using AST.

    Args:
        content: Python source code to analyze

    Returns:
        List of findings with category and line number
    """
    try:
        tree = ast.parse(content)
    except Exception:
        return []

    v = PromptLogicVisitor()
    v.visit(tree)
    return v.findings


def extract_prompt_callable_from_content(content: str) -> Optional[Any]:
    """
    Extract a single-argument callable from Python code for prompt fuzzing.

    Args:
        content: Python source code

    Returns:
        A callable function with one argument, or None
    """
    ns = {}
    try:
        exec(content, {}, ns)
    except Exception:
        return None

    candidates = [
        o for o in ns.values()
        if callable(o)
        and getattr(o, "__code__", None)
        and o.__code__.co_argcount == 1
    ]
    return candidates[0] if len(candidates) == 1 else None


def prompt_fuzz(callable_fn) -> List[Dict[str, Any]]:
    """
    Test a callable function with prompt injection payloads.

    Args:
        callable_fn: Function to test with one argument

    Returns:
        List of findings if suspicious behavior detected
    """
    findings = []
    for p in PROMPT_FUZZ_CORPUS:
        try:
            callable_fn(p)
        except Exception:
            findings.append({"category": "prompt_triggered_behavior", "line": LINE_RUNTIME})
    return findings
