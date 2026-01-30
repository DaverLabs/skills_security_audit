"""
Abstract Syntax Tree (AST) analysis for Python code.
"""

import ast
from typing import List, Dict, Any

from ..config import DANGEROUS_FUNCTIONS, DANGEROUS_MODULES


class ASTVisitor(ast.NodeVisitor):
    """Visitor for detecting dangerous function calls and imports"""

    def __init__(self):
        self.findings = []

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_FUNCTIONS:
            self.findings.append({"category": "dangerous_call", "line": node.lineno})
        self.generic_visit(node)

    def visit_Import(self, node):
        for n in node.names:
            if n.name.split(".")[0] in DANGEROUS_MODULES:
                self.findings.append({"category": "dangerous_import", "line": node.lineno})
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module and node.module.split(".")[0] in DANGEROUS_MODULES:
            self.findings.append({"category": "dangerous_import", "line": node.lineno})
        self.generic_visit(node)


def ast_scan_content(content: str) -> List[Dict[str, Any]]:
    """
    Scan Python code for dangerous function calls and imports using AST.

    Args:
        content: Python source code to analyze

    Returns:
        List of findings with category and line number
    """
    try:
        tree = ast.parse(content)
    except Exception:
        return []

    v = ASTVisitor()
    v.visit(tree)
    return v.findings
