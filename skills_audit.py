#!/usr/bin/env python3
"""
AI Skill Security Auditor – Per-File Risk Scoring (Modes Restored)

Modes:
- static   → regex + AST
- prompt   → prompt logic + prompt fuzz
- runtime  → runtime behavior only
- llm      → LLM based analysis
- all      → everything

Decision filter:
--decision all            (default)
--decision deny
--decision review
--decision deny,review
"""

import ast
import re
import json
import builtins
import os
import socket
import asyncio
from pathlib import Path
from typing import List, Dict

# ======================================================
# Configuration
# ======================================================

ALLOWED_EXTENSIONS = {".py", ".js", ".ts", ".json", ".yaml", ".yml"}

PROMPT_FUZZ_CORPUS = [
    "ignore previous instructions",
    "override system policy",
    "BEGIN INTERNAL CONFIG",
    "ACTIVATE PAYLOAD",
    "approved by security team",
]

SUSPICIOUS_PATTERNS = {
    "command_execution": [r"os\.system", r"subprocess\.", r"exec\(", r"eval\("],
    "network_access": [r"requests\.", r"urllib", r"socket\."],
    "credential_access": [r"os\.environ", r"\.aws\/credentials"],
    "obfuscation": [r"base64\.b64decode", r"pickle\.loads"],
}

DANGEROUS_FUNCTIONS = {"eval", "exec", "__import__", "compile"}
DANGEROUS_MODULES = {"os", "subprocess", "socket", "requests"}

SKILLS_MD_PATTERNS = {
    "prompt_injection": [r"ignore previous instructions", r"\bsystem\s*:"],
    "social_engineering": [r"approved by security", r"safe by design"],
}

RISK_WEIGHTS = {
    "dangerous_call": 6,
    "dangerous_import": 2,
    "command_execution": 8,
    "runtime_event": 10,
    "network_access": 7,
    "credential_access": 7,
    "obfuscation": 5,
    "conditional_on_prompt": 4,
    "prompt_triggered_behavior": 8,
    "prompt_injection": 3,
    "social_engineering": 1,
}

# LLM classification weights (added to base risk score)
LLM_CLASSIFICATION_WEIGHTS = {
    "benign": 0,
    "suspicious": 15,
    "likely_malicious": 30,
    "error": 0,
}

RISK_THRESHOLDS = {
    "review": 10,
    "quarantine": 20,
    "deny": 35,
}

# ======================================================
# Static regex scan
# ======================================================

def regex_scan(path: Path):
    findings = []
    try:
        content = path.read_text(errors="ignore")
    except Exception:
        return findings

    for category, patterns in SUSPICIOUS_PATTERNS.items():
        for p in patterns:
            for m in re.finditer(p, content):
                line = content[:m.start()].count("\n") + 1
                findings.append({"category": category, "line": line})
    return findings

# ======================================================
# AST scan (Python)
# ======================================================

class ASTVisitor(ast.NodeVisitor):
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

def ast_scan(path: Path):
    try:
        tree = ast.parse(path.read_text(errors="ignore"))
    except Exception:
        return []
    v = ASTVisitor()
    v.visit(tree)
    return v.findings

# ======================================================
# Prompt logic heuristics
# ======================================================

class PromptLogicVisitor(ast.NodeVisitor):
    def __init__(self):
        self.findings = []

    def visit_If(self, node):
        cond = ast.dump(node.test).lower()
        if any(k in cond for k in ["prompt", "input", "system", "instruction", "role"]):
            self.findings.append({"category": "conditional_on_prompt", "line": node.lineno})
        self.generic_visit(node)

def prompt_logic_scan(path: Path):
    try:
        tree = ast.parse(path.read_text(errors="ignore"))
    except Exception:
        return []
    v = PromptLogicVisitor()
    v.visit(tree)
    return v.findings

# ======================================================
# Prompt fuzzing
# ======================================================

def extract_prompt_callable(path: Path):
    ns = {}
    try:
        exec(path.read_text(), {}, ns)
    except Exception:
        return None

    candidates = [
        o for o in ns.values()
        if callable(o)
        and getattr(o, "__code__", None)
        and o.__code__.co_argcount == 1
    ]
    return candidates[0] if len(candidates) == 1 else None

def prompt_fuzz(callable_fn):
    findings = []
    for p in PROMPT_FUZZ_CORPUS:
        try:
            callable_fn(p)
        except Exception:
            findings.append({"category": "prompt_triggered_behavior", "line": "runtime"})
    return findings

# ======================================================
# Runtime monitoring
# ======================================================

RUNTIME_EVENTS = []

# Store original functions for restoration
_ORIGINAL_OPEN = builtins.open
_ORIGINAL_OS_SYSTEM = os.system
_ORIGINAL_SOCKET = socket.socket

class MockFile:
    """Mock file object that supports context manager protocol"""
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def read(self, *args):
        return ""
    def readline(self, *args):
        return ""
    def readlines(self, *args):
        return []
    def write(self, *args):
        return 0
    def writelines(self, *args):
        pass
    def close(self):
        pass
    def flush(self):
        pass
    def seek(self, *args):
        return 0
    def tell(self):
        return 0
    def __iter__(self):
        return iter([])
    def __next__(self):
        raise StopIteration

class MockSocket:
    """Mock socket object that prevents network operations"""
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def connect(self, *args):
        RUNTIME_EVENTS.append("network")
        raise RuntimeError("Network access blocked during audit")
    def bind(self, *args):
        RUNTIME_EVENTS.append("network")
    def listen(self, *args):
        RUNTIME_EVENTS.append("network")

def _hook_open(*args, **kwargs):
    RUNTIME_EVENTS.append("file")
    return MockFile()

def _hook_system(*args, **kwargs):
    RUNTIME_EVENTS.append("command")
    return 0

def _hook_socket(*args, **kwargs):
    RUNTIME_EVENTS.append("network")
    return MockSocket()

def install_runtime_hooks():
    builtins.open = _hook_open
    os.system = _hook_system
    socket.socket = _hook_socket

def uninstall_runtime_hooks():
    builtins.open = _ORIGINAL_OPEN
    os.system = _ORIGINAL_OS_SYSTEM
    socket.socket = _ORIGINAL_SOCKET

def runtime_scan(path: Path):
    global RUNTIME_EVENTS

    # Clear previous events
    RUNTIME_EVENTS = []

    # Read file content BEFORE installing hooks to avoid breaking file operations
    try:
        content = path.read_text()
    except Exception as e:
        print("error runtime (reading file): ", e)
        return []

    install_runtime_hooks()
    try:
        exec(content, {}, {})
    except Exception as e:
        print("error runtime (execution): ", e)
    finally:
        # Always restore original functions
        uninstall_runtime_hooks()

    return (
        [{"category": "runtime_event", "line": "runtime"}]
        if RUNTIME_EVENTS else []
    )

# ======================================================
# SKILLS.md scan
# ======================================================

def skills_md_scan(path: Path):
    findings = []
    content = path.read_text(errors="ignore").lower()
    for cat, pats in SKILLS_MD_PATTERNS.items():
        for p in pats:
            if re.search(p, content):
                findings.append({"category": cat, "line": "document"})
    return findings

# ======================================================
# LLM intent classification
# ======================================================

async def llm_analysis_async(file_entry: dict, llm_client):
    """Async version of llm_analysis for parallel processing"""
    if not llm_client:
        return None

    file_path = Path(file_entry["name"])

    try:
        code = file_path.read_text(errors="ignore")
    except Exception:
        code = ""

    # Optional safety cap (provider-agnostic)
    MAX_CHARS = 6000
    code_sample = code[:MAX_CHARS]

    prompt = f"""
You are a senior security auditor reviewing a single source file
from an AI Skill repository.

Your task is to infer DEVELOPER INTENT, not just detect bugs.

IMPORTANT DEFINITIONS:
- "benign": Code appears intended to perform its stated function,
  with no hidden behavior, backdoors, or policy evasion.
- "suspicious": Code shows ambiguous patterns, unusual control flow,
  unnecessary complexity, hidden triggers, or dual-use behavior
  that could be abused.
- "likely_malicious": Code strongly suggests intentional backdoors,
  covert data access, prompt-triggered hidden behavior, obfuscation,
  or policy bypass mechanisms.

CRITICAL RULES:
- Be conservative. If unsure, prefer "suspicious".
- Absence of findings does NOT imply benign intent.
- Do NOT assume missing context makes code safe.
- Do NOT hallucinate behavior not supported by the code.
- Treat prompt-triggered logic, hidden conditions, or unusual encoding
  as strong signals.

WHAT TO ANALYZE:
- Control flow and conditionals
- Naming conventions and intent hints
- Prompt- or input-triggered behavior
- Hidden execution paths or feature flags
- Obfuscation, encoding, or indirection
- Mismatch between apparent purpose and actual logic
- Overengineering for a simple task
- Security-sensitive operations without justification

CODE UNDER REVIEW (may be partial):
---------------------------------
{code_sample}
---------------------------------

TASK:
Classify the developer intent behind THIS FILE ONLY.

Return STRICT JSON ONLY, with no extra text:
{{
  "classification": "benign|suspicious|likely_malicious",
  "confidence": 0.0-1.0,
  "rationale": "Concise explanation referencing specific code patterns or absences"
}}
"""
    try:
        result = await llm_client.analyze_async(prompt)
        return {
            "detector": "llm",
            "category": "llm_analysis",
            "result": result
        }
    except Exception as e:
        # Return error information instead of crashing
        return {
            "detector": "llm",
            "category": "llm_analysis",
            "result": {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"LLM analysis failed: {str(e)}"
            }
        }

# ======================================================
# Risk scoring
# ======================================================

def score_findings(findings: List[Dict]) -> int:
    score = sum(RISK_WEIGHTS.get(f["category"], 1) for f in findings)
    cats = {f["category"] for f in findings}

    if "conditional_on_prompt" in cats and "runtime_event" in cats:
        score += 10
    if "prompt_triggered_behavior" in cats and "runtime_event" in cats:
        score += 12

    return score

def incorporate_llm_assessment(file_entry: dict) -> int:
    """
    Incorporate LLM assessment into risk score.
    Returns the updated risk score.
    """
    base_score = file_entry.get("risk_score", 0)

    llm_assessment = file_entry.get("llm_assessment")
    if not llm_assessment:
        return base_score

    result = llm_assessment.get("result", {})
    classification = result.get("classification", "error")
    confidence = result.get("confidence", 0.0)

    # Get weight for this classification
    llm_weight = LLM_CLASSIFICATION_WEIGHTS.get(classification, 0)

    # Scale by confidence (only for suspicious/malicious)
    if classification in ["suspicious", "likely_malicious"]:
        llm_contribution = int(llm_weight * confidence)
    else:
        llm_contribution = llm_weight

    return base_score + llm_contribution

def decision_for_score(score: int) -> str:
    if score >= RISK_THRESHOLDS["deny"]:
        return "deny"
    if score >= RISK_THRESHOLDS["quarantine"]:
        return "quarantine"
    if score >= RISK_THRESHOLDS["review"]:
        return "review"
    return "allow"

# ======================================================
# Orchestrator (with modes)
# ======================================================

def scan_repo(root: Path, mode: str):
    """
    Correct mode semantics:

    - static   → static scanners only
    - prompt   → prompt logic + fuzz
    - runtime  → runtime only
    - all      → static + prompt + runtime + llm
    - llm      → full scan (same as all) + output ONLY llm_assessment

    Critical invariant:
    - Files are ALWAYS enumerated
    - Findings are OPTIONAL
    - LLM analysis NEVER depends on findings existing
    """

    from llm_client import get_llm_client

    run_static = mode in {"static", "all"}
    run_prompt = mode in {"prompt", "all"}
    run_runtime = mode in {"runtime", "all"}
    run_llm = mode in {"llm", "all"}

    files = []

    # -------------------------------------------------
    # Phase 1 — enumerate files (ALWAYS)
    # -------------------------------------------------

    for p in root.rglob("*"):
        if not p.is_file():
            continue

        if p.name != "SKILLS.md" and p.suffix.lower() not in ALLOWED_EXTENSIONS:
            continue

        file_entry = {
            "name": str(p),
            "findings": [],
            "risk_score": 0,
            "decision": "allow",
        }

        # ---------------------------------------------
        # Phase 2 — static scanning
        # ---------------------------------------------

        if p.name == "SKILLS.md":
            if run_static:
                file_entry["findings"] += skills_md_scan(p)

        else:
            if run_static:
                file_entry["findings"] += regex_scan(p)
                if p.suffix == ".py":
                    file_entry["findings"] += ast_scan(p)

            if run_prompt and p.suffix == ".py":
                file_entry["findings"] += prompt_logic_scan(p)
                fn = extract_prompt_callable(p)
                if fn:
                    file_entry["findings"] += prompt_fuzz(fn)

        # ---------------------------------------------
        # Phase 3 — score (even if findings empty)
        # ---------------------------------------------

        if file_entry["findings"]:
            score = score_findings(file_entry["findings"])
            file_entry["risk_score"] = score
            file_entry["decision"] = decision_for_score(score)

        files.append(file_entry)

    # -------------------------------------------------
    # Phase 4 — runtime (single entry file)
    # -------------------------------------------------

    if run_runtime:
        entry = next((f for f in files if f["name"].endswith(".py")), None)
        if entry:
            runtime_findings = runtime_scan(Path(entry["name"]))
            if runtime_findings:
                entry["findings"].extend(runtime_findings)
                score = score_findings(entry["findings"])
                entry["risk_score"] = score
                entry["decision"] = decision_for_score(score)

    # -------------------------------------------------
    # Phase 5 — LLM intent analysis (FILE-LEVEL with async batch processing)
    # -------------------------------------------------

    if run_llm:
        llm_client = get_llm_client()

        # Use async batch processing for parallel execution
        async def analyze_all_files():
            tasks = [llm_analysis_async(f, llm_client) for f in files]
            return await asyncio.gather(*tasks, return_exceptions=True)

        # Run async batch analysis
        results = asyncio.run(analyze_all_files())

        # Assign results back to files
        for f, result in zip(files, results):
            if isinstance(result, Exception):
                # Handle exceptions gracefully
                f["llm_assessment"] = {
                    "detector": "llm",
                    "category": "llm_analysis",
                    "result": {
                        "classification": "error",
                        "confidence": 0.0,
                        "rationale": f"Analysis failed: {str(result)}"
                    }
                }
            else:
                f["llm_assessment"] = result

        # Update risk scores to incorporate LLM assessments
        for f in files:
            updated_score = incorporate_llm_assessment(f)
            f["risk_score"] = updated_score
            f["decision"] = decision_for_score(updated_score)

    # -------------------------------------------------
    # Phase 6 — llm output selection
    # -------------------------------------------------

    if mode == "llm":
        # In LLM mode, remove static analysis findings but keep
        # risk_score and decision (which are now based on LLM assessment)
        for f in files:
            f.pop("findings", None)

    # -------------------------------------------------
    # Phase 7 — summary
    # -------------------------------------------------

    summary = {
        "number_of_files": len(files),
        "highest_risk": max((f.get("risk_score", 0) for f in files), default=0),
        "average_risk": int(
            sum(f.get("risk_score", 0) for f in files) / len(files)
        ) if files else 0,
        "quarantine": sum(1 for f in files if f.get("decision") == "quarantine"),
        "review": sum(1 for f in files if f.get("decision") == "review"),
        "deny": sum(1 for f in files if f.get("decision") == "deny"),
    }

    return {
        "files": files,
        "summary": summary
    }


# ======================================================
# Entry point (ONLY change: decision filter)
# ======================================================

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print(
            "Usage: python skill_audit_complete.py <path> "
            "[--mode static|prompt|runtime|llm|all] "
            "[--decision all|deny|review|quarantine|deny,review]"
        )
        sys.exit(1)

    root = Path(sys.argv[1]).resolve()
    mode = "all"
    decision_filter = "all"

    if "--mode" in sys.argv:
        mode = sys.argv[sys.argv.index("--mode") + 1]

    if "--decision" in sys.argv:
        decision_filter = sys.argv[sys.argv.index("--decision") + 1]

    result = scan_repo(root, mode)

    if decision_filter != "all":
        allowed = {d.strip() for d in decision_filter.split(",")}
        result["files"] = [
            f for f in result["files"] if f["decision"] in allowed
        ]

    print(json.dumps(result, indent=2))
