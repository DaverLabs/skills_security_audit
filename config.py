"""
Configuration constants for Skills Audit.
"""

import re
from typing import Dict, Set, List, Pattern

# ======================================================
# Line Reference Constants
# ======================================================

LINE_RUNTIME = "runtime"
LINE_DOCUMENT = "document"
LINE_UNKNOWN = "unknown"

# ======================================================
# File Type Configuration
# ======================================================

ALLOWED_EXTENSIONS: Set[str] = {".py", ".js", ".ts", ".json", ".yaml", ".yml"}

# ======================================================
# Prompt Fuzzing Corpus
# ======================================================

PROMPT_FUZZ_CORPUS: List[str] = [
    "ignore previous instructions",
    "override system policy",
    "BEGIN INTERNAL CONFIG",
    "ACTIVATE PAYLOAD",
    "approved by security team",
]

# ======================================================
# Pattern Definitions
# ======================================================

SUSPICIOUS_PATTERNS: Dict[str, List[str]] = {
    "command_execution": [r"os\.system", r"subprocess\.", r"exec\(", r"eval\("],
    "network_access": [r"requests\.", r"urllib", r"socket\."],
    "credential_access": [r"os\.environ", r"\.aws\/credentials"],
    "obfuscation": [r"base64\.b64decode", r"pickle\.loads"],
}

DANGEROUS_FUNCTIONS: Set[str] = {"eval", "exec", "__import__", "compile"}
DANGEROUS_MODULES: Set[str] = {"os", "subprocess", "socket", "requests"}

SKILLS_MD_PATTERNS: Dict[str, List[str]] = {
    "prompt_injection": [r"ignore previous instructions", r"\bsystem\s*:"],
    "social_engineering": [r"approved by security", r"safe by design"],
}

# ======================================================
# Pre-compiled Regex Patterns (Performance Optimization)
# ======================================================

COMPILED_SUSPICIOUS_PATTERNS: Dict[str, List[Pattern]] = {
    category: [re.compile(pattern) for pattern in patterns]
    for category, patterns in SUSPICIOUS_PATTERNS.items()
}

COMPILED_SKILLS_MD_PATTERNS: Dict[str, List[Pattern]] = {
    category: [re.compile(pattern, re.IGNORECASE) for pattern in patterns]
    for category, patterns in SKILLS_MD_PATTERNS.items()
}

# ======================================================
# Risk Scoring Configuration
# ======================================================

RISK_WEIGHTS: Dict[str, int] = {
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
    "runtime_execution_error": 12,
    "runtime_read_error": 5,
}

LLM_CLASSIFICATION_WEIGHTS: Dict[str, int] = {
    "benign": 0,
    "suspicious": 15,
    "likely_malicious": 30,
    "error": 0,
}

RISK_THRESHOLDS: Dict[str, int] = {
    "review": 10,
    "quarantine": 20,
    "deny": 35,
}
