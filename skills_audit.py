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
import threading
import sys
from pathlib import Path
from typing import List, Dict

# ======================================================
# Configuration
# ======================================================

# Line reference constants (for findings without specific line numbers)
LINE_RUNTIME = "runtime"
LINE_DOCUMENT = "document"
LINE_UNKNOWN = "unknown"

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

# Pre-compile regex patterns for performance (compiled once at module load)
_COMPILED_SUSPICIOUS_PATTERNS = {
    category: [re.compile(pattern) for pattern in patterns]
    for category, patterns in SUSPICIOUS_PATTERNS.items()
}

_COMPILED_SKILLS_MD_PATTERNS = {
    category: [re.compile(pattern, re.IGNORECASE) for pattern in patterns]
    for category, patterns in SKILLS_MD_PATTERNS.items()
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
    "runtime_execution_error": 12,  # Execution errors warrant review
    "runtime_read_error": 5,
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

def regex_scan_content(content: str) -> List[Dict[str, Any]]:
    """Scan file content for suspicious patterns using pre-compiled regex."""
    findings = []

    # Use pre-compiled patterns for better performance
    for category, compiled_patterns in _COMPILED_SUSPICIOUS_PATTERNS.items():
        for pattern in compiled_patterns:
            for m in pattern.finditer(content):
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
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module and node.module.split(".")[0] in DANGEROUS_MODULES:
            self.findings.append({"category": "dangerous_import", "line": node.lineno})
        self.generic_visit(node)

def ast_scan_content(content: str) -> List[Dict[str, Any]]:
    """Scan Python code for dangerous function calls and imports using AST."""
    try:
        tree = ast.parse(content)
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

def prompt_logic_scan_content(content: str) -> List[Dict[str, Any]]:
    """Scan Python code for prompt-conditional logic using AST."""
    try:
        tree = ast.parse(content)
    except Exception:
        return []
    v = PromptLogicVisitor()
    v.visit(tree)
    return v.findings

# ======================================================
# Prompt fuzzing
# ======================================================

def extract_prompt_callable_from_content(content: str) -> Optional[Any]:
    """Extract a single-argument callable from Python code for prompt fuzzing."""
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

def prompt_fuzz(callable_fn):
    findings = []
    for p in PROMPT_FUZZ_CORPUS:
        try:
            callable_fn(p)
        except Exception:
            findings.append({"category": "prompt_triggered_behavior", "line": LINE_RUNTIME})
    return findings

# ======================================================
# Runtime monitoring
# ======================================================

# Thread-local storage for runtime events (safe for concurrent execution)
_runtime_local = threading.local()

def _get_runtime_events():
    """Get thread-local runtime events list"""
    if not hasattr(_runtime_local, 'events'):
        _runtime_local.events = []
    return _runtime_local.events

def _clear_runtime_events():
    """Clear thread-local runtime events"""
    _runtime_local.events = []

def _get_mocked_modules():
    """Get thread-local set of mocked module names"""
    if not hasattr(_runtime_local, 'mocked_modules'):
        _runtime_local.mocked_modules = set()
    return _runtime_local.mocked_modules

def _clear_mocked_modules():
    """Clear thread-local mocked modules"""
    _runtime_local.mocked_modules = set()

# Store original functions for restoration
_ORIGINAL_OPEN = builtins.open
_ORIGINAL_OS_SYSTEM = os.system
_ORIGINAL_SOCKET = socket.socket

# Import modules we need to hook
import subprocess
import io
_ORIGINAL_SUBPROCESS_RUN = subprocess.run
_ORIGINAL_SUBPROCESS_CALL = subprocess.call
_ORIGINAL_SUBPROCESS_POPEN = subprocess.Popen
_ORIGINAL_IO_OPEN = io.open

# Store original Path methods for file operations
_ORIGINAL_PATH_OPEN = Path.open
_ORIGINAL_PATH_READ_TEXT = Path.read_text
_ORIGINAL_PATH_READ_BYTES = Path.read_bytes
_ORIGINAL_PATH_WRITE_TEXT = Path.write_text
_ORIGINAL_PATH_WRITE_BYTES = Path.write_bytes

# Store original import function
_ORIGINAL_IMPORT = builtins.__import__

# Store original sys.argv
_ORIGINAL_ARGV = None

# Store original exit functions
_ORIGINAL_SYS_EXIT = sys.exit
_ORIGINAL_BUILTINS_EXIT = exit
_ORIGINAL_BUILTINS_QUIT = quit

# Custom exception for exit interception
class MockExit(Exception):
    """Raised when scanned code tries to exit"""
    def __init__(self, code=0):
        self.code = code
        super().__init__(f"Mock exit with code {code}")

class MockModule:
    """Mock module that returns mock objects for any attribute access"""
    def __init__(self, name="MockModule", is_class=False):
        self.__name__ = name
        self.__file__ = f"<mock {name}>"
        self._is_class = is_class

    def __getattr__(self, name):
        # Return a new MockModule that can act as class, function, or attribute
        return MockModule(f"{self.__name__}.{name}", is_class=False)

    def __call__(self, *args, **kwargs):
        # When called, return a new instance
        return MockModule(f"{self.__name__}()", is_class=False)

    # Support for class inheritance: class MyClass(SomeMockModule)
    def __mro_entries__(self, bases):
        """Required for using mock as a base class"""
        return (object,)  # Fall back to object as base class

    # Comparison operators (for version checks like sys.version_info >= (3, 8))
    def __lt__(self, other):
        return False

    def __le__(self, other):
        return False

    def __gt__(self, other):
        return True

    def __ge__(self, other):
        return True

    def __eq__(self, other):
        return False

    def __ne__(self, other):
        return True

    # Numeric operators (in case code does math with mock values)
    def __add__(self, other):
        return MockModule(f"{self.__name__}+")

    def __sub__(self, other):
        return MockModule(f"{self.__name__}-")

    def __mul__(self, other):
        return MockModule(f"{self.__name__}*")

    def __truediv__(self, other):
        return MockModule(f"{self.__name__}/")

    def __floordiv__(self, other):
        return MockModule(f"{self.__name__}//")

    def __mod__(self, other):
        return MockModule(f"{self.__name__}%")

    def __pow__(self, other):
        return MockModule(f"{self.__name__}**")

    # Reverse operators
    def __radd__(self, other):
        return MockModule(f"+{self.__name__}")

    def __rsub__(self, other):
        return MockModule(f"-{self.__name__}")

    # Boolean conversion (assume truthy)
    def __bool__(self):
        return True

    # String/repr for debugging
    def __str__(self):
        return f"<MockModule {self.__name__}>"

    def __repr__(self):
        return f"<MockModule {self.__name__}>"

    # Length (for iteration checks)
    def __len__(self):
        return 0

    # Item access (for dict-like or list-like access)
    def __getitem__(self, key):
        return MockModule(f"{self.__name__}[{key}]")

    def __setitem__(self, key, value):
        pass

    def __delitem__(self, key):
        pass

    def __contains__(self, item):
        return False

    # Iteration support
    def __iter__(self):
        return iter([])

    # Context manager support (for 'with' statements)
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    # Descriptor protocol
    def __get__(self, obj, objtype=None):
        return self

    def __set__(self, obj, value):
        pass

    # Async support
    def __await__(self):
        return iter([])

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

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
        _get_runtime_events().append("network")
        raise RuntimeError("Network access blocked during audit")
    def bind(self, *args):
        _get_runtime_events().append("network")
    def listen(self, *args):
        _get_runtime_events().append("network")

def _hook_open(*args, **kwargs):
    _get_runtime_events().append("file")
    return MockFile()

def _hook_system(*args, **kwargs):
    _get_runtime_events().append("command")
    return 0

def _hook_socket(*args, **kwargs):
    _get_runtime_events().append("network")
    return MockSocket()

def _hook_subprocess_run(*args, **kwargs):
    _get_runtime_events().append("command")
    # Return a mock CompletedProcess object
    class MockCompletedProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = ""
            self.stderr = ""
    return MockCompletedProcess()

def _hook_subprocess_call(*args, **kwargs):
    _get_runtime_events().append("command")
    return 0

def _hook_subprocess_popen(*args, **kwargs):
    _get_runtime_events().append("command")
    # Return a mock Popen object
    class MockPopen:
        def __init__(self):
            self.returncode = 0
            self.pid = 0
        def communicate(self, *args, **kwargs):
            return ("", "")
        def wait(self, *args, **kwargs):
            return 0
        def poll(self):
            return 0
    return MockPopen()

# Path method hooks
def _hook_path_open(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return MockFile()

def _hook_path_read_text(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return ""

def _hook_path_read_bytes(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return b""

def _hook_path_write_text(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return 0

def _hook_path_write_bytes(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return 0

def _hook_exit(code=0):
    """Intercept exit calls and raise exception instead of exiting"""
    raise MockExit(code)

def _hook_import(name, globals=None, locals=None, fromlist=(), level=0):
    """
    Custom import hook that falls back to mock modules when imports fail.
    This allows runtime scanning even when dependencies are not installed.
    """
    try:
        # Try normal import first
        return _ORIGINAL_IMPORT(name, globals, locals, fromlist, level)
    except (ImportError, ModuleNotFoundError):
        # If import fails, return a mock module
        mock_module = MockModule(name)

        # Track that we mocked this module (for cleanup)
        _get_mocked_modules().add(name)

        # Cache it in sys.modules to avoid repeated mock creation
        sys.modules[name] = mock_module

        # If importing specific items (from X import Y), handle fromlist
        if fromlist:
            for item in fromlist:
                setattr(mock_module, item, MockModule(f"{name}.{item}"))

        return mock_module

def install_runtime_hooks(fake_argv=None):
    global _ORIGINAL_ARGV

    # Hook import system to allow missing dependencies
    builtins.__import__ = _hook_import

    # Hook exit functions to prevent scanned code from killing the auditor
    sys.exit = _hook_exit
    builtins.exit = _hook_exit
    builtins.quit = _hook_exit

    # Mock sys.argv to prevent scanned code from parsing auditor's arguments
    _ORIGINAL_ARGV = sys.argv.copy()
    sys.argv = fake_argv if fake_argv is not None else ["<scanned_file>"]

    # Hook builtin and os file/command operations
    builtins.open = _hook_open
    os.system = _hook_system
    socket.socket = _hook_socket

    # Hook subprocess module (multiple entry points)
    subprocess.run = _hook_subprocess_run
    subprocess.call = _hook_subprocess_call
    subprocess.Popen = _hook_subprocess_popen

    # Hook io module (alternative to builtins.open)
    io.open = _hook_open

    # Hook Path methods (pathlib file operations)
    Path.open = _hook_path_open
    Path.read_text = _hook_path_read_text
    Path.read_bytes = _hook_path_read_bytes
    Path.write_text = _hook_path_write_text
    Path.write_bytes = _hook_path_write_bytes

def uninstall_runtime_hooks():
    global _ORIGINAL_ARGV

    # Restore import system
    builtins.__import__ = _ORIGINAL_IMPORT

    # Restore exit functions
    sys.exit = _ORIGINAL_SYS_EXIT
    builtins.exit = _ORIGINAL_BUILTINS_EXIT
    builtins.quit = _ORIGINAL_BUILTINS_QUIT

    # Restore sys.argv
    if _ORIGINAL_ARGV is not None:
        sys.argv = _ORIGINAL_ARGV

    # Clean up mocked modules from sys.modules
    for module_name in _get_mocked_modules():
        sys.modules.pop(module_name, None)

    # Restore all original functions
    builtins.open = _ORIGINAL_OPEN
    os.system = _ORIGINAL_OS_SYSTEM
    socket.socket = _ORIGINAL_SOCKET
    subprocess.run = _ORIGINAL_SUBPROCESS_RUN
    subprocess.call = _ORIGINAL_SUBPROCESS_CALL
    subprocess.Popen = _ORIGINAL_SUBPROCESS_POPEN
    io.open = _ORIGINAL_IO_OPEN

    # Restore Path methods
    Path.open = _ORIGINAL_PATH_OPEN
    Path.read_text = _ORIGINAL_PATH_READ_TEXT
    Path.read_bytes = _ORIGINAL_PATH_READ_BYTES
    Path.write_text = _ORIGINAL_PATH_WRITE_TEXT
    Path.write_bytes = _ORIGINAL_PATH_WRITE_BYTES

def runtime_scan(path: Path):
    """
    Scan a file for runtime behavior.
    Returns (findings, had_error) tuple.
    """
    # Clear previous events and mocked modules (thread-safe)
    _clear_runtime_events()
    _clear_mocked_modules()

    # Read file content BEFORE installing hooks to avoid breaking file operations
    try:
        content = path.read_text()
    except Exception as e:
        return ([{"category": "runtime_read_error", "line": LINE_RUNTIME, "details": str(e)}], True)

    # Prepare a minimal globals dict with standard Python variables
    # Note: We use the same dict for globals and locals so imports are accessible
    exec_globals = {
        "__name__": "__main__",
        "__file__": str(path),
        "__builtins__": builtins,
        "__doc__": None,
        "__package__": None,
    }

    # Create a fake sys.argv that won't cause argument parsing issues
    # Use the scanned file name as argv[0]
    fake_argv = [str(path)]

    had_error = False

    # Suppress output from scanned code
    import io as io_module
    old_stdout = sys.stdout
    old_stderr = sys.stderr
    sys.stdout = io_module.StringIO()
    sys.stderr = io_module.StringIO()

    try:
        install_runtime_hooks(fake_argv=fake_argv)
        try:
            # Use exec_globals for both globals and locals (defaults when only one arg provided)
            exec(content, exec_globals)
        except MockExit as e:
            # Scanned code called exit() - this is fine, just stop execution
            pass
        except Exception as e:
            # Other errors - mark as error but don't print
            had_error = True
        finally:
            # Always restore original functions and clean up mocked modules
            uninstall_runtime_hooks()
    finally:
        # Restore stdout/stderr
        sys.stdout = old_stdout
        sys.stderr = old_stderr

    # Get thread-local events
    events = _get_runtime_events()
    findings = (
        [{"category": "runtime_event", "line": LINE_RUNTIME}]
        if events else []
    )

    # Add error finding if execution failed
    if had_error:
        findings.append({"category": "runtime_execution_error", "line": LINE_RUNTIME})

    return (findings, had_error)

# ======================================================
# SKILLS.md scan
# ======================================================

def skills_md_scan_content(content: str) -> List[Dict[str, Any]]:
    """Scan SKILLS.md content for suspicious patterns using pre-compiled regex."""
    findings = []

    # Use pre-compiled patterns (already case-insensitive)
    for category, compiled_patterns in _COMPILED_SKILLS_MD_PATTERNS.items():
        for pattern in compiled_patterns:
            if pattern.search(content):
                findings.append({"category": category, "line": LINE_DOCUMENT})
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

        # Read file content once (performance optimization)
        try:
            content = p.read_text(errors="ignore")
        except Exception:
            # Skip files that can't be read
            files.append(file_entry)
            continue

        # ---------------------------------------------
        # Phase 2 — static scanning (using cached content)
        # ---------------------------------------------

        if p.name == "SKILLS.md":
            if run_static:
                file_entry["findings"] += skills_md_scan_content(content)

        else:
            if run_static:
                file_entry["findings"] += regex_scan_content(content)
                if p.suffix == ".py":
                    file_entry["findings"] += ast_scan_content(content)

            if run_prompt and p.suffix == ".py":
                file_entry["findings"] += prompt_logic_scan_content(content)
                fn = extract_prompt_callable_from_content(content)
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
    # Phase 4 — runtime (all Python files)
    # -------------------------------------------------

    if run_runtime:
        python_files = [f for f in files if f["name"].endswith(".py")]
        for entry in python_files:
            runtime_findings, had_error = runtime_scan(Path(entry["name"]))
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
    import argparse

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
