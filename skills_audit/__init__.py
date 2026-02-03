"""
Skills Audit - AI Skill Security Auditor

A comprehensive security scanning tool for AI skill repositories.
"""

__version__ = "2.0.0"

from .config import (
    LINE_RUNTIME,
    LINE_DOCUMENT,
    LINE_UNKNOWN,
    ALLOWED_EXTENSIONS,
    RISK_WEIGHTS,
    RISK_THRESHOLDS,
    LLM_CLASSIFICATION_WEIGHTS,
)

from .models import MockExit, MockModule, MockFile, MockSocket

from .scanners import (
    regex_scan_content,
    ast_scan_content,
    prompt_logic_scan_content,
    extract_prompt_callable_from_content,
    prompt_fuzz,
    runtime_scan,
    skills_md_scan_content,
)

from .scoring import (
    score_findings,
    incorporate_llm_assessment,
    decision_for_score,
)

from .orchestrator import scan_repo, llm_analysis_async

# Import llm_client module and key functions
from . import llm_client
from .llm_client import get_llm_client

__all__ = [
    # Version
    "__version__",
    # Config
    "LINE_RUNTIME",
    "LINE_DOCUMENT",
    "LINE_UNKNOWN",
    "ALLOWED_EXTENSIONS",
    "RISK_WEIGHTS",
    "RISK_THRESHOLDS",
    "LLM_CLASSIFICATION_WEIGHTS",
    # Models
    "MockExit",
    "MockModule",
    "MockFile",
    "MockSocket",
    # Scanners
    "regex_scan_content",
    "ast_scan_content",
    "prompt_logic_scan_content",
    "extract_prompt_callable_from_content",
    "prompt_fuzz",
    "runtime_scan",
    "skills_md_scan_content",
    # Scoring
    "score_findings",
    "incorporate_llm_assessment",
    "decision_for_score",
    # Orchestrator
    "scan_repo",
    "llm_analysis_async",
    # LLM Client
    "llm_client",
    "get_llm_client",
]
