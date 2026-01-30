"""
Main orchestration logic for repository scanning.
"""

import asyncio
from pathlib import Path
from typing import Dict, List

from .config import ALLOWED_EXTENSIONS
from .scanners import (
    regex_scan_content,
    ast_scan_content,
    prompt_logic_scan_content,
    extract_prompt_callable_from_content,
    prompt_fuzz,
    runtime_scan,
    skills_md_scan_content,
)
from .scoring import score_findings, decision_for_score, incorporate_llm_assessment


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


def scan_repo(root: Path, mode: str) -> Dict:
    """
    Scan a repository for security issues.

    Modes:
    - static   → static scanners only
    - prompt   → prompt logic + fuzz
    - runtime  → runtime only
    - all      → static + prompt + runtime + llm
    - llm      → full scan (same as all) + output ONLY llm_assessment

    Critical invariant:
    - Files are ALWAYS enumerated
    - Findings are OPTIONAL
    - LLM analysis NEVER depends on findings existing

    Args:
        root: Path to repository root
        mode: Scanning mode

    Returns:
        Dict with 'files' list and 'summary' dict
    """

    try:
        from .llm_client import get_llm_client
    except ImportError:
        # Fallback for backwards compatibility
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
