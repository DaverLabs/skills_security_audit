"""
Risk scoring and decision logic.
"""

from typing import List, Dict

from .config import RISK_WEIGHTS, RISK_THRESHOLDS, LLM_CLASSIFICATION_WEIGHTS


def score_findings(findings: List[Dict]) -> int:
    """
    Calculate risk score from findings.

    Args:
        findings: List of finding dictionaries with 'category' key

    Returns:
        Total risk score with synergy bonuses applied
    """
    score = sum(RISK_WEIGHTS.get(f["category"], 1) for f in findings)
    cats = {f["category"] for f in findings}

    # Synergy bonuses for combined patterns
    if "conditional_on_prompt" in cats and "runtime_event" in cats:
        score += 10
    if "prompt_triggered_behavior" in cats and "runtime_event" in cats:
        score += 12

    return score


def incorporate_llm_assessment(file_entry: dict) -> int:
    """
    Incorporate LLM assessment into risk score.

    Args:
        file_entry: File entry dict with optional 'llm_assessment' key

    Returns:
        Updated risk score including LLM contribution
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
    """
    Map risk score to decision category.

    Args:
        score: Total risk score

    Returns:
        Decision: "allow", "review", "quarantine", or "deny"
    """
    if score >= RISK_THRESHOLDS["deny"]:
        return "deny"
    if score >= RISK_THRESHOLDS["quarantine"]:
        return "quarantine"
    if score >= RISK_THRESHOLDS["review"]:
        return "review"
    return "allow"
