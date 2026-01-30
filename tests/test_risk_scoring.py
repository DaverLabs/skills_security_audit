"""Tests for risk scoring and LLM integration"""
import pytest
from skills_audit import (
    score_findings,
    incorporate_llm_assessment,
    decision_for_score,
    RISK_WEIGHTS,
    RISK_THRESHOLDS,
    LLM_CLASSIFICATION_WEIGHTS
)


class TestFindingsScoring:
    """Test scoring of static analysis findings"""

    def test_empty_findings_returns_zero(self):
        """Test that empty findings list returns 0 score"""
        score = score_findings([])
        assert score == 0

    def test_single_finding_scoring(self):
        """Test scoring of single finding"""
        findings = [{"category": "command_execution", "line": 10}]
        score = score_findings(findings)

        expected = RISK_WEIGHTS["command_execution"]
        assert score == expected

    def test_multiple_findings_accumulate(self):
        """Test that multiple findings accumulate scores"""
        findings = [
            {"category": "command_execution", "line": 10},
            {"category": "network_access", "line": 20},
            {"category": "obfuscation", "line": 30}
        ]
        score = score_findings(findings)

        expected = (
            RISK_WEIGHTS["command_execution"] +
            RISK_WEIGHTS["network_access"] +
            RISK_WEIGHTS["obfuscation"]
        )
        assert score == expected

    def test_bonus_conditional_plus_runtime(self):
        """Test bonus for conditional_on_prompt + runtime_event combo"""
        findings = [
            {"category": "conditional_on_prompt", "line": 10},
            {"category": "runtime_event", "line": "runtime"}
        ]
        score = score_findings(findings)

        base = RISK_WEIGHTS["conditional_on_prompt"] + RISK_WEIGHTS["runtime_event"]
        expected = base + 10  # Bonus
        assert score == expected

    def test_bonus_prompt_triggered_plus_runtime(self):
        """Test bonus for prompt_triggered_behavior + runtime_event combo"""
        findings = [
            {"category": "prompt_triggered_behavior", "line": 10},
            {"category": "runtime_event", "line": "runtime"}
        ]
        score = score_findings(findings)

        base = RISK_WEIGHTS["prompt_triggered_behavior"] + RISK_WEIGHTS["runtime_event"]
        expected = base + 12  # Bonus
        assert score == expected

    def test_unknown_category_gets_default_weight(self):
        """Test that unknown categories get default weight of 1"""
        findings = [{"category": "unknown_category", "line": 10}]
        score = score_findings(findings)

        assert score == 1


class TestLLMIntegration:
    """Test LLM assessment integration into risk scores"""

    def test_benign_adds_no_risk(self):
        """Test that benign classification adds no risk"""
        file_entry = {
            "risk_score": 10,
            "llm_assessment": {
                "result": {
                    "classification": "benign",
                    "confidence": 0.95,
                    "rationale": "Safe code"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        assert updated_score == 10  # No change

    def test_suspicious_adds_scaled_risk(self):
        """Test that suspicious classification adds risk scaled by confidence"""
        file_entry = {
            "risk_score": 5,
            "llm_assessment": {
                "result": {
                    "classification": "suspicious",
                    "confidence": 0.8,
                    "rationale": "Unusual patterns"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)

        llm_contribution = int(LLM_CLASSIFICATION_WEIGHTS["suspicious"] * 0.8)
        expected = 5 + llm_contribution
        assert updated_score == expected

    def test_likely_malicious_adds_scaled_risk(self):
        """Test that likely_malicious classification adds risk scaled by confidence"""
        file_entry = {
            "risk_score": 8,
            "llm_assessment": {
                "result": {
                    "classification": "likely_malicious",
                    "confidence": 0.9,
                    "rationale": "Hidden backdoor detected"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)

        llm_contribution = int(LLM_CLASSIFICATION_WEIGHTS["likely_malicious"] * 0.9)
        expected = 8 + llm_contribution
        assert updated_score == expected

    def test_error_classification_adds_no_risk(self):
        """Test that error classification adds no risk"""
        file_entry = {
            "risk_score": 12,
            "llm_assessment": {
                "result": {
                    "classification": "error",
                    "confidence": 0.0,
                    "rationale": "Analysis failed"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        assert updated_score == 12  # No change

    def test_no_llm_assessment_returns_base_score(self):
        """Test that missing LLM assessment returns base score"""
        file_entry = {
            "risk_score": 15
            # No llm_assessment
        }

        updated_score = incorporate_llm_assessment(file_entry)
        assert updated_score == 15

    def test_zero_base_score_with_llm(self):
        """Test LLM assessment on file with zero base score"""
        file_entry = {
            "risk_score": 0,
            "llm_assessment": {
                "result": {
                    "classification": "likely_malicious",
                    "confidence": 0.95,
                    "rationale": "Pure LLM detection"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)

        llm_contribution = int(LLM_CLASSIFICATION_WEIGHTS["likely_malicious"] * 0.95)
        assert updated_score == llm_contribution
        assert updated_score > 0  # Should detect threat even without static findings

    def test_high_confidence_malicious(self):
        """Test high confidence malicious classification"""
        file_entry = {
            "risk_score": 0,
            "llm_assessment": {
                "result": {
                    "classification": "likely_malicious",
                    "confidence": 1.0,
                    "rationale": "Clear malicious intent"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        expected = LLM_CLASSIFICATION_WEIGHTS["likely_malicious"]
        assert updated_score == expected

    def test_low_confidence_suspicious(self):
        """Test low confidence suspicious classification"""
        file_entry = {
            "risk_score": 5,
            "llm_assessment": {
                "result": {
                    "classification": "suspicious",
                    "confidence": 0.2,
                    "rationale": "Weak indicators"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)

        llm_contribution = int(LLM_CLASSIFICATION_WEIGHTS["suspicious"] * 0.2)
        expected = 5 + llm_contribution
        assert updated_score == expected


class TestDecisionMaking:
    """Test decision threshold logic"""

    def test_allow_decision(self):
        """Test that low scores result in allow"""
        assert decision_for_score(0) == "allow"
        assert decision_for_score(5) == "allow"
        assert decision_for_score(9) == "allow"

    def test_review_decision(self):
        """Test that medium scores result in review"""
        threshold = RISK_THRESHOLDS["review"]
        assert decision_for_score(threshold) == "review"
        assert decision_for_score(threshold + 5) == "review"
        assert decision_for_score(RISK_THRESHOLDS["quarantine"] - 1) == "review"

    def test_quarantine_decision(self):
        """Test that high scores result in quarantine"""
        threshold = RISK_THRESHOLDS["quarantine"]
        assert decision_for_score(threshold) == "quarantine"
        assert decision_for_score(threshold + 5) == "quarantine"
        assert decision_for_score(RISK_THRESHOLDS["deny"] - 1) == "quarantine"

    def test_deny_decision(self):
        """Test that very high scores result in deny"""
        threshold = RISK_THRESHOLDS["deny"]
        assert decision_for_score(threshold) == "deny"
        assert decision_for_score(threshold + 10) == "deny"
        assert decision_for_score(100) == "deny"

    def test_boundary_values(self):
        """Test exact boundary values"""
        assert decision_for_score(RISK_THRESHOLDS["review"] - 1) == "allow"
        assert decision_for_score(RISK_THRESHOLDS["review"]) == "review"

        assert decision_for_score(RISK_THRESHOLDS["quarantine"] - 1) == "review"
        assert decision_for_score(RISK_THRESHOLDS["quarantine"]) == "quarantine"

        assert decision_for_score(RISK_THRESHOLDS["deny"] - 1) == "quarantine"
        assert decision_for_score(RISK_THRESHOLDS["deny"]) == "deny"


class TestIntegratedScoring:
    """Test integrated scoring scenarios"""

    def test_clean_file_stays_clean(self):
        """Test that clean file with benign LLM assessment stays allow"""
        file_entry = {
            "risk_score": 0,
            "llm_assessment": {
                "result": {
                    "classification": "benign",
                    "confidence": 0.99,
                    "rationale": "Standard code"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        decision = decision_for_score(updated_score)

        assert decision == "allow"

    def test_static_findings_escalated_by_llm(self):
        """Test that static findings are escalated by LLM"""
        # File has minor static findings (network access = 7)
        file_entry = {
            "risk_score": 7,  # Below review threshold (10)
            "llm_assessment": {
                "result": {
                    "classification": "suspicious",
                    "confidence": 0.8,
                    "rationale": "Context suggests malicious use"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        decision = decision_for_score(updated_score)

        # Should be escalated to at least review
        assert updated_score > RISK_THRESHOLDS["review"]
        assert decision in ["review", "quarantine", "deny"]

    def test_llm_overrides_clean_static(self):
        """Test that LLM can flag files with no static findings"""
        file_entry = {
            "risk_score": 0,  # No static findings
            "llm_assessment": {
                "result": {
                    "classification": "likely_malicious",
                    "confidence": 0.95,
                    "rationale": "Sophisticated obfuscation detected"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        decision = decision_for_score(updated_score)

        # LLM alone should trigger action
        assert updated_score >= RISK_THRESHOLDS["review"]
        assert decision != "allow"

    def test_high_confidence_malicious_triggers_deny(self):
        """Test that high confidence malicious triggers deny"""
        file_entry = {
            "risk_score": 10,  # Some static findings
            "llm_assessment": {
                "result": {
                    "classification": "likely_malicious",
                    "confidence": 0.95,
                    "rationale": "Clear backdoor implementation"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        decision = decision_for_score(updated_score)

        # Should definitely be denied
        assert updated_score >= RISK_THRESHOLDS["deny"]
        assert decision == "deny"

    def test_combined_indicators_maximum_risk(self):
        """Test maximum risk with combined indicators"""
        # High static score + high LLM score
        file_entry = {
            "risk_score": 25,  # Already at quarantine threshold
            "llm_assessment": {
                "result": {
                    "classification": "likely_malicious",
                    "confidence": 1.0,
                    "rationale": "Multiple attack vectors"
                }
            }
        }

        updated_score = incorporate_llm_assessment(file_entry)
        decision = decision_for_score(updated_score)

        # Should be well into deny territory
        assert updated_score > RISK_THRESHOLDS["deny"] + 10
        assert decision == "deny"
