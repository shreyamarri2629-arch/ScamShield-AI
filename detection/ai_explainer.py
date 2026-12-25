"""Explainable scoring & AI-ready explanation engine for ScamShield AI.

Combines:
1. Rule-based + NLP pattern analysis
2. Safe offline URL analysis (including URLs embedded inside messages)
3. Optional local scikit-learn classifier (offline, zero API keys)
4. Pluggable OptionalExternalAIProvider interface for future LLM integration

HONESTY GUARANTEE:
No external generative AI API is connected. The engine explicitly reports
its actual offline mode in every response.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from detection.message_analyzer import analyze_message
from detection.ml_classifier import SKLEARN_AVAILABLE, predict_scam_probability
from detection.translations import (
    get_explanation,
    get_recommendations,
    get_risk_label,
    normalize_lang,
    translate_indicator,
)
from detection.url_analyzer import analyze_url


class OptionalExternalAIProvider(ABC):
    """Future extension point for optional external LLM API explanations.

    To integrate an external AI provider later, subclass this interface,
    read your API key from an environment variable (never hardcode keys!),
    and pass an instance into `FraudAssessmentEngine(external_provider=...)`.
    """

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable name of the connected external AI provider."""

    @abstractmethod
    def generate_explanation(self, context: Dict[str, Any], language: str) -> Optional[str]:
        """Return an optional natural-language explanation or None on fallback."""


def score_to_risk_level(score: int) -> str:
    """Convert numeric 0-100 risk score into LOW / MEDIUM / HIGH category."""
    if score >= 60:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


class FraudAssessmentEngine:
    """Main offline fraud-risk assessment orchestrator."""

    def __init__(self, external_provider: Optional[OptionalExternalAIProvider] = None) -> None:
        self.external_provider = external_provider

    @property
    def engine_info(self) -> Dict[str, Any]:
        """Honestly describe which analysis components are currently active."""
        if self.external_provider is not None:
            mode = "hybrid_with_external_ai"
            label = f"Offline Rules + NLP + {self.external_provider.provider_name}"
        elif SKLEARN_AVAILABLE:
            mode = "offline_rule_nlp_ml"
            label = "Offline Rules + NLP + Local scikit-learn ML (No API Key)"
        else:
            mode = "offline_rule_nlp"
            label = "Offline Rules + NLP Engine (No API Key)"

        return {
            "mode": mode,
            "label": label,
            "external_ai_connected": self.external_provider is not None,
            "ml_enabled": SKLEARN_AVAILABLE,
        }

    def assess_message(self, message: str, language: str = "en", channel: str = "general") -> Dict[str, Any]:
        """Run full offline fraud-risk assessment on a text message."""
        lang = normalize_lang(language)
        raw_analysis = analyze_message(message)
        rule_score = raw_analysis["raw_score"]
        ml_result = predict_scam_probability(message)

        # Blend rule-based score (80%) with local ML probability (20%) when available.
        # Keep rule engine dominant so explainability stays transparent and predictable.
        if ml_result["available"] and ml_result["probability"] is not None:
            combined_score = int(round((rule_score * 0.80) + (ml_result["probability"] * 0.20)))
            # Never drag a clearly high rule score down into LOW/MEDIUM
            if rule_score >= 60:
                combined_score = max(combined_score, rule_score)
            # Keep clear single-category MEDIUM rule matches from dipping into LOW
            elif rule_score >= 26:
                combined_score = max(combined_score, 25)
            # Keep clearly defensive/clean messages with zero findings LOW
            if not raw_analysis["findings"] and rule_score == 0:
                combined_score = min(combined_score, 19)
        else:
            combined_score = rule_score

        combined_score = max(0, min(100, combined_score))
        risk_level = score_to_risk_level(combined_score)

        # Localize detected indicators
        localized_findings: List[Dict[str, Any]] = []
        for item in raw_analysis["findings"]:
            trans = translate_indicator(item["code"], lang)
            localized_findings.append({
                "code": item["code"],
                "title": trans["title"],
                "detail": trans["detail"],
                "severity": item["severity"],
                "weight": item["weight"],
                "evidence": item["evidence"],
            })

        # Sort highest weight indicators first
        localized_findings.sort(key=lambda x: x["weight"], reverse=True)

        explanation = get_explanation(
            scan_type="message",
            risk_level=risk_level,
            score=combined_score,
            has_findings=bool(localized_findings),
            lang=lang,
        )

        # Build concise score breakdown reasons
        score_breakdown = self._build_message_breakdown(rule_score, ml_result, localized_findings)

        # Optional future external AI hook (currently None)
        external_note = None
        if self.external_provider is not None:
            external_note = self.external_provider.generate_explanation(
                {"type": "message", "score": combined_score, "findings": localized_findings},
                lang,
            )

        return {
            "scan_type": "message",
            "channel": channel,
            "language": lang,
            "score": combined_score,
            "rule_score": rule_score,
            "risk_level": risk_level,
            "risk_label": get_risk_label(risk_level, lang),
            "explanation": external_note or explanation,
            "score_breakdown": score_breakdown,
            "findings": localized_findings,
            "highlights": raw_analysis["highlights"],
            "embedded_urls": raw_analysis["embedded_urls"],
            "style_signals": raw_analysis["style_signals"],
            "recommendations": get_recommendations(risk_level, lang),
            "ml_result": ml_result,
            "engine": self.engine_info,
        }

    def assess_url(self, url: str, language: str = "en") -> Dict[str, Any]:
        """Run full offline fraud-risk assessment on a URL string (never opens it)."""
        lang = normalize_lang(language)
        raw_analysis = analyze_url(url)
        rule_score = raw_analysis["raw_score"]
        combined_score = max(0, min(100, int(rule_score)))
        risk_level = score_to_risk_level(combined_score)

        localized_findings: List[Dict[str, Any]] = []
        for item in raw_analysis["findings"]:
            trans = translate_indicator(item["code"], lang)
            localized_findings.append({
                "code": item["code"],
                "title": trans["title"],
                "detail": trans["detail"],
                "severity": item["severity"],
                "weight": item["weight"],
                "evidence": item["evidence"],
            })

        localized_findings.sort(key=lambda x: x["weight"], reverse=True)

        explanation = get_explanation(
            scan_type="url",
            risk_level=risk_level,
            score=combined_score,
            has_findings=bool(localized_findings),
            lang=lang,
        )

        score_breakdown = [
            f"{f['title']}: +{f['weight']} pts" for f in localized_findings
        ] or ["No configured URL warning patterns added risk points (+0 pts)."]

        return {
            "scan_type": "url",
            "channel": "url",
            "language": lang,
            "score": combined_score,
            "rule_score": rule_score,
            "risk_level": risk_level,
            "risk_label": get_risk_label(risk_level, lang),
            "explanation": explanation,
            "score_breakdown": score_breakdown,
            "findings": localized_findings,
            "parsed_url": raw_analysis["parsed"],
            "url_valid": raw_analysis["url_valid"],
            "recommendations": get_recommendations(risk_level, lang),
            "ml_result": {
                "available": False,
                "probability": None,
                "label": "not_applicable",
                "note": "URL scoring uses deterministic offline structural heuristics (no links are visited).",
            },
            "engine": self.engine_info,
        }

    def _build_message_breakdown(
        self,
        rule_score: int,
        ml_result: Dict[str, Any],
        findings: List[Dict[str, Any]],
    ) -> List[str]:
        """Generate transparent line-by-line scoring explanation."""
        lines: List[str] = []
        for f in findings[:6]:
            if f["weight"] > 0:
                lines.append(f"{f['title']}: +{f['weight']} pts")
        if not lines:
            lines.append("Rule & NLP pattern score: 0/100 (no warning rules triggered).")
        else:
            lines.append(f"Total rule-based score (capped at 100): {rule_score}/100")

        if ml_result.get("available") and ml_result.get("probability") is not None:
            lines.append(
                f"Local offline ML estimate: {ml_result['probability']}% (blended at 20% weight for transparency)."
            )
        return lines
