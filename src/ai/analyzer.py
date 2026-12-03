import json
import os
import re
import time
from typing import Any, Dict, List, Optional
import requests
from pathlib import Path
from dotenv import load_dotenv
from openai import OpenAI

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")
load_dotenv()


class SecurityAnalyzer:
    """AI-powered security report analyzer with dynamic free-model fallback via OpenRouter."""

    DEFAULT_FALLBACK_MODELS = [
        "openrouter/free",
        "meta-llama/llama-3.3-70b-instruct:free",
        "google/gemma-3-27b-it:free",
    ]

    PROMPT_TEMPLATE = """You are a Senior Application Security Engineer performing a passive security audit review.
Analyze the provided JSON scan data and return ONLY a valid JSON object (no markdown, no extra commentary) matching this exact schema:
{
  "overall_risk": "Critical | High | Medium | Low | Info",
  "risk_score": 0,
  "executive_summary": "2-3 concise professional sentences summarizing the security posture and key exposure.",
  "findings": [
    {
      "title": "Short vulnerability or misconfiguration title",
      "severity": "Critical | High | Medium | Low | Info",
      "owasp_category": "e.g., A05:2021 - Security Misconfiguration",
      "impact": "Clear explanation of real-world risk and context.",
      "remediation": "Actionable configuration fix (e.g., exact HTTP header or server setting)."
    }
  ],
  "priority_actions": [
    "Top immediate hardening step 1",
    "Top immediate hardening step 2",
    "Top immediate hardening step 3"
  ]
}
Rules:
1. Prioritize real security issues (CORS misconfigurations, exposed secrets/configs, weak session cookies, expired TLS) above informational items.
2. Group missing security headers logically without bloated repetition.
3. Keep all values concise, technical, and ready for a client security report.

Scan JSON data:
"""

    def __init__(self, api_key: Optional[str] = None, timeout: int = 60):
        self.api_key = api_key or os.getenv("OPENROUTER_API_KEY")
        self.timeout = timeout
        self.client = None

        if self.api_key:
            self.client = OpenAI(
                api_key=self.api_key,
                base_url="https://openrouter.ai/api/v1",
                timeout=self.timeout,
                default_headers={
                    "HTTP-Referer": "https://github.com/w4r-man/aegis-audit",
                    "X-Title": "Aegis Audit Security Scanner",
                },
            )

    def _get_candidate_models(self) -> List[str]:
        """Start with openrouter/free, then append currently active :free models from OpenRouter API."""
        models = ["openrouter/free"]
        try:
            resp = requests.get("https://openrouter.ai/api/v1/models", timeout=10)
            if resp.status_code == 200:
                for item in resp.json().get("data", []):
                    model_id = item.get("id", "")
                    if model_id.endswith(":free") and model_id not in models:
                        models.append(model_id)
                    if len(models) >= 6:
                        break
        except requests.RequestException:
            pass

        if len(models) == 1:
            models.extend(m for m in self.DEFAULT_FALLBACK_MODELS if m not in models)
        return models

    @staticmethod
    def _extract_json(raw_text: str) -> Dict[str, Any]:
        cleaned = raw_text.strip()
        match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if not match:
            raise ValueError("No JSON object found in model response")
        return json.loads(match.group(0))

    def analyze(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        if not self.client:
            return {
                "status": "skipped",
                "error": "OPENROUTER_API_KEY is missing in .env",
            }

        # Exclude previous ai_analysis block if re-analyzing a saved report
        clean_data = {k: v for k, v in scan_data.items() if k != "ai_analysis"}
        prompt = self.PROMPT_TEMPLATE + json.dumps(clean_data, ensure_ascii=False)
        errors_log = []

        for model in self._get_candidate_models():
            try:
                response = self.client.chat.completions.create(
                    model=model,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.2,
                    max_tokens=2500,
                )

                if isinstance(response, str) or not getattr(response, "choices", None):
                    errors_log.append(f"{model}: Invalid response structure")
                    continue

                content = response.choices[0].message.content
                if not content or not content.strip():
                    errors_log.append(f"{model}: Empty response content")
                    continue

                parsed_analysis = self._extract_json(content)
                return {
                    "status": "success",
                    "model_used": getattr(response, "model", model),
                    "analysis": parsed_analysis,
                }

            except Exception as exc:
                errors_log.append(f"{model}: {str(exc)[:140]}")
                time.sleep(1.5)

        return {
            "status": "failed",
            "error": "All fallback models failed",
            "details": errors_log,
        }