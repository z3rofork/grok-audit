"""Minimal xAI API client (stdlib only, OpenAI-compatible endpoint)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from .prompts import SYSTEM_PROMPT
from .static_checks import Finding

DEFAULT_MODEL = "grok-4-7"
DEFAULT_BASE_URL = "https://api.x.ai/v1"


class GrokAPIError(Exception):
    pass


class GrokClient:
    def __init__(self, api_key: str, model: str = DEFAULT_MODEL,
                 base_url: str = DEFAULT_BASE_URL, timeout: int = 120):
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def audit(self, source: str, filename: str,
              static_findings: list[Finding]) -> tuple[list[Finding], str]:
        """Ask Grok to audit the contract.

        Returns (findings, raw_response_text). Raises GrokAPIError on failure.
        """
        static_summary = "\n".join(
            f"- [{f.severity}] {f.title} (line {f.line}): {f.description}"
            for f in static_findings
        ) or "(no static findings)"

        user_message = (
            f"File: {filename}\n\n"
            f"Static analysis already found:\n{static_summary}\n\n"
            f"Contract source:\n```solidity\n{source}\n```"
        )

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
            "temperature": 0.2,
        }
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            raise GrokAPIError(f"xAI API HTTP {e.code}: {detail}") from e
        except urllib.error.URLError as e:
            raise GrokAPIError(f"xAI API request failed: {e.reason}") from e

        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as e:
            raise GrokAPIError(f"unexpected xAI API response: {body!r:.500}") from e

        return parse_findings(content), content


def parse_findings(content: str) -> list[Finding]:
    """Parse the model's JSON findings; fall back to one raw-text finding."""
    text = content.strip()
    for fence in ("```json", "```"):
        if text.startswith(fence):
            text = text[len(fence):].strip()
            if text.endswith("```"):
                text = text[:-3].strip()
            break
    try:
        data = json.loads(text)
        items = data.get("findings", []) if isinstance(data, dict) else []
    except json.JSONDecodeError:
        return [Finding(
            id="GROK-RAW",
            title="Grok review (unstructured)",
            severity="Info",
            line=0,
            description=content[:2000],
            recommendation="Review the raw model output above.",
            source="grok",
        )]
    findings = []
    for item in items:
        if not isinstance(item, dict) or not item.get("title"):
            continue
        findings.append(Finding(
            id=str(item.get("id") or "GROK"),
            title=str(item["title"]),
            severity=str(item.get("severity") or "Low").capitalize(),
            line=int(item.get("line") or 0),
            description=str(item.get("description") or ""),
            recommendation=str(item.get("recommendation") or ""),
            source="grok",
        ))
    return findings
