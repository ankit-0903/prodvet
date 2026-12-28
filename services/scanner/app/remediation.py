import json
import logging
import os
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from app.redaction import contains_unredacted_secret, sanitize_prompt_text
from app.schemas import FindingCreate, ScanResult, Severity

logger = logging.getLogger(__name__)

DEFAULT_LLM_BASE_URL = "https://api.openai.com/v1"
DEFAULT_LLM_MODEL = "gpt-4o-mini"
DEFAULT_LLM_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_AI_FINDINGS = 5
MAX_LLM_RESPONSE_BYTES = 262_144

_TRUTHY_TOGGLE_VALUES = {"1", "true", "yes", "on"}

_SEVERITY_PRIORITY: dict[Severity, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


class UnsafePromptError(ValueError):
    """Raised when an outgoing LLM prompt still contains unredacted secrets."""


class RemediationTimeoutError(TimeoutError):
    """Raised when the LLM remediation request exceeds the total wall-clock deadline."""


@dataclass(frozen=True)
class RemediationConfig:
    """Runtime settings for the optional AI remediation enrichment layer."""

    enabled: bool
    api_key: str
    base_url: str = DEFAULT_LLM_BASE_URL
    model: str = DEFAULT_LLM_MODEL
    timeout_seconds: float = DEFAULT_LLM_TIMEOUT_SECONDS
    max_findings: int = DEFAULT_MAX_AI_FINDINGS


def _is_allowed_llm_url(raw_url: str) -> bool:
    try:
        parsed = urlparse(raw_url)
        _ = parsed.port
        host = (parsed.hostname or "").lower()
    except ValueError:
        return False

    if parsed.username or parsed.password:
        return False
    if parsed.scheme == "https" and bool(host):
        return True
    return parsed.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}


def load_remediation_config(env: Mapping[str, str] | None = None) -> RemediationConfig:
    """Build RemediationConfig from environment variables without crashing on unset keys."""
    source = os.environ if env is None else env
    api_key = (source.get("LLM_API_KEY") or source.get("OPENAI_API_KEY") or "").strip()
    toggle = source.get("ENABLE_LLM_REMEDIATION", "").strip().lower()
    explicitly_enabled = toggle in _TRUTHY_TOGGLE_VALUES

    configured_base_url = source.get("LLM_BASE_URL", "").strip().rstrip("/")
    if not configured_base_url:
        base_url = DEFAULT_LLM_BASE_URL
        base_url_valid = True
    elif _is_allowed_llm_url(configured_base_url):
        base_url = configured_base_url
        base_url_valid = True
    else:
        # Never redirect an explicitly configured custom URL/key to api.openai.com.
        base_url = ""
        base_url_valid = False

    model = (source.get("LLM_MODEL") or DEFAULT_LLM_MODEL).strip() or DEFAULT_LLM_MODEL

    raw_timeout = source.get("LLM_TIMEOUT_SECONDS", "").strip()
    timeout_seconds = DEFAULT_LLM_TIMEOUT_SECONDS
    if raw_timeout:
        try:
            parsed_timeout = float(raw_timeout)
            if 1.0 <= parsed_timeout <= 60.0:
                timeout_seconds = parsed_timeout
        except ValueError:
            pass

    return RemediationConfig(
        enabled=bool(api_key) and explicitly_enabled and base_url_valid,
        api_key=api_key,
        base_url=base_url,
        model=model,
        timeout_seconds=timeout_seconds,
    )


def _select_prioritized_indices(
    findings: list[FindingCreate],
    max_findings: int,
) -> list[int]:
    """Select indices of the highest-severity findings up to max_findings."""
    indexed = sorted(
        range(len(findings)),
        key=lambda idx: (
            _SEVERITY_PRIORITY[findings[idx].severity],
            findings[idx].file_path,
            findings[idx].line_number or 0,
            findings[idx].rule_id,
        ),
    )
    return indexed[: max(0, max_findings)]


def build_sanitized_remediation_messages(
    scan_result: ScanResult,
    *,
    max_findings: int = DEFAULT_MAX_AI_FINDINGS,
    extra_secrets: Iterable[str] = (),
) -> tuple[list[dict[str, str]], list[int]]:
    """Construct redacted chat messages for the top findings and assert zero leaks."""
    extras = [s for s in extra_secrets if s]
    selected_indices = _select_prioritized_indices(scan_result.findings, max_findings)

    finding_payloads: list[dict[str, object]] = []
    for prompt_idx, finding_idx in enumerate(selected_indices):
        finding = scan_result.findings[finding_idx]
        finding_payloads.append(
            {
                "index": prompt_idx,
                "rule_id": finding.rule_id,
                "category": finding.category,
                "severity": finding.severity,
                "title": sanitize_prompt_text(finding.title, extras, max_length=200),
                "description": sanitize_prompt_text(finding.description, extras, max_length=500),
                "file_path": sanitize_prompt_text(finding.file_path, extras, max_length=300),
                "line_number": finding.line_number,
                "evidence_redacted": sanitize_prompt_text(
                    finding.evidence_redacted or "", extras, max_length=400
                ),
                "baseline_remediation": sanitize_prompt_text(
                    finding.remediation, extras, max_length=400
                ),
            }
        )

    user_payload = {
        "repository": f"{scan_result.owner}/{scan_result.repo}",
        "ref": scan_result.ref,
        "risk_score": scan_result.risk_score,
        "verdict": scan_result.verdict,
        "findings": finding_payloads,
        "output_schema": {
            "summary": "Short executive remediation priority summary (max 400 chars)",
            "fixes": [
                {
                    "index": "integer matching input finding index",
                    "guidance": "Concrete multi-step remediation advice",
                    "patch": "Optional minimal unified diff or safe code snippet",
                }
            ],
        },
    }

    for item in finding_payloads:
        for field_key in (
            "title",
            "description",
            "file_path",
            "evidence_redacted",
            "baseline_remediation",
        ):
            if contains_unredacted_secret(str(item[field_key])):
                raise UnsafePromptError(
                    "Aborted LLM remediation call: finding field failed secret redaction check"
                )

    system_content = (
        "You are an application security engineer reviewing sanitized static-analysis "
        "findings for a web application. Respond strictly in JSON matching output_schema. "
        "Never include real secrets or credentials."
    )
    user_content = json.dumps(user_payload, ensure_ascii=False)

    if contains_unredacted_secret(user_content):
        raise UnsafePromptError(
            "Aborted LLM remediation call: prompt payload failed secret redaction check"
        )

    messages = [
        {"role": "system", "content": system_content},
        {"role": "user", "content": user_content},
    ]
    return messages, selected_indices


def _post_with_total_deadline(
    client: httpx.Client,
    endpoint: str,
    *,
    headers: dict[str, str],
    request_body: dict[str, object],
    timeout_seconds: float,
) -> dict[str, object]:
    deadline = time.monotonic() + max(0.01, timeout_seconds)
    chunks: list[bytes] = []
    total_bytes = 0

    with client.stream(
        "POST",
        endpoint,
        headers=headers,
        json=request_body,
        timeout=httpx.Timeout(timeout_seconds),
    ) as response:
        if time.monotonic() > deadline:
            raise RemediationTimeoutError("LLM remediation exceeded configured total deadline")
        response.raise_for_status()
        for chunk in response.iter_bytes():
            if time.monotonic() > deadline:
                raise RemediationTimeoutError("LLM remediation exceeded configured total deadline")
            total_bytes += len(chunk)
            if total_bytes > MAX_LLM_RESPONSE_BYTES:
                raise ValueError("LLM remediation response exceeded maximum allowed size")
            chunks.append(chunk)

    payload = json.loads(b"".join(chunks).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("LLM remediation returned non-object JSON payload")
    return payload


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()
    return text


def enrich_scan_with_remediation(
    scan_result: ScanResult,
    *,
    config: RemediationConfig | None = None,
    extra_secrets: Iterable[str] = (),
    client: httpx.Client | None = None,
) -> ScanResult:
    """Optionally enrich a ScanResult via an OpenAI-compatible LLM with strict redaction."""
    cfg = config or load_remediation_config()
    if not cfg.enabled or not cfg.base_url or not scan_result.findings:
        return scan_result

    scrub_secrets = [s for s in (*extra_secrets, cfg.api_key) if s]

    try:
        messages, selected_indices = build_sanitized_remediation_messages(
            scan_result,
            max_findings=cfg.max_findings,
            extra_secrets=scrub_secrets,
        )
    except UnsafePromptError:
        logger.warning("Skipping AI remediation because prompt failed secret redaction guard")
        return scan_result

    endpoint = f"{cfg.base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {cfg.api_key}",
        "Content-Type": "application/json",
    }
    request_body: dict[str, object] = {
        "model": cfg.model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": messages,
    }

    try:
        if client is not None:
            payload = _post_with_total_deadline(
                client,
                endpoint,
                headers=headers,
                request_body=request_body,
                timeout_seconds=cfg.timeout_seconds,
            )
        else:
            with httpx.Client(timeout=cfg.timeout_seconds) as owned_client:
                payload = _post_with_total_deadline(
                    owned_client,
                    endpoint,
                    headers=headers,
                    request_body=request_body,
                    timeout_seconds=cfg.timeout_seconds,
                )
    except (
        httpx.HTTPError,
        httpx.InvalidURL,
        RemediationTimeoutError,
        UnicodeDecodeError,
        ValueError,
    ) as exc:
        status_code = (
            exc.response.status_code
            if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None
            else None
        )
        logger.warning(
            "LLM remediation request degraded safely (error_type=%s, status_code=%s)",
            type(exc).__name__,
            status_code,
        )
        return scan_result

    try:
        raw_content = payload["choices"][0]["message"]["content"]
        parsed = json.loads(_strip_json_fences(str(raw_content)))
        if not isinstance(parsed, dict):
            return scan_result
    except (KeyError, IndexError, TypeError, ValueError):
        logger.warning("LLM remediation returned non-JSON or unexpected payload")
        return scan_result

    ai_summary_raw = parsed.get("summary")
    ai_summary = (
        sanitize_prompt_text(str(ai_summary_raw), scrub_secrets, max_length=600)
        if isinstance(ai_summary_raw, str) and ai_summary_raw.strip()
        else None
    )

    updated_findings = [item.model_copy() for item in scan_result.findings]
    fixes = parsed.get("fixes")
    applied_any = False
    seen_target_indices: set[int] = set()

    if isinstance(fixes, list):
        for entry in fixes:
            if not isinstance(entry, dict):
                continue
            prompt_idx = entry.get("index")
            guidance_raw = entry.get("guidance")
            if (
                isinstance(prompt_idx, bool)
                or not isinstance(prompt_idx, int)
                or prompt_idx < 0
                or prompt_idx >= len(selected_indices)
                or not isinstance(guidance_raw, str)
                or not guidance_raw.strip()
            ):
                continue

            target_idx = selected_indices[prompt_idx]
            if target_idx in seen_target_indices:
                continue
            seen_target_indices.add(target_idx)

            guidance = sanitize_prompt_text(guidance_raw, scrub_secrets, max_length=800)
            patch_raw = entry.get("patch")
            patch = (
                sanitize_prompt_text(patch_raw, scrub_secrets, max_length=600)
                if isinstance(patch_raw, str) and patch_raw.strip()
                else None
            )

            target = updated_findings[target_idx]
            suffix = f"\n\nAI Remediation:\n{guidance}"
            if patch:
                suffix += f"\n\nSuggested Patch:\n{patch}"
            updated_findings[target_idx] = target.model_copy(
                update={"remediation": f"{target.remediation}{suffix}"}
            )
            applied_any = True

    if not applied_any and not ai_summary:
        return scan_result

    return scan_result.model_copy(
        update={
            "ai_remediation_applied": True,
            "ai_summary": ai_summary,
            "findings": updated_findings,
        }
    )
