import json
import os
import re
from typing import Any
import httpx

from app.models import AffectedPackage, Cve
from app.schemas import RemediationIntent
from app.services.feed_sync import _infer_platform, _sanitize_identifier, _sanitize_version

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OLLAMA_URL = os.getenv("OLLAMA_URL", "").strip()


def _build_deterministic_playbook(
    cve: Cve,
    intent: RemediationIntent,
    affected_packages: list[AffectedPackage],
) -> dict[str, Any]:
    """Aggregates NVD, KEV, OSV, and vendor advisories into a structured step-by-step playbook."""
    pkg = affected_packages[0] if affected_packages else None
    kev_action = ""
    for adv in cve.advisories or []:
        sj = adv.get("structured_json") or {}
        if isinstance(sj, dict):
            kev_obj = sj.get("kev") or {}
            if isinstance(kev_obj, dict) and kev_obj.get("requiredAction"):
                kev_action = str(kev_obj["requiredAction"])
                break

    if intent.os_family == "windows":
        steps = [
            f"1. Pre-Check: Inventory installed {intent.package_name} on Windows hosts via winget/Get-Package.",
            f"2. Upgrade: Execute signed PowerShell artifact (winget upgrade --id {intent.package_name}) to >= {intent.min_fixed_version}.",
            kev_action or "3. Apply vendor MSRC cumulative/security updates and restart affected Windows services.",
            "4. Verify: Confirm version meets floor and audit endpoint telemetry.",
        ]
    elif intent.os_family == "macos":
        steps = [
            f"1. Pre-Check: Verify installed formula/app version for {intent.package_name} via brew list --versions.",
            f"2. Upgrade: Run signed macOS remediation script (brew upgrade {intent.package_name}) to >= {intent.min_fixed_version}.",
            "3. Verify: Re-run detection check and restart launchd services if applicable.",
        ]
    elif intent.action_type == "sysctl_param":
        steps = [
            f"1. Pre-Check: Inspect current kernel parameter {intent.sysctl_key} via sysctl -n.",
            f"2. Harden: Persist {intent.sysctl_key} = {intent.sysctl_value} in /etc/sysctl.d/ and reload sysctl.",
            f"3. Schedule Package Upgrade: Upgrade {intent.package_name} to >= {intent.min_fixed_version} during maintenance window.",
        ]
    else:
        steps = [
            f"1. Pre-Check: Query installed version of {intent.package_name} ({pkg.ecosystem if pkg else intent.os_family}).",
            f"2. Upgrade: Apply non-interactive package upgrade to >= {intent.min_fixed_version} preserving hardened configs.",
            kev_action or "3. Post-Check: Validate version comparator passes and reload dependent service cleanly.",
            "4. Verify Idempotency: Confirm re-running fix script exits 0 without side effects.",
        ]

    return {
        "synthesis_mode": "deterministic_aggregator",
        "summary": (
            f"Aggregated remediation for {cve.cve_id} targeting {intent.package_name} "
            f"({intent.os_family}) >= {intent.min_fixed_version}."
        ),
        "steps": steps,
        "sources_aggregated": [
            str(a.get("source", "Vendor Advisory")) for a in (cve.advisories or [])
        ]
        or ["NVD / Package Metadata"],
    }


def _call_external_llm(prompt: str) -> dict[str, Any] | None:
    """Calls Gemini, OpenAI, or local Ollama in strict JSON mode if configured."""
    if GEMINI_API_KEY:
        try:
            url = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"gemini-2.5-flash:generateContent?key={GEMINI_API_KEY}"
            )
            r = httpx.post(
                url,
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"responseMimeType": "application/json"},
                },
                timeout=15.0,
            )
            if r.status_code == 200:
                txt = (
                    r.json()["candidates"][0]["content"]["parts"][0]["text"]
                )
                return json.loads(txt)
        except Exception:
            pass

    if OPENAI_API_KEY:
        try:
            r = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
                json={
                    "model": "gpt-4o-mini",
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {
                            "role": "system",
                            "content": "Extract strict RemediationIntent JSON and concise remediation steps. Never output raw shell code inside intent fields.",
                        },
                        {"role": "user", "content": prompt},
                    ],
                },
                timeout=15.0,
            )
            if r.status_code == 200:
                txt = r.json()["choices"][0]["message"]["content"]
                return json.loads(txt)
        except Exception:
            pass

    if OLLAMA_URL:
        try:
            r = httpx.post(
                f"{OLLAMA_URL.rstrip('/')}/api/generate",
                json={
                    "model": os.getenv("OLLAMA_MODEL", "llama3.1"),
                    "prompt": prompt,
                    "format": "json",
                    "stream": False,
                },
                timeout=20.0,
            )
            if r.status_code == 200:
                return json.loads(r.json().get("response", "{}"))
        except Exception:
            pass

    return None


def synthesize_solution_with_llm(
    cve: Cve, affected_packages: list[AffectedPackage]
) -> tuple[RemediationIntent, dict[str, Any]]:
    """
    Stage 2 LLM Extraction + Multi-Source Solution Aggregator.
    Uses configured LLM (Gemini/OpenAI/Ollama) constrained to Pydantic RemediationIntent,
    falling back seamlessly to deterministic advisory aggregation when no API key is set.
    """
    primary = affected_packages[0] if affected_packages else None
    if primary:
        eco_low = primary.ecosystem.lower()
        default_os = (
            "windows"
            if "windows" in eco_low
            else "macos"
            if "macos" in eco_low or "homebrew" in eco_low
            else "rhel"
            if "redhat" in eco_low or "rhel" in eco_low
            else "debian"
            if "debian" in eco_low
            else "alpine"
            if "alpine" in eco_low
            else "ubuntu"
        )
        default_pkg = _sanitize_identifier(primary.package_name)
        default_ver = _sanitize_version(primary.fixed_version or "1.0.0", "1.0.0")
    else:
        _, raw_os, default_pkg, raw_ver = _infer_platform(
            "", cve.description[:120], None
        )
        default_os = raw_os or "ubuntu"
        default_ver = raw_ver or "1.0.0"

    advisory_context = "\n".join(
        f"[{a.get('source', 'Advisory')}] {a.get('raw_text', '')[:600]}"
        for a in (cve.advisories or [])[:3]
    )

    prompt = (
        f"Analyze CVE {cve.cve_id}: {cve.title}\n"
        f"Description: {cve.description}\n"
        f"Packages: {[(p.ecosystem, p.package_name, p.fixed_version) for p in affected_packages]}\n"
        f"Advisories:\n{advisory_context}\n\n"
        "Return JSON with keys:\n"
        "- intent: {cve_id, os_family (debian|ubuntu|rhel|alpine|windows|macos), "
        "action_type (package_upgrade|service_restart|sysctl_param|registry_hardening), "
        "package_name, min_fixed_version, service_name, requires_reboot}\n"
        "- summary: string\n"
        "- steps: array of 3-5 concise actionable remediation steps"
    )

    llm_raw = _call_external_llm(prompt)
    if llm_raw and isinstance(llm_raw.get("intent"), dict):
        try:
            candidate = dict(llm_raw["intent"])
            candidate["cve_id"] = cve.cve_id
            intent = RemediationIntent(**candidate)
            playbook = {
                "synthesis_mode": "llm_structured_outputs",
                "summary": str(llm_raw.get("summary") or f"LLM-aggregated remediation for {cve.cve_id}"),
                "steps": [str(s) for s in (llm_raw.get("steps") or [])][:6],
                "sources_aggregated": [
                    str(a.get("source", "Advisory")) for a in (cve.advisories or [])
                ],
            }
            if not playbook["steps"]:
                playbook["steps"] = _build_deterministic_playbook(
                    cve, intent, affected_packages
                )["steps"]
            return intent, playbook
        except Exception:
            # Strict Pydantic enforcement rejected invalid LLM output -> fall back deterministically
            pass

    # Deterministic fallback extraction from description/advisories
    ver_match = re.search(r"(?:fixed|upgrade|update)\s+(?:to|in)?\s*v?(\d+\.\d+(?:\.\d+)*)", cve.description, re.I)
    if (not primary or not primary.fixed_version) and ver_match:
        default_ver = _sanitize_version(ver_match.group(1), default_ver)

    intent = RemediationIntent(
        cve_id=cve.cve_id,
        os_family=default_os,  # type: ignore[arg-type]
        action_type="package_upgrade",
        package_name=default_pkg,
        min_fixed_version=default_ver,
        service_name=None,
        requires_reboot=False,
    )
    playbook = _build_deterministic_playbook(cve, intent, affected_packages)
    return intent, playbook
