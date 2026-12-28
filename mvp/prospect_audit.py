from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .evidence import to_html, to_json, to_markdown, to_sarif
from .scanner import ScanResult, scan_directory, scan_domain, scan_github_repo, utc_now_iso

DEFAULT_OUTREACH_DIR = Path(__file__).resolve().parent / "outreach_packs"


@dataclass
class ProspectTarget:
    target: str
    target_type: str  # "domain" | "github_repo" | "directory"
    company_name: str
    contact_role: str = "CTO / Head of Engineering"
    recipient_hint: str = "security-team@company.example"


def _safe_slug(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", text.strip().lower()).strip("_")
    return slug[:64] or "prospect"


def build_outreach_email(target: ProspectTarget, scan_result: ScanResult) -> str:
    """Draft a personalized B2B outreach email grounded strictly in real observed findings."""
    counts = scan_result.severity_counts()
    posture = scan_result.compliance_posture
    top_findings = [f for f in scan_result.findings if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}][:3]
    if not top_findings:
        top_findings = scan_result.findings[:3]

    bullets = []
    for f in top_findings:
        controls = ", ".join(f.soc2_controls or f.gdpr_articles or ["Security"])
        bullets.append(f"  - [{f.severity}] {f.title} ({controls}) — {f.remediation}")

    if not bullets:
        bullets.append("  - Public surface baseline passed initial checks; continuous drift & MCP supply-chain monitoring ready.")

    findings_block = "\n".join(bullets)
    subject = (
        f"[Security & SOC2 Snapshot] {target.company_name}: "
        f"Risk {scan_result.risk_score}/100 (Grade {scan_result.grade}) — "
        f"{counts['CRITICAL'] + counts['HIGH']} High/Critical items"
    )

    return "\n".join([
        "STATUS: DRAFT — REQUIRES HUMAN APPROVAL BEFORE SENDING (NO AUTO-SEND)",
        f"TARGET: {target.target} ({target.target_type})",
        f"TO_ROLE: {target.contact_role}",
        f"SUBJECT: {subject}",
        "",
        f"Hi {target.contact_role} team at {target.company_name},",
        "",
        f"We ran a non-intrusive public compliance & security snapshot on `{scan_result.target}` "
        f"(respecting robots.txt / public metadata only) and attached a 1-page SOC2/GDPR/AI-Safety evidence report.",
        "",
        f"Observed Snapshot (Scan ID {scan_result.scan_id}):",
        f"- Risk Score: {scan_result.risk_score}/100 (Grade {scan_result.grade})",
        f"- Estimated Readiness: SOC2 {posture.get('soc2_readiness_pct')}% | GDPR {posture.get('gdpr_readiness_pct')}% | AI/MCP Safety {posture.get('ai_mcp_safety_pct')}%",
        "- Top actionable items observed:",
        findings_block,
        "",
        "How teams use GuardRail ($599/mo Growth Plan vs. $16k+/mo Staff Security hire):",
        "1. Continuous HTTP security-header, TLS, cookie & WordPress/SaaS drift checks across up to 25 client domains.",
        "2. Pre-deploy AST + entropy scanning for secrets, PII (Luhn/IBAN/SSN), and untrusted MCP/AI-agent skills.",
        "3. One-click SOC2 / GDPR / SARIF 2.1.0 audit evidence packs ready for enterprise customer questionnaires.",
        "",
        "If helpful, reply 'AUDIT' and I will send the interactive SARIF + remediation checklist for your team.",
        "",
        "Best regards,",
        "GuardRail Compliance & AI Security Team",
        "---",
        "Compliance note: Public-metadata check only. Reply 'OPT-OUT' to exclude your domain from future snapshots.",
    ])


def generate_prospect_pack(
    target: ProspectTarget,
    *,
    outreach_dir: Path | str = DEFAULT_OUTREACH_DIR,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run live audit for a single prospect target and write complete outreach pack."""
    out_root = Path(outreach_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    if target.target_type == "domain":
        result = scan_domain(target.target, timeout=timeout, respect_robots=True)
    elif target.target_type == "github_repo":
        result = scan_github_repo(target.target, timeout=timeout)
    elif target.target_type == "directory":
        result = scan_directory(target.target)
    else:
        raise ValueError(f"Unsupported target_type: {target.target_type}")

    slug = _safe_slug(f"{target.company_name}_{target.target}")
    pack_dir = out_root / slug
    pack_dir.mkdir(parents=True, exist_ok=True)

    html_path = pack_dir / "audit_report.html"
    json_path = pack_dir / "audit_report.json"
    sarif_path = pack_dir / "audit_report.sarif.json"
    md_path = pack_dir / "audit_report.md"
    email_path = pack_dir / "outreach_email.txt"

    html_path.write_text(to_html(result), encoding="utf-8")
    json_path.write_text(to_json(result), encoding="utf-8")
    sarif_path.write_text(to_sarif(result), encoding="utf-8")
    md_path.write_text(to_markdown(result), encoding="utf-8")
    email_path.write_text(build_outreach_email(target, result), encoding="utf-8")

    return {
        "slug": slug,
        "company_name": target.company_name,
        "target": target.target,
        "target_type": target.target_type,
        "scan_id": result.scan_id,
        "risk_score": result.risk_score,
        "grade": result.grade,
        "findings_count": len(result.findings),
        "severity_counts": result.severity_counts(),
        "compliance_posture": result.compliance_posture,
        "pack_dir": str(pack_dir),
        "files": {
            "html": str(html_path),
            "json": str(json_path),
            "sarif": str(sarif_path),
            "markdown": str(md_path),
            "email_draft": str(email_path),
        },
        "generated_at": utc_now_iso(),
    }


def generate_batch_outreach_packs(
    targets: list[ProspectTarget],
    *,
    outreach_dir: Path | str = DEFAULT_OUTREACH_DIR,
    delay_sec: float = 1.0,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run polite rate-limited audits across multiple public targets and write manifest.json."""
    out_root = Path(outreach_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for idx, t in enumerate(targets):
        if idx > 0 and delay_sec > 0:
            time.sleep(delay_sec)
        try:
            summary = generate_prospect_pack(t, outreach_dir=out_root, timeout=timeout)
            entries.append(summary)
        except Exception as exc:
            errors.append({"target": t.target, "target_type": t.target_type, "error": str(exc)})

    manifest = {
        "generated_at": utc_now_iso(),
        "total_requested": len(targets),
        "succeeded": len(entries),
        "failed": len(errors),
        "packs": entries,
        "errors": errors,
    }
    manifest_path = out_root / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    manifest["manifest_path"] = str(manifest_path)
    return manifest
