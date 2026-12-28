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
    source_origin: str = ""


def _safe_slug(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", text.strip().lower()).strip("_")
    return slug[:64] or "prospect"


def _pick_top_finding(scan_result: ScanResult) -> dict[str, str]:
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    if not scan_result.findings:
        return {
            "severity": "CLEAN",
            "rule_id": "-",
            "title": "Public surface baseline passed initial checks",
            "remediation": "Enable continuous drift & MCP monitoring.",
        }
    ranked = sorted(scan_result.findings, key=lambda f: sev_order.get(f.severity, 9))
    top = ranked[0]
    return {
        "severity": top.severity,
        "rule_id": top.rule_id,
        "title": top.title,
        "remediation": top.remediation,
    }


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
        f"TO_CONTACT: {target.recipient_hint}",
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
        "Nikita Kondratskyi — GuardRail Security",
        "https://udjinkrab-prog.github.io/ | udjinkrab@gmail.com",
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
        "source_origin": target.source_origin,
        "recipient_hint": target.recipient_hint,
        "scan_id": result.scan_id,
        "risk_score": result.risk_score,
        "grade": result.grade,
        "findings_count": len(result.findings),
        "severity_counts": result.severity_counts(),
        "top_finding": _pick_top_finding(result),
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


def write_top_prospects_action_list(
    manifest: dict[str, Any],
    output_path: Path | str | None = None,
) -> Path:
    """Write TOP_PROSPECTS_ACTION_LIST.md sorted by risk_score descending."""
    packs = list(manifest.get("packs", []))
    ranked = sorted(
        packs,
        key=lambda p: (-int(p.get("risk_score", 0)), -int(p.get("findings_count", 0)), str(p.get("company_name", ""))),
    )
    if output_path is None:
        out_file = DEFAULT_OUTREACH_DIR / "TOP_PROSPECTS_ACTION_LIST.md"
    else:
        out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        "# GuardRail Security — TOP B2B Prospects Action List ($599/mo Growth Pilot)",
        "",
        f"- **Generated at:** `{manifest.get('generated_at', utc_now_iso())}`",
        f"- **Total audited:** {len(ranked)} | **Sender:** `udjinkrab@gmail.com` | **Site:** https://udjinkrab-prog.github.io/",
        "- **Criteria:** Growth-stage B2B SaaS, AI/MCP startups & digital agencies extracted from `market_catalog.db` (`Show HN`, `Product Hunt`, `GitHub Breakout`, `Jobicy`, `Remotive`), sorted by highest `risk_score` first.",
        "",
        "| # | Company | Target | Risk / Grade | Findings | Top Concrete Risk | Contact (Where to Write) |",
        "|---|---|---|---|---|---|---|",
    ]
    for idx, p in enumerate(ranked, start=1):
        tf = p.get("top_finding") or {}
        top_txt = f"[{tf.get('severity', '-')}] {tf.get('title', '-')}"
        contact = p.get("recipient_hint") or "-"
        lines.append(
            f"| {idx} | **{p.get('company_name')}** ({p.get('source_origin') or p.get('target_type')}) "
            f"| `{p.get('target')}` | **{p.get('risk_score')}/100 ({p.get('grade')})** "
            f"| {p.get('findings_count')} | {top_txt} | `{contact}` |"
        )

    lines.extend(["", "## Ready-to-Send Outreach Details (Sorted by Risk Score)", ""])
    for idx, p in enumerate(ranked, start=1):
        tf = p.get("top_finding") or {}
        posture = p.get("compliance_posture") or {}
        files = p.get("files") or {}
        lines.extend([
            f"### {idx}. {p.get('company_name')} — Risk {p.get('risk_score')}/100 (Grade {p.get('grade')})",
            f"- **Source:** {p.get('source_origin') or p.get('target_type')}",
            f"- **URL / Repo:** `{p.get('target')}`",
            f"- **Readiness:** SOC2 `{posture.get('soc2_readiness_pct', '-')}%` | GDPR `{posture.get('gdpr_readiness_pct', '-')}%` | AI/MCP Safety `{posture.get('ai_mcp_safety_pct', '-')}%`",
            f"- **Primary Finding:** **[{tf.get('severity', '-')}] {tf.get('title', '-')}** (`{tf.get('rule_id', '-')}`)",
            f"- **Where to Write:** `{p.get('recipient_hint', '-')}`",
            f"- **HTML Audit Report:** `{files.get('html', '')}`",
            f"- **Email Draft:** `{files.get('email_draft', '')}`",
            "",
        ])

    out_file.write_text("\n".join(lines), encoding="utf-8")
    return out_file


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

    entries.sort(key=lambda p: (-int(p.get("risk_score", 0)), -int(p.get("findings_count", 0))))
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
    action_list_path = write_top_prospects_action_list(manifest, out_root / "TOP_PROSPECTS_ACTION_LIST.md")
    manifest["action_list_path"] = str(action_list_path)
    return manifest
