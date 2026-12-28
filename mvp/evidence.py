from __future__ import annotations

import hashlib
import html
import json
from typing import Any

from .scanner import Finding, ScanResult

SOC2_CONTROL_CATALOG: dict[str, str] = {
    "CC6.1": "Logical access security software, infrastructure, and credentials protection",
    "CC6.2": "User & agent access registration and authorization approval",
    "CC6.3": "Least-privilege role-based access to filesystems and tools",
    "CC6.6": "Security measures against threats outside system boundaries (headers/injection)",
    "CC6.7": "Transmission & storage encryption and cryptographic key lifecycle",
    "CC7.1": "Detection and monitoring of configuration vulnerabilities and supply-chain changes",
    "CC7.2": "Anomaly monitoring, incident alerting, and security disclosure channel",
    "CC8.1": "Change management & safe software artifact verification",
    "A1.2": "Availability & certificate expiration resilience",
    "P1.1": "Privacy notice transparency to data subjects",
    "P4.1": "Protection and minimization of personal data exposure",
}

GDPR_ARTICLE_CATALOG: dict[str, str] = {
    "Art. 5(1)(c)": "Data minimization — avoid unnecessary PII in logs, prompts, and repositories",
    "Art. 5(1)(f)": "Integrity and confidentiality of personal data",
    "Art. 13": "Transparent privacy information provided to data subjects",
    "Art. 25": "Data protection by design and by default",
    "Art. 32": "Security of processing (encryption, secret hygiene, resilience)",
    "Art. 33": "Breach exposure prevention and notification readiness",
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def build_control_matrix(scan_result: ScanResult) -> dict[str, list[dict[str, Any]]]:
    """Summarize SOC2 and GDPR control pass/fail status from scan findings."""
    impacted_soc2: dict[str, list[str]] = {}
    impacted_gdpr: dict[str, list[str]] = {}
    for f in scan_result.findings:
        if f.severity == "INFO":
            continue
        for ctrl in f.soc2_controls:
            impacted_soc2.setdefault(ctrl, []).append(f.rule_id)
        for art in f.gdpr_articles:
            impacted_gdpr.setdefault(art, []).append(f.rule_id)

    soc2_rows = []
    for ctrl, desc in SOC2_CONTROL_CATALOG.items():
        rules = sorted(set(impacted_soc2.get(ctrl, [])))
        soc2_rows.append({
            "control": ctrl,
            "description": desc,
            "status": "ACTION_REQUIRED" if rules else "PASS",
            "triggered_rules": rules,
        })

    gdpr_rows = []
    for art, desc in GDPR_ARTICLE_CATALOG.items():
        rules = sorted(set(impacted_gdpr.get(art, [])))
        gdpr_rows.append({
            "article": art,
            "description": desc,
            "status": "ACTION_REQUIRED" if rules else "PASS",
            "triggered_rules": rules,
        })

    return {"soc2": soc2_rows, "gdpr": gdpr_rows}


def to_json(scan_result: ScanResult) -> str:
    """Export compliance evidence bundle as signed JSON."""
    matrix = build_control_matrix(scan_result)
    core_payload = {
        "schema_version": "guardrail-evidence-v1.0",
        "scan": scan_result.to_dict(),
        "control_matrix": matrix,
    }
    canonical = json.dumps(core_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    core_payload["integrity_sha256"] = hashlib.sha256(canonical).hexdigest()
    return json.dumps(core_payload, indent=2, ensure_ascii=False)


def to_sarif(scan_result: ScanResult) -> str:
    """Export findings in OASIS SARIF 2.1.0 format for CI/CD & GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in scan_result.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "category": f.category,
                    "severity": f.severity,
                    "soc2": f.soc2_controls,
                    "gdpr": f.gdpr_articles,
                },
            }
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP.get(f.severity, "note"),
            "message": {
                "text": f"{f.title} | Evidence: {f.snippet_masked or 'n/a'} | Fix: {f.remediation}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.target},
                        "region": {"startLine": max(1, int(f.line))},
                    }
                }
            ],
            "properties": {
                "severity": f.severity,
                "confidence": f.confidence,
                "soc2_controls": f.soc2_controls,
                "gdpr_articles": f.gdpr_articles,
                "ai_safety_refs": f.ai_safety_refs,
            },
        })

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "GuardRail AI & Compliance Auditor",
                        "semanticVersion": "1.0.0",
                        "informationUri": "https://guardrail.local/docs",
                        "rules": list(rules_map.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": scan_result.started_at,
                        "endTimeUtc": scan_result.finished_at,
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def to_markdown(scan_result: ScanResult) -> str:
    """Export concise 1-page Markdown compliance & security audit report."""
    counts = scan_result.severity_counts()
    posture = scan_result.compliance_posture
    lines = [
        f"# GuardRail SOC2 / GDPR / AI-Safety Audit Report",
        "",
        f"- **Target:** `{scan_result.target}` (`{scan_result.target_type}`)",
        f"- **Scan ID:** `{scan_result.scan_id}` | **Timestamp:** `{scan_result.finished_at}`",
        f"- **Risk Score:** **{scan_result.risk_score}/100** (Grade **{scan_result.grade}**)",
        f"- **Readiness:** SOC2 `{posture.get('soc2_readiness_pct')}%` | GDPR `{posture.get('gdpr_readiness_pct')}%` | AI/MCP Safety `{posture.get('ai_mcp_safety_pct')}%`",
        f"- **Findings Summary:** CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}, INFO={counts['INFO']}",
        "",
        "## Prioritized Findings",
        "",
    ]
    if not scan_result.findings:
        lines.append("No security, PII, or compliance issues detected.")
    else:
        for idx, f in enumerate(scan_result.findings[:30], start=1):
            lines.extend([
                f"### {idx}. [{f.severity}] {f.title} (`{f.rule_id}`)",
                f"- **Location:** `{f.target}` (line {f.line})",
                f"- **Evidence (masked):** `{f.snippet_masked}`",
                f"- **Controls:** SOC2 {', '.join(f.soc2_controls) or '-'} | GDPR {', '.join(f.gdpr_articles) or '-'}",
                f"- **Remediation:** {f.remediation}",
                "",
            ])
    return "\n".join(lines)


def _sev_badge_class(severity: str) -> str:
    return {
        "CRITICAL": "sev-crit",
        "HIGH": "sev-high",
        "MEDIUM": "sev-med",
        "LOW": "sev-low",
        "INFO": "sev-info",
    }.get(severity, "sev-info")


def to_html(scan_result: ScanResult) -> str:
    """Render a standalone, print-ready HTML compliance evidence report."""
    esc = html.escape
    counts = scan_result.severity_counts()
    posture = scan_result.compliance_posture
    matrix = build_control_matrix(scan_result)
    digest = hashlib.sha256(to_sarif(scan_result).encode("utf-8")).hexdigest()[:24]

    finding_rows = []
    for f in scan_result.findings:
        controls = ", ".join(f.soc2_controls + f.gdpr_articles + f.ai_safety_refs) or "-"
        finding_rows.append(
            f"<tr>"
            f"<td><span class='badge {_sev_badge_class(f.severity)}'>{esc(f.severity)}</span></td>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td><strong>{esc(f.title)}</strong><div class='sub'>{esc(f.description)}</div></td>"
            f"<td><code>{esc(f.target)}:{f.line}</code><div class='sub'><code>{esc(f.snippet_masked)}</code></div></td>"
            f"<td><span class='sub'>{esc(controls)}</span></td>"
            f"<td>{esc(f.remediation)}</td>"
            f"</tr>"
        )
    if not finding_rows:
        finding_rows.append(
            "<tr><td colspan='6' class='clean'>Zero security, PII, or compliance findings detected.</td></tr>"
        )

    soc2_rows = "".join(
        f"<tr><td><strong>{esc(r['control'])}</strong></td><td>{esc(r['description'])}</td>"
        f"<td><span class='badge {'sev-low' if r['status'] == 'PASS' else 'sev-high'}'>{esc(r['status'])}</span></td>"
        f"<td><code>{esc(', '.join(r['triggered_rules']) or '-')}</code></td></tr>"
        for r in matrix["soc2"]
    )
    gdpr_rows = "".join(
        f"<tr><td><strong>{esc(r['article'])}</strong></td><td>{esc(r['description'])}</td>"
        f"<td><span class='badge {'sev-low' if r['status'] == 'PASS' else 'sev-high'}'>{esc(r['status'])}</span></td>"
        f"<td><code>{esc(', '.join(r['triggered_rules']) or '-')}</code></td></tr>"
        for r in matrix["gdpr"]
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>GuardRail Compliance Evidence Report — {esc(scan_result.target)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; background: #0b1014; color: #e8eff5; line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 28px 24px; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid #22303c; padding-bottom: 18px; gap: 16px; flex-wrap: wrap; }}
  .brand {{ font-size: 13px; letter-spacing: 1px; text-transform: uppercase; color: #36e2a1; font-weight: 700; }}
  h1 {{ margin: 4px 0 6px; font-size: 24px; }}
  .meta {{ color: #96a8b8; font-size: 13px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 20px 0; }}
  .card {{ background: #121a21; border: 1px solid #22303c; border-radius: 10px; padding: 14px 16px; }}
  .card .k {{ color: #96a8b8; font-size: 12px; }}
  .card .v {{ font-size: 26px; font-weight: 700; margin-top: 4px; color: #36e2a1; }}
  .panel {{ background: #121a21; border: 1px solid #22303c; border-radius: 10px; padding: 18px; margin-bottom: 18px; }}
  h2 {{ margin: 0 0 12px; font-size: 16px; color: #ffffff; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 9px 10px; border-bottom: 1px solid #22303c; text-align: left; vertical-align: top; }}
  th {{ color: #96a8b8; font-size: 12px; font-weight: 600; }}
  code {{ background: #0b1014; padding: 2px 5px; border-radius: 4px; font-size: 12px; color: #9ae6ff; word-break: break-all; }}
  .sub {{ color: #96a8b8; font-size: 12px; margin-top: 4px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .sev-crit {{ background: rgba(255, 77, 109, 0.2); color: #ff6b81; }}
  .sev-high {{ background: rgba(255, 140, 66, 0.2); color: #ffa05c; }}
  .sev-med {{ background: rgba(245, 196, 81, 0.2); color: #f5c451; }}
  .sev-low {{ background: rgba(54, 226, 161, 0.18); color: #36e2a1; }}
  .sev-info {{ background: rgba(110, 168, 254, 0.18); color: #79b8ff; }}
  .clean {{ color: #36e2a1; font-weight: 600; text-align: center; padding: 18px; }}
  .footer {{ color: #7b8d9e; font-size: 12px; margin-top: 18px; border-top: 1px solid #22303c; padding-top: 12px; }}
  @media print {{ body {{ background: #ffffff; color: #111111; }} .card, .panel {{ background: #ffffff; border-color: #cccccc; }} code {{ background: #f2f4f7; color: #111111; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <div class="brand">GuardRail AI &amp; Compliance Evidence Engine</div>
      <h1>Audit Target: {esc(scan_result.target)}</h1>
      <div class="meta">Scan ID: <code>{esc(scan_result.scan_id)}</code> &middot; Type: {esc(scan_result.target_type)} &middot; Completed: {esc(scan_result.finished_at)} &middot; Duration: {scan_result.duration_ms} ms</div>
    </div>
    <div style="text-align:right;">
      <div class="meta">Evidence Seal (SARIF SHA-256)</div>
      <code>{esc(digest)}</code>
    </div>
  </div>

  <div class="cards">
    <div class="card"><div class="k">Risk Score / Grade</div><div class="v">{scan_result.risk_score}/100 ({esc(scan_result.grade)})</div></div>
    <div class="card"><div class="k">SOC2 Readiness</div><div class="v">{posture.get('soc2_readiness_pct', 0)}%</div></div>
    <div class="card"><div class="k">GDPR Readiness</div><div class="v">{posture.get('gdpr_readiness_pct', 0)}%</div></div>
    <div class="card"><div class="k">AI / MCP Safety</div><div class="v">{posture.get('ai_mcp_safety_pct', 0)}%</div></div>
    <div class="card"><div class="k">Critical / High</div><div class="v" style="color:{'#ff6b81' if (counts['CRITICAL'] + counts['HIGH']) else '#36e2a1'};">{counts['CRITICAL']} / {counts['HIGH']}</div></div>
  </div>

  <div class="panel">
    <h2>Findings &amp; Remediation Evidence ({len(scan_result.findings)} total)</h2>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Issue</th><th>Location &amp; Masked Evidence</th><th>Controls</th><th>Remediation</th></tr></thead>
      <tbody>{''.join(finding_rows)}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2>SOC2 Trust Services Criteria Mapping</h2>
    <table>
      <thead><tr><th>Control</th><th>Requirement</th><th>Status</th><th>Triggered Rules</th></tr></thead>
      <tbody>{soc2_rows}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2>GDPR Security &amp; Privacy Mapping</h2>
    <table>
      <thead><tr><th>Article</th><th>Requirement</th><th>Status</th><th>Triggered Rules</th></tr></thead>
      <tbody>{gdpr_rows}</tbody>
    </table>
  </div>

  <div class="footer">
    Generated autonomously by GuardRail Compliance &amp; MCP Security Guardrail ($599/mo Growth Plan — automated continuous evidence vs. $16,667/mo Staff Security Engineer).
  </div>
</div>
</body>
</html>"""
