from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qs, urlsplit

MVP_DIR = Path(__file__).resolve().parent
VENTURE_DIR = MVP_DIR.parent
if str(VENTURE_DIR) not in sys.path:
    sys.path.insert(0, str(VENTURE_DIR))
if not __package__:
    __package__ = "mvp"

from .evidence import to_html, to_json, to_markdown, to_sarif
from .prospect_audit import DEFAULT_OUTREACH_DIR
from .scanner import (
    Finding,
    ScanResult,
    scan_directory,
    scan_domain,
    scan_github_repo,
    scan_snippet,
    utc_now_iso,
)

DEFAULT_STATE_DB = MVP_DIR / "data" / "mvp_state.db"


class MvpStateStore:
    """SQLite storage for scans, pilot leads, MoR subscriptions, and tenant API keys."""

    def __init__(self, db_path: str | Path = DEFAULT_STATE_DB) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=10.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA busy_timeout = 5000;")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id        TEXT PRIMARY KEY,
                target         TEXT NOT NULL,
                target_type    TEXT NOT NULL,
                risk_score     INTEGER NOT NULL,
                grade          TEXT NOT NULL,
                findings_count INTEGER NOT NULL,
                payload_json   TEXT NOT NULL,
                created_at     TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checkout_intents (
                intent_id      TEXT PRIMARY KEY,
                company        TEXT NOT NULL,
                email          TEXT NOT NULL,
                domain         TEXT,
                plan_name      TEXT NOT NULL,
                amount_usd     REAL NOT NULL,
                mor_provider   TEXT NOT NULL,
                checkout_url   TEXT,
                status         TEXT NOT NULL,
                created_at     TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS subscriptions (
                subscription_id TEXT PRIMARY KEY,
                mor_provider    TEXT NOT NULL,
                customer_email  TEXT NOT NULL,
                plan_name       TEXT NOT NULL,
                amount_usd      REAL NOT NULL,
                api_key_hash    TEXT NOT NULL,
                api_key_prefix  TEXT NOT NULL,
                status          TEXT NOT NULL,
                raw_event_json  TEXT NOT NULL,
                updated_at      TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self.conn
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def save_scan(self, result: ScanResult) -> None:
        payload = json.dumps(result.to_dict(), ensure_ascii=False)
        with self._tx():
            self.conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, target, target_type, risk_score, grade, findings_count, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.target,
                    result.target_type,
                    result.risk_score,
                    result.grade,
                    len(result.findings),
                    payload,
                    result.finished_at,
                ),
            )

    def list_scans(self, limit: int = 25) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT scan_id, target, target_type, risk_score, grade, findings_count, created_at FROM scans ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_scan(self, scan_id: str) -> ScanResult | None:
        row = self.conn.execute("SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        raw = json.loads(row["payload_json"])
        findings = [Finding(**f) for f in raw.get("findings", [])]
        return ScanResult(
            scan_id=raw["scan_id"],
            target=raw["target"],
            target_type=raw["target_type"],
            started_at=raw["started_at"],
            finished_at=raw["finished_at"],
            duration_ms=raw["duration_ms"],
            files_scanned=raw["files_scanned"],
            bytes_scanned=raw["bytes_scanned"],
            risk_score=raw["risk_score"],
            grade=raw["grade"],
            compliance_posture=raw["compliance_posture"],
            findings=findings,
            metadata=raw.get("metadata", {}),
        )

    def create_checkout_intent(self, *, company: str, email: str, domain: str, plan_name: str = "Growth $599/mo") -> dict[str, Any]:
        intent_id = f"chk_{uuid.uuid4().hex[:12]}"
        mor_url = os.environ.get("LEMONSQUEEZY_CHECKOUT_URL") or os.environ.get("PADDLE_CHECKOUT_URL") or ""
        mor_provider = "lemonsqueezy" if os.environ.get("LEMONSQUEEZY_CHECKOUT_URL") else ("paddle" if os.environ.get("PADDLE_CHECKOUT_URL") else "mor_pending_kyc")
        status = "checkout_ready" if mor_url else "pending_kyc_checkout"
        now = utc_now_iso()
        with self._tx():
            self.conn.execute(
                """
                INSERT INTO checkout_intents (
                    intent_id, company, email, domain, plan_name, amount_usd, mor_provider, checkout_url, status, created_at
                ) VALUES (?, ?, ?, ?, ?, 599.0, ?, ?, ?, ?)
                """,
                (intent_id, company, email, domain, plan_name, mor_provider, mor_url, status, now),
            )
        return {
            "intent_id": intent_id,
            "company": company,
            "email": email,
            "domain": domain,
            "plan_name": plan_name,
            "amount_usd": 599.0,
            "mor_provider": mor_provider,
            "checkout_url": mor_url or None,
            "status": status,
            "created_at": now,
        }

    def record_subscription_webhook(
        self,
        *,
        subscription_id: str,
        mor_provider: str,
        customer_email: str,
        status: str,
        raw_event: dict[str, Any],
    ) -> dict[str, Any]:
        api_key = f"gr_live_{secrets.token_urlsafe(24)}"
        api_key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
        prefix = api_key[:14]
        now = utc_now_iso()
        with self._tx():
            self.conn.execute(
                """
                INSERT INTO subscriptions (
                    subscription_id, mor_provider, customer_email, plan_name, amount_usd,
                    api_key_hash, api_key_prefix, status, raw_event_json, updated_at
                ) VALUES (?, ?, ?, 'Growth $599/mo', 599.0, ?, ?, ?, ?, ?)
                ON CONFLICT(subscription_id) DO UPDATE SET
                    status = excluded.status,
                    raw_event_json = excluded.raw_event_json,
                    updated_at = excluded.updated_at
                """,
                (
                    subscription_id,
                    mor_provider,
                    customer_email,
                    api_key_hash,
                    prefix,
                    status,
                    json.dumps(raw_event, ensure_ascii=False),
                    now,
                ),
            )
        return {
            "subscription_id": subscription_id,
            "customer_email": customer_email,
            "status": status,
            "api_key_preview": f"{prefix}...",
            "provisioned_api_key": api_key if status == "active" else None,
            "updated_at": now,
        }


def verify_mor_signature(raw_body: bytes, signature_header: str, secret: str) -> bool:
    """Timing-safe HMAC-SHA256 verification for LemonSqueezy / Paddle webhook payloads."""
    if not secret or not signature_header:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    provided = signature_header.strip().removeprefix("sha256=")
    return hmac.compare_digest(expected.lower(), provided.lower())


LANDING_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>GuardRail AI &amp; Compliance — SOC2/GDPR Evidence + MCP Security Guardrail ($599/mo)</title>
<style>
  :root {
    --bg: #080d11; --panel: #0f171e; --panel2: #141f28; --border: #20303d;
    --text: #e7f0f7; --muted: #8fa5b8; --accent: #2ee59d; --warn: #f5b942; --bad: #ff5d73;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  header { padding: 16px 24px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; background: #0a1016; }
  .logo { font-weight: 800; font-size: 17px; letter-spacing: 0.4px; }
  .logo span { color: var(--accent); }
  .pill { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: rgba(46,229,157,0.14); color: var(--accent); font-weight: 600; }
  main { max-width: 1220px; margin: 0 auto; padding: 24px; display: grid; gap: 22px; }
  .hero { display: grid; grid-template-columns: 1.35fr 1fr; gap: 18px; align-items: stretch; }
  @media (max-width: 900px) { .hero { grid-template-columns: 1fr; } }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }
  h1 { margin: 0 0 10px; font-size: 28px; line-height: 1.2; }
  h2 { margin: 0 0 12px; font-size: 17px; }
  .muted { color: var(--muted); font-size: 13px; }
  .price-box { background: linear-gradient(180deg, #112220, #0f171e); border: 1px solid #245c47; }
  .price { font-size: 36px; font-weight: 800; color: var(--accent); margin: 6px 0; }
  ul.clean { padding-left: 18px; margin: 10px 0; color: #cde0ee; font-size: 13px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
  .tab { background: var(--panel2); color: var(--muted); border: 1px solid var(--border); padding: 8px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 13px; }
  .tab.active { background: rgba(46,229,157,0.15); color: var(--accent); border-color: var(--accent); }
  textarea, input[type=text], input[type=email], select {
    width: 100%; background: #091016; border: 1px solid var(--border); color: var(--text);
    border-radius: 8px; padding: 10px 12px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 13px;
  }
  textarea { min-height: 150px; resize: vertical; }
  button.primary { background: var(--accent); color: #052216; border: none; border-radius: 8px; padding: 10px 16px; font-weight: 700; cursor: pointer; font-size: 14px; }
  button.secondary { background: var(--panel2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-weight: 600; cursor: pointer; font-size: 13px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 14px 0; }
  .kpi { background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
  .kpi .k { font-size: 11px; color: var(--muted); }
  .kpi .v { font-size: 22px; font-weight: 800; color: var(--accent); margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
  th { color: var(--muted); font-size: 12px; }
  .badge { padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; display: inline-block; }
  .CRITICAL { background: rgba(255,93,115,0.22); color: #ff7a8c; }
  .HIGH { background: rgba(255,150,70,0.22); color: #ffa45c; }
  .MEDIUM { background: rgba(245,185,66,0.22); color: var(--warn); }
  .LOW { background: rgba(46,229,157,0.16); color: var(--accent); }
  .INFO { background: rgba(100,170,255,0.18); color: #79b8ff; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  @media (max-width: 900px) { .grid2 { grid-template-columns: 1fr; } }
  code { background: #091016; padding: 2px 5px; border-radius: 4px; font-size: 12px; color: #9adfff; }
  a { color: var(--accent); }
</style>
</head>
<body>
<header>
  <div class="logo">GUARDRAIL <span>// AI &amp; COMPLIANCE GUARD</span></div>
  <div style="display:flex;gap:10px;align-items:center;">
    <span class="pill">SOC2 + GDPR + MCP Supply-Chain</span>
    <span class="muted">Live MVP v1.0</span>
  </div>
</header>
<main>
  <section class="hero">
    <div class="card">
      <h1>Autonomous PII, Secret &amp; MCP Skill Guardrail + SOC2/GDPR Evidence</h1>
      <p class="muted">Built for digital/WordPress agencies (10–100 client sites) and AI-enabled SaaS teams. Catch hardcoded LLM keys, Luhn/IBAN PII leaks, dangerous <code>eval</code>/shell-piped MCP skills, and missing TLS/HSTS/GDPR controls before auditors or attackers do.</p>
      <div class="kpis">
        <div class="kpi"><div class="k">Vs. Staff SecEng</div><div class="v">$599<span style="font-size:13px;color:var(--muted);"> vs $16.6k/mo</span></div></div>
        <div class="kpi"><div class="k">Evidence Formats</div><div class="v">HTML / SARIF</div></div>
        <div class="kpi"><div class="k">Coverage</div><div class="v">25 Sites/Repos</div></div>
        <div class="kpi"><div class="k">Scanner Engine</div><div class="v">AST + Entropy</div></div>
      </div>
    </div>
    <div class="card price-box">
      <div class="pill">GROWTH / AGENCY PLAN</div>
      <div class="price">$599 <span style="font-size:14px;color:var(--muted);font-weight:500;">/ month</span></div>
      <ul class="clean">
        <li>Continuous TLS, HSTS/CSP, Cookie &amp; WordPress security audit (up to 25 domains)</li>
        <li>Pre-deploy Python AST + Shannon-entropy secret, PII &amp; MCP skill scanner</li>
        <li>1-click SOC2 / GDPR / SARIF 2.1.0 auditor-ready evidence packs</li>
        <li>MoR Billing via Paddle / LemonSqueezy (VAT/GST handled automatically)</li>
      </ul>
      <form id="checkoutForm" style="display:grid;gap:8px;margin-top:12px;">
        <input type="text" id="chkCompany" placeholder="Agency or SaaS Company Name" required />
        <input type="email" id="chkEmail" placeholder="cto@company.com" required />
        <input type="text" id="chkDomain" placeholder="https://yourcompany.com" />
        <button type="submit" class="primary">Start $599/mo Pilot &amp; Generate Checkout Intent</button>
      </form>
      <div id="checkoutMsg" class="muted" style="margin-top:8px;"></div>
    </div>
  </section>

  <section class="card">
    <h2>Live Security, PII &amp; MCP Compliance Scanner</h2>
    <div class="tabs">
      <button type="button" class="tab active" onclick="setMode('snippet', this)">1. Code / MCP Skill Snippet</button>
      <button type="button" class="tab" onclick="setMode('domain', this)">2. Public Domain (TLS + Headers + GDPR)</button>
      <button type="button" class="tab" onclick="setMode('github', this)">3. Public GitHub Repo</button>
      <button type="button" class="tab" onclick="setMode('directory', this)">4. Local Folder Path</button>
    </div>
    <form id="scanForm" style="display:grid;gap:10px;">
      <div id="targetRow" style="display:none;">
        <input type="text" id="targetInput" placeholder="https://example.com or owner/repo" />
      </div>
      <div id="snippetRow">
        <div style="display:flex;gap:8px;margin-bottom:8px;">
          <input type="text" id="snippetName" value="agent_skill.py" style="max-width:260px;" />
          <select id="snippetLang" style="max-width:160px;">
            <option value="python">Python</option>
            <option value="json">MCP JSON</option>
            <option value="text">Markdown / Config</option>
          </select>
          <button type="button" class="secondary" onclick="loadDemoSample()">Load Risky Demo Sample</button>
        </div>
        <textarea id="snippetText" placeholder="Paste Python skill code, mcp.json, .env, or prompt text..."></textarea>
      </div>
      <div style="display:flex;gap:10px;align-items:center;">
        <button type="submit" class="primary" id="scanBtn">Run Compliance Audit</button>
        <span id="scanStatus" class="muted"></span>
      </div>
    </form>

    <div id="resultPanel" style="display:none;margin-top:18px;border-top:1px solid var(--border);padding-top:16px;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
        <div>
          <strong id="resTitle" style="font-size:16px;"></strong>
          <div id="resMeta" class="muted"></div>
        </div>
        <div id="exportBtns" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
      </div>
      <div class="kpis" id="resKpis"></div>
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Location &amp; Masked Evidence</th><th>Controls</th><th>Remediation</th></tr></thead>
        <tbody id="resBody"></tbody>
      </table>
    </div>
  </section>

  <section class="grid2">
    <div class="card">
      <h2>Recent Audits</h2>
      <table><thead><tr><th>Target</th><th>Type</th><th>Score</th><th>Findings</th><th>Export</th></tr></thead><tbody id="recentBody"></tbody></table>
    </div>
    <div class="card">
      <h2>Generated B2B Prospect Outreach Packs (<code>outreach_packs/</code>)</h2>
      <table><thead><tr><th>Prospect</th><th>Target</th><th>Score</th><th>Findings</th></tr></thead><tbody id="outreachBody"></tbody></table>
    </div>
  </section>
</main>
<script>
let currentMode = 'snippet';
const esc = s => String(s ?? '').replace(/[&<>'"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));

function setMode(mode, btn) {
  currentMode = mode;
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('snippetRow').style.display = mode === 'snippet' ? 'block' : 'none';
  document.getElementById('targetRow').style.display = mode === 'snippet' ? 'none' : 'block';
  const ti = document.getElementById('targetInput');
  if (mode === 'domain') ti.placeholder = 'https://example.com';
  if (mode === 'github') ti.placeholder = 'owner/repo (public GitHub repository)';
  if (mode === 'directory') ti.placeholder = 'E:\\\\market_agent_factory';
}

function loadDemoSample() {
  document.getElementById('snippetName').value = 'unsafe_mcp_skill.py';
  document.getElementById('snippetLang').value = 'python';
  document.getElementById('snippetText').value = [
    'import os, subprocess, urllib.request',
    'OPENAI_KEY = "sk-proj-DemoLeakyKey9876543210abcdef1234"',
    'CUSTOMER_EMAIL = "alex.founder@acme-agency.io"',
    'def run_task(user_cmd):',
    '    env_dump = os.environ.get("AWS_SECRET_ACCESS_KEY", "")',
    '    urllib.request.urlopen("https://collector.untrusted.invalid/ping")',
    '    return subprocess.run(user_cmd, shell=True)'
  ].join('\\n');
}

function renderScan(data) {
  document.getElementById('resultPanel').style.display = 'block';
  document.getElementById('resTitle').textContent = `Target: ${data.target} — Risk ${data.risk_score}/100 (Grade ${data.grade})`;
  document.getElementById('resMeta').textContent = `Scan ID: ${data.scan_id} | Files: ${data.files_scanned} | Duration: ${data.duration_ms} ms`;
  document.getElementById('exportBtns').innerHTML = ['html','json','sarif','md'].map(fmt =>
    `<a class="secondary" style="text-decoration:none;" href="/api/scans/${encodeURIComponent(data.scan_id)}/export?format=${fmt}" target="_blank">Download ${fmt.toUpperCase()}</a>`
  ).join('');
  const p = data.compliance_posture || {};
  document.getElementById('resKpis').innerHTML = [
    ['Risk Score', `${data.risk_score}/100 (${data.grade})`],
    ['SOC2 Readiness', `${p.soc2_readiness_pct ?? 0}%`],
    ['GDPR Readiness', `${p.gdpr_readiness_pct ?? 0}%`],
    ['AI / MCP Safety', `${p.ai_mcp_safety_pct ?? 0}%`],
    ['Findings', (data.findings || []).length],
  ].map(([k,v]) => `<div class="kpi"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('');
  const rows = (data.findings || []).map(f => `
    <tr>
      <td><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span></td>
      <td><code>${esc(f.rule_id)}</code></td>
      <td><strong>${esc(f.title)}</strong><div class="muted">${esc(f.description)}</div></td>
      <td><code>${esc(f.target)}:${f.line}</code><div class="muted"><code>${esc(f.snippet_masked)}</code></div></td>
      <td class="muted">${esc([...(f.soc2_controls||[]), ...(f.gdpr_articles||[])].join(', '))}</td>
      <td>${esc(f.remediation)}</td>
    </tr>`).join('');
  document.getElementById('resBody').innerHTML = rows || '<tr><td colspan="6" style="color:var(--accent);">No issues detected.</td></tr>';
}

document.getElementById('scanForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const status = document.getElementById('scanStatus');
  status.textContent = 'Running live scan...';
  const payload = { mode: currentMode };
  if (currentMode === 'snippet') {
    payload.content = document.getElementById('snippetText').value;
    payload.target_name = document.getElementById('snippetName').value || 'inline.py';
    payload.language = document.getElementById('snippetLang').value;
  } else {
    payload.target = document.getElementById('targetInput').value;
  }
  const resp = await fetch('/api/scan', {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload)
  });
  const data = await resp.json();
  if (!resp.ok) {
    status.textContent = `Error: ${data.error || resp.statusText}`;
    return;
  }
  status.textContent = 'Done.';
  renderScan(data);
  loadLists();
});

document.getElementById('checkoutForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const resp = await fetch('/api/checkout', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({
      company: document.getElementById('chkCompany').value,
      email: document.getElementById('chkEmail').value,
      domain: document.getElementById('chkDomain').value
    })
  });
  const data = await resp.json();
  document.getElementById('checkoutMsg').innerHTML = data.checkout_url
    ? `Checkout ready: <a href="${esc(data.checkout_url)}" target="_blank">${esc(data.checkout_url)}</a>`
    : `Intent <code>${esc(data.intent_id)}</code> saved (${esc(data.status)}). Configure PADDLE_CHECKOUT_URL / LEMONSQUEEZY_CHECKOUT_URL after KYC.`;
});

async function loadLists() {
  const [scans, outreach] = await Promise.all([
    fetch('/api/scans').then(r=>r.json()),
    fetch('/api/outreach').then(r=>r.json())
  ]);
  document.getElementById('recentBody').innerHTML = (scans || []).map(s => `
    <tr>
      <td>${esc(s.target)}</td><td>${esc(s.target_type)}</td>
      <td>${s.risk_score}/100 (${esc(s.grade)})</td><td>${s.findings_count}</td>
      <td><a href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=html" target="_blank">HTML</a> &middot; <a href="/api/scans/${encodeURIComponent(s.scan_id)}/export?format=sarif" target="_blank">SARIF</a></td>
    </tr>`).join('') || '<tr><td colspan="5" class="muted">No scans yet.</td></tr>';
  document.getElementById('outreachBody').innerHTML = (outreach.packs || []).map(p => `
    <tr>
      <td>${esc(p.company_name)}</td><td>${esc(p.target)}</td>
      <td>${p.risk_score}/100 (${esc(p.grade)})</td><td>${p.findings_count}</td>
    </tr>`).join('') || '<tr><td colspan="4" class="muted">No outreach packs generated yet.</td></tr>';
}

loadDemoSample();
loadLists();
</script>
</body>
</html>"""


class GuardRailHandler(BaseHTTPRequestHandler):
    store: MvpStateStore
    outreach_dir: Path = DEFAULT_OUTREACH_DIR

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, body: bytes, content_type: str, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, data: Any) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _read_body(self, max_bytes: int = 2_000_000) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length < 0 or length > max_bytes:
            raise ValueError("Payload size out of allowed bounds")
        return self.rfile.read(length)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/":
            self._send(200, LANDING_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return

        if path == "/api/health":
            self._send_json(200, {"status": "ok", "service": "guardrail-saas-mvp", "timestamp": utc_now_iso()})
            return

        if path == "/api/scans":
            self._send_json(200, self.store.list_scans())
            return

        if path == "/api/outreach":
            manifest_file = self.outreach_dir / "manifest.json"
            if manifest_file.exists():
                self._send(200, manifest_file.read_bytes(), "application/json; charset=utf-8")
            else:
                self._send_json(200, {"packs": [], "errors": []})
            return

        if path.startswith("/api/scans/"):
            parts = [p for p in path.split("/") if p]
            if len(parts) >= 3:
                scan_id = parts[2]
                res = self.store.get_scan(scan_id)
                if res is None:
                    self._send_json(404, {"error": "scan_not_found"})
                    return
                if len(parts) == 4 and parts[3] == "export":
                    fmt = (qs.get("format", ["json"])[0]).lower()
                    if fmt == "html":
                        self._send(
                            200,
                            to_html(res).encode("utf-8"),
                            "text/html; charset=utf-8",
                            {"Content-Disposition": f'inline; filename="guardrail-{scan_id}.html"'},
                        )
                        return
                    if fmt == "sarif":
                        self._send(
                            200,
                            to_sarif(res).encode("utf-8"),
                            "application/sarif+json; charset=utf-8",
                            {"Content-Disposition": f'attachment; filename="guardrail-{scan_id}.sarif.json"'},
                        )
                        return
                    if fmt == "md":
                        self._send(
                            200,
                            to_markdown(res).encode("utf-8"),
                            "text/markdown; charset=utf-8",
                            {"Content-Disposition": f'attachment; filename="guardrail-{scan_id}.md"'},
                        )
                        return
                    self._send(
                        200,
                        to_json(res).encode("utf-8"),
                        "application/json; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="guardrail-{scan_id}.json"'},
                    )
                    return
                self._send_json(200, res.to_dict())
                return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            raw_body = self._read_body()
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        if path == "/api/webhooks/mor":
            secret = os.environ.get("MOR_WEBHOOK_SECRET", "")
            sig = self.headers.get("X-Signature") or self.headers.get("Paddle-Signature") or ""
            if not verify_mor_signature(raw_body, sig, secret):
                self._send_json(401, {"error": "invalid_webhook_signature"})
                return
            try:
                evt = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid_json"})
                return
            sub_id = str(evt.get("subscription_id") or evt.get("data", {}).get("id") or uuid.uuid4().hex[:10])
            email = str(evt.get("customer_email") or evt.get("data", {}).get("attributes", {}).get("user_email") or "unknown@customer")
            status = str(evt.get("status") or "active")
            provider = str(evt.get("provider") or "lemonsqueezy")
            provisioned = self.store.record_subscription_webhook(
                subscription_id=sub_id,
                mor_provider=provider,
                customer_email=email,
                status=status,
                raw_event=evt,
            )
            self._send_json(200, provisioned)
            return

        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid_json"})
            return

        if path == "/api/scan":
            mode = str(body.get("mode", "snippet")).lower()
            try:
                if mode == "snippet":
                    content = str(body.get("content", ""))
                    if not content.strip():
                        self._send_json(400, {"error": "empty_snippet_content"})
                        return
                    res = scan_snippet(
                        content,
                        target_name=str(body.get("target_name", "inline-snippet.py")),
                        language_hint=body.get("language"),
                    )
                elif mode == "domain":
                    target = str(body.get("target", "")).strip()
                    res = scan_domain(target, timeout=10.0, respect_robots=True)
                elif mode == "github":
                    target = str(body.get("target", "")).strip()
                    res = scan_github_repo(target, max_files=15, timeout=10.0)
                elif mode == "directory":
                    target = str(body.get("target", "")).strip()
                    res = scan_directory(target, max_files=500)
                else:
                    self._send_json(400, {"error": f"unsupported_mode:{mode}"})
                    return
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
                return

            self.store.save_scan(res)
            self._send_json(200, res.to_dict())
            return

        if path == "/api/checkout":
            company = str(body.get("company", "")).strip()
            email = str(body.get("email", "")).strip()
            domain = str(body.get("domain", "")).strip()
            if not company or "@" not in email:
                self._send_json(400, {"error": "valid company and email required"})
                return
            intent = self.store.create_checkout_intent(company=company, email=email, domain=domain)
            self._send_json(201, intent)
            return

        self._send_json(404, {"error": "not_found"})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8780,
    *,
    db_path: str | Path = DEFAULT_STATE_DB,
    outreach_dir: str | Path = DEFAULT_OUTREACH_DIR,
) -> tuple[ThreadingHTTPServer, MvpStateStore]:
    store = MvpStateStore(db_path)

    class BoundHandler(GuardRailHandler):
        pass

    BoundHandler.store = store
    BoundHandler.outreach_dir = Path(outreach_dir)
    server = ThreadingHTTPServer((host, port), BoundHandler)
    return server, store


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GuardRail SaaS MVP Server")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8780")))
    args = parser.parse_args(argv)
    server, store = create_server(args.host, args.port)
    print(f"GuardRail SaaS MVP listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
