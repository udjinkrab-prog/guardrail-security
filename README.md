# GuardRail Security — AI, MCP & Compliance Guard

[![GuardRail CI & Self-Audit](https://github.com/udjinkrab-prog/guardrail-security/actions/workflows/guardrail-ci.yml/badge.svg)](https://github.com/udjinkrab-prog/guardrail-security/actions/workflows/guardrail-ci.yml)

Zero-dependency Python 3.11+ security & compliance toolkit for B2B SaaS and AI/MCP engineering teams:
1. **`guardrail-scan` CLI & GitHub Action** — Python AST, Shannon-entropy secret, checksum-verified PII (Luhn/IBAN/SSN), `mcp.json` supply-chain, and passive domain header/TLS/GDPR auditing with **SARIF 2.1.0**, **SOC 2**, and **GDPR** evidence export.
2. **`guardrail-mcp-proxy` (EU AI Act Art. 12 / 14 / 4)** — Stdio JSON-RPC MCP tool-call guardrail proxy that blocks destructive/credential-reading calls (`-32001`), gates mutating/external actions behind explicit human approval (`-32002`, Art. 14), redacts secrets/PII before logging, writes a **SHA-256 hash-chained JSONL audit log** (Art. 12), and generates EU AI Act readiness reports (Art. 12/14/4).
3. **SaaS Web Console & MoR Billing Ready** — Local/cloud dashboard (`$599/mo` Growth Plan, up to 25 domains/repositories) with HMAC-SHA256 Paddle / Lemon Squeezy webhook verification.

## Live Site

- **Product Landing & Interactive Browser Preview:** [https://udjinkrab-prog.github.io/](https://udjinkrab-prog.github.io/)
- **Plan:** Growth / Agency — **$599/mo** (continuous compliance evidence + up to 25 domains/repos).

## 2-Line GitHub Action (SARIF 2.1.0 + PR Summary)

```yaml
- uses: udjinkrab-prog/guardrail-security@main
  with:
    target: "."
    fail-on: "high" # none | low | medium | high | critical
```

Uploads `guardrail-report.sarif.json` directly into **GitHub Security → Code Scanning** and posts a Markdown compliance summary into `$GITHUB_STEP_SUMMARY`.

## Quickstart: `guardrail-scan` CLI

```bash
# Install locally (pure Python stdlib, 0 external packages)
pip install -e .

# Audit local repo and export SARIF 2.1.0
guardrail-scan scan . --format sarif --output guardrail-report.sarif.json

# Passive domain compliance check (TLS, HSTS/CSP, cookies, GDPR, security.txt)
guardrail-scan scan https://example.com --format html --output audit.html

# Audit a public GitHub repository
guardrail-scan scan owner/repo --format md
```

## Quickstart: `guardrail-mcp-proxy` (EU AI Act Art. 12 / 14 / 4)

```bash
# Evaluate a single MCP tools/call JSON-RPC request in dry-run policy mode
guardrail-mcp-proxy --audit-log audit.jsonl --check-call '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"aws_delete_prod","arguments":{"bucket":"prod-data"}}}'

# Wrap any downstream stdio MCP server with policy enforcement + hash-chained logging
guardrail-mcp-proxy --audit-log audit.jsonl --actor prod-agent --upstream python my_mcp_server.py

# Verify tamper-evident SHA-256 hash chain (EU AI Act Art. 12)
guardrail-mcp-proxy --verify audit.jsonl

# Generate EU AI Act Art. 12 / 14 / 4 readiness report
guardrail-mcp-proxy --report audit.jsonl --format md
```

## Run SaaS Server & Tests

```bash
# Run SaaS web app + scanner locally on http://127.0.0.1:8780
python -m mvp.server --host 127.0.0.1 --port 8780

# Run full automated test suite (18 unit tests)
python -m unittest discover -s mvp/tests -v
```

## Deploy for $0 (GitHub Pages / Render Free Tier)

- **Static Landing + Client Scanner:** Hosted via GitHub Pages from `/docs` on `main`.
- **Full Python Backend:** Connect this repository on [Render.com](https://render.com) — `render.yaml` is pre-configured.
