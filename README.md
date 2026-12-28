# GuardRail Security — AI, MCP & Cloud Compliance Guard

Automated PII, API Secret, and MCP / AI-Agent Supply-Chain Scanner with **SOC2 / GDPR / SARIF 2.1.0 Evidence Export**.

- **Zero Runtime Dependencies**: Pure Python 3.12+ standard library (`ast`, `sqlite3`, `ssl`, `http.server`, `hmac`).
- **4 Audit Modes**: Code / MCP Skill AST Scanner, Public Domain TLS/Headers/GDPR Audit, Public GitHub Repository Audit, Local Directory Audit.
- **Compliance Artifacts**: Export print-ready HTML, JSON (with `integrity_sha256` + SOC2/GDPR control mapping), SARIF 2.1.0, and Markdown.
- **Merchant-of-Record Ready**: Built-in Checkout Intent + timing-safe HMAC-SHA256 webhook handler for Lemon Squeezy / Paddle.

## Live Demo / Product Site

- **Landing & Interactive Browser Scanner**: `https://udjinkrab-prog.github.io/guardrail-security/`
- **Plan**: Growth / Agency (`$599/mo`, up to 25 domains/repositories, continuous compliance evidence packs).

## Quickstart

```bash
# Run SaaS web app + scanner locally
python -m mvp.server --host 127.0.0.1 --port 8780

# Run automated test suite
python -m unittest discover -s mvp/tests -v
```

## Deploy for $0 (Render Free Tier / Docker / GitHub Pages)

- **Static Landing + Client Scanner**: Enable GitHub Pages from `/docs` on branch `main`.
- **Full Python Backend**: Connect this repository on [Render.com](https://render.com) — `render.yaml` is pre-configured.
