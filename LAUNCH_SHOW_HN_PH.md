# Launch Copy Pack: Show HN, Product Hunt & Awesome-MCP PR

> All copy below is defensive, factual, and grounded in implemented features of `guardrail-security`.

---

## 1. Show HN Post

**Title:**
`Show HN: GuardRail – Zero-dep Python & CI scanner for secrets, PII, MCP configs, and SARIF/SOC2 evidence`

**Text (first comment / post body):**
Hi HN,

I built **GuardRail Security**, a zero-dependency Python 3.11+ static & passive compliance auditor that teams can run locally via CLI or drop into GitHub Actions to generate **SARIF 2.1.0**, **SOC 2**, and **GDPR** evidence artifacts.

Why I built it: small B2B SaaS teams and dev agencies are wiring up AI agents (`mcp.json`, `SKILL.md`, Python tool wrappers) faster than security review keeps up, and enterprise customers increasingly ask for SOC 2 / GDPR evidence before signing contracts.

What it actually does (100% Python stdlib, no external runtime dependencies):
- **Python AST + Entropy + Regex scanning:** detects hardcoded LLM/cloud keys (AWS, GitHub, OpenAI/Anthropic/Gemini, Stripe), unsafe `eval`/`exec`/`subprocess(..., shell=True)`/`pickle`, and correlated `os.environ` + outbound HTTP patterns in agent skills.
- **Checksum-verified PII checks:** Luhn-validated payment card PANs, ISO 13616 mod-97 validated IBANs, SSNs, and unredacted emails (all masked in outputs).
- **MCP config hygiene (`mcp.json`):** flags unpinned `npx -y`, overly broad filesystem mounts (`/`), wildcard `autoApprove`, and plaintext credentials in `env`.
- **Passive web surface checks (`--mode domain`, respects `robots.txt`):** TLS handshake & expiry, HSTS/CSP/XCTO/Referrer-Policy, cookie flags (`Secure`, `HttpOnly`, `SameSite`), RFC 9116 `security.txt`, inline/same-origin JS secret leaks, and unauthenticated WordPress `/wp-json/wp/v2/users` exposure.
- **Evidence exports:** SARIF 2.1.0 (for GitHub Code Scanning), SHA-256-sealed JSON with SOC 2 / GDPR control mapping, Markdown, and standalone HTML reports.

Repo: https://github.com/udjinkrab-prog/guardrail-security
Site & interactive preview: https://udjinkrab-prog.github.io/

Feedback welcome — especially on false-positive edge cases in Python AST and MCP config rules.

---

## 2. Product Hunt Launch Copy

**Tagline (<= 60 chars):**
`Automated PII, secret & MCP compliance scans for SaaS`

**Description:**
GuardRail Security helps B2B SaaS startups and digital agencies catch hardcoded API keys, Luhn/IBAN PII leaks, risky AI/MCP agent configurations, and missing TLS/HSTS/GDPR controls before enterprise security reviews or production incidents.

Run it for free in GitHub Actions (SARIF 2.1.0 native) or upgrade to the **$599/mo Growth Plan** for continuous monitoring across up to 25 domains/repositories and auditor-ready SOC 2 & GDPR evidence packs.

**Key Features:**
- Zero-dependency Python CLI & 2-line GitHub Action (`sarif`, `html`, `json`, `md`)
- AI & MCP Supply-Chain Guard (`mcp.json`, `SKILL.md`, AST `os.environ` + network correlation)
- Passive SaaS & WordPress surface audit (TLS, headers, cookie flags, JS leak scan, `security.txt`)
- Instant SOC 2 Trust Services Criteria & GDPR Article control mapping

**Links:**
- Website: https://udjinkrab-prog.github.io/
- GitHub: https://github.com/udjinkrab-prog/guardrail-security

---

## 3. Awesome-MCP-Servers / Awesome-AI-Security PR Entry

```markdown
- [GuardRail Security](https://github.com/udjinkrab-prog/guardrail-security) - Zero-dependency Python CLI & GitHub Action that audits `mcp.json`, AI agent skills, secrets, and PII (Luhn/IBAN) and exports SARIF 2.1.0 + SOC 2 / GDPR evidence reports.
```
