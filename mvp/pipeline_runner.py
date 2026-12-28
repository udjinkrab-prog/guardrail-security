from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MVP_DIR = Path(__file__).resolve().parent
PARENT_DIR = MVP_DIR.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))
if not __package__:
    __package__ = "mvp"

from .prospect_audit import (
    DEFAULT_OUTREACH_DIR,
    ProspectTarget,
    generate_prospect_pack,
    write_top_prospects_action_list,
)
from .scanner import USER_AGENT, utc_now_iso

DEFAULT_MARKET_DB = Path(r"E:\market_agent_factory\data\market_catalog.db")

ALL_B2B_SOURCES = (
    "hackernews_ask_show",
    "producthunt_launches",
    "github_breakout_repos",
    "jobicy_salary_jobs",
    "remotive_global_jobs",
    "remoteok_jobs",
    "arbeitnow_jobs",
    "weworkremotely_jobs",
    "devto_trending_articles",
    "google_news_b2b_saas",
    "npm_ai_automation",
)

GIANT_BRANDS = {
    "google", "microsoft", "amazon", "aws", "meta", "facebook", "apple", "gitlab",
    "twilio", "stripe", "cloudflare", "yoast", "wordfence", "automattic", "shopify",
    "vercel", "figma", "openai", "anthropic", "canva", "hubspot", "ebay", "nytimes",
    "new york times", "nvlabs", "qwen", "tencent", "solarwinds", "monzo", "cdw",
    "tipico", "elevenlabs", "langchain", "oracle", "salesforce", "ibm", "adobe",
    "atlassian", "zendesk", "datadog",
}

SOCIAL_NOISE_HOSTS = (
    "youtube.com", "youtu.be", "twitter.com", "x.com", "medium.com", "substack.com",
    "facebook.com", "instagram.com", "tiktok.com", "twitch.tv", "linkedin.com",
    "github.io", "apps.apple.com", "play.google.com", "reddit.com",
)

EMAIL_CLEAN_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
MAILTO_RE = re.compile(r"""(?i)mailto:([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})""")
EMAIL_JUNK_DOMAINS = (
    "sentry.io", "sentry-next.wixpress.com", "wixpress.com", "example.com", "example.org",
    "test.com", "domain.com", "email.com", "yourdomain.com", "placeholder.com",
)
EMAIL_JUNK_EXT = (".png", ".jpg", ".jpeg", ".svg", ".webp", ".gif", ".css", ".js")
EMAIL_JUNK_PREFIXES = ("noreply", "no-reply", "donotreply", "mailer-daemon", "example", "you@")


@dataclass
class CandidateLead:
    company_name: str
    target: str
    target_type: str  # "domain" | "github_repo"
    source_origin: str
    contact_role: str = "CTO / Founder"
    recipient_hint: str = ""
    raw_url: str = ""


def is_giant_brand(name: str, url: str = "") -> bool:
    hay = f"{name} {url}".lower()
    return any(re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", hay) for brand in GIANT_BRANDS)


def is_clean_contact_email(email: str) -> bool:
    low = email.strip().lower()
    if "@" not in low:
        return False
    if low.endswith(EMAIL_JUNK_EXT):
        return False
    if any(low.startswith(pref) for pref in EMAIL_JUNK_PREFIXES):
        return False
    dom = low.split("@", 1)[1]
    if any(junk in dom for junk in EMAIL_JUNK_DOMAINS):
        return False
    return True


NOISE_JOB_KEYWORDS = (
    "ausbildung", "filialleiter", "patient care", "copywriter", "illustrator",
    "office assistant", "customer service representative", "bilingual", "tutor",
)


def _is_social_or_platform_url(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in SOCIAL_NOISE_HOSTS)


def _http_get_text(url: str, timeout: float = 6.0, max_bytes: int = 120_000) -> tuple[int, str]:
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/json,text/plain,*/*"}
    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {gh_token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status), resp.read(max_bytes).decode("utf-8", errors="ignore")


def _probe_live_domain(slug_candidates: list[str], timeout: float = 4.5) -> str | None:
    for host in slug_candidates:
        url = f"https://{host}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="HEAD")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= int(resp.status) < 400:
                    return url
        except Exception:
            try:
                st, _ = _http_get_text(url, timeout=timeout, max_bytes=8_192)
                if 200 <= st < 400:
                    return url
            except Exception:
                continue
    return None


def _company_domain_guesses(company_name: str) -> list[str]:
    guesses: list[str] = []
    trimmed = company_name.strip().lower()
    if re.fullmatch(r"[a-z0-9-]+\.(io|ai|com|dev|co|us|app|in)", trimmed):
        guesses.append(trimmed)
    clean = re.sub(r"\b(inc|llc|ltd|gmbh|corp|co|technologies|labs|ai)\b", "", company_name, flags=re.I)
    slug = re.sub(r"[^a-z0-9]", "", clean.lower())
    full_slug = re.sub(r"[^a-z0-9]", "", company_name.lower())
    is_de = "gmbh" in company_name.lower()
    tlds = (".de", ".io", ".ai", ".com") if is_de else (".com", ".io", ".ai", ".us", ".dev")
    for base in dict.fromkeys([full_slug, slug]):
        if len(base) < 3:
            continue
        for tld in tlds:
            dom = f"{base}{tld}"
            if dom not in guesses:
                guesses.append(dom)
    return guesses[:6]


def resolve_public_contact(target: str, target_type: str, *, timeout: float = 6.0) -> tuple[str, str]:
    """Return (contact_hint, direct_email_or_empty) using public security.txt / homepage mailto / GitHub API."""
    if target_type == "domain":
        parsed = urllib.parse.urlsplit(target if "://" in target else f"https://{target}")
        host = (parsed.hostname or "").lower()
        found_emails: list[str] = []

        # 1. RFC 9116 security.txt
        try:
            st, sec_txt = _http_get_text(f"https://{host}/.well-known/security.txt", timeout=timeout, max_bytes=32_000)
            if st == 200:
                for line in sec_txt.splitlines():
                    if line.lower().startswith("contact:"):
                        val = line.split(":", 1)[1].strip()
                        if val.lower().startswith("mailto:"):
                            em = val[7:].strip()
                            if is_clean_contact_email(em) and em not in found_emails:
                                found_emails.append(em)
        except Exception:
            pass

        # 2. Homepage mailto + visible emails
        try:
            st, body = _http_get_text(f"https://{host}/", timeout=timeout, max_bytes=160_000)
            if 200 <= st < 400:
                for em in MAILTO_RE.findall(body):
                    if is_clean_contact_email(em) and em not in found_emails:
                        found_emails.append(em)
                for em in EMAIL_CLEAN_RE.findall(body):
                    if is_clean_contact_email(em) and em not in found_emails:
                        found_emails.append(em)
        except Exception:
            pass

        if found_emails:
            return ", ".join(found_emails[:2]), found_emails[0]
        return f"https://{host}/contact", ""

    if target_type == "github_repo":
        owner = target.split("/", 1)[0]
        parts: list[str] = []
        direct_email = ""
        try:
            _, raw_user = _http_get_text(f"https://api.github.com/users/{owner}", timeout=timeout, max_bytes=32_000)
            u = json.loads(raw_user)
            if u.get("email") and is_clean_contact_email(str(u["email"])):
                direct_email = str(u["email"]).strip()
                parts.append(direct_email)
            blog = str(u.get("blog") or "").strip()
            if blog:
                if "://" not in blog:
                    blog = f"https://{blog}"
                parts.append(blog)
                if not direct_email:
                    try:
                        _, b_html = _http_get_text(blog, timeout=min(timeout, 4.5), max_bytes=80_000)
                        for em in MAILTO_RE.findall(b_html) + EMAIL_CLEAN_RE.findall(b_html):
                            if is_clean_contact_email(em):
                                direct_email = em
                                parts.insert(0, em)
                                break
                    except Exception:
                        pass
            if u.get("twitter_username"):
                parts.append(f"@{u['twitter_username']}")
        except Exception:
            pass
        parts.append(f"https://github.com/{target}/issues")
        return " | ".join(dict.fromkeys(parts)), direct_email

    return "", ""


def extract_db_candidates(
    db_path: str | Path = DEFAULT_MARKET_DB,
    *,
    limit_total: int = 55,
    probe_domains: bool = True,
    timeout: float = 5.0,
) -> list[CandidateLead]:
    """Extract non-giant B2B SaaS / AI startup candidates across all 11 DB sources."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT s.source_key, e.id, e.title, e.url, e.author_or_vendor, e.meta_json
            FROM raw_entities e
            JOIN sources s ON s.id = e.source_id
            WHERE s.source_key IN ({})
            ORDER BY e.id DESC
            """.format(",".join("?" for _ in ALL_B2B_SOURCES)),
            ALL_B2B_SOURCES,
        ).fetchall()
    finally:
        conn.close()

    candidates: list[CandidateLead] = []
    seen_targets: set[str] = set()
    seen_companies: set[str] = set()
    per_source_count: dict[str, int] = {}

    def _add(c: CandidateLead) -> bool:
        t_key = c.target.lower().rstrip("/")
        c_key = re.sub(r"[^a-z0-9]", "", c.company_name.lower())
        if not t_key or t_key in seen_targets or (c_key and c_key in seen_companies):
            return False
        if is_giant_brand(c.company_name, c.target):
            return False
        if _is_social_or_platform_url(c.target if "://" in c.target else c.raw_url):
            return False
        seen_targets.add(t_key)
        if c_key:
            seen_companies.add(c_key)
        candidates.append(c)
        per_source_count[c.source_origin] = per_source_count.get(c.source_origin, 0) + 1
        return True

    for r in rows:
        if len(candidates) >= limit_total:
            break
        sk = str(r["source_key"])
        if per_source_count.get(sk, 0) >= 8:
            continue
        title = str(r["title"] or "").strip()
        url = str(r["url"] or "").strip()
        vendor = str(r["author_or_vendor"] or "").strip()

        if any(k in title.lower() for k in NOISE_JOB_KEYWORDS):
            continue

        # 1. Hacker News Show HN
        if sk == "hackernews_ask_show":
            if "news.ycombinator.com" in url:
                continue
            if "github.com/" in url:
                parts = url.removeprefix("https://github.com/").removeprefix("http://github.com/").strip("/").split("/")
                if len(parts) >= 2:
                    repo = f"{parts[0]}/{parts[1]}"
                    name = title.removeprefix("Show HN:").split("–")[0].split("-")[0].strip() or parts[1]
                    _add(CandidateLead(name[:40], repo, "github_repo", "Show HN", raw_url=url))
            elif url.startswith("http"):
                name = title.removeprefix("Show HN:").split("–")[0].split("-")[0].strip()
                host = urllib.parse.urlsplit(url).hostname or ""
                if host and "github.io" not in host and "apps.apple.com" not in host:
                    _add(CandidateLead(name[:40] or host, f"https://{host}", "domain", "Show HN", raw_url=url))
            continue

        # 2. GitHub Breakout Repos
        if sk == "github_breakout_repos":
            if "/" in title and not is_giant_brand(title, url):
                owner_repo = title.strip()
                _add(CandidateLead(owner_repo.split("/")[-1], owner_repo, "github_repo", "GitHub Breakout", raw_url=url))
            continue

        # 3. Product Hunt Launches
        if sk == "producthunt_launches":
            if is_giant_brand(title, url):
                continue
            slug = url.rstrip("/").split("/")[-1]
            if not slug or len(slug) < 3 or "-" in slug and len(slug) > 25:
                continue
            if probe_domains:
                guesses = [f"{slug}.com", f"{slug}.ai", f"{slug}.io", f"{slug}.dev"]
                if "-" in slug and slug.count("-") == 1:
                    guesses.insert(0, slug.replace("-", "."))
                live = _probe_live_domain(guesses, timeout=min(timeout, 4.0))
                if live:
                    _add(CandidateLead(title[:40], live, "domain", "Product Hunt", raw_url=url))
            continue

        # 4. npm AI/Automation packages (resolve via official npm registry API)
        if sk == "npm_ai_automation":
            if is_giant_brand(title, url) or not probe_domains:
                continue
            try:
                _, npm_raw = _http_get_text(f"https://registry.npmjs.org/{urllib.parse.quote(title)}", timeout=min(timeout, 5.0), max_bytes=64_000)
                npm_meta = json.loads(npm_raw)
                repo_url = ""
                if isinstance(npm_meta.get("repository"), dict):
                    repo_url = str(npm_meta["repository"].get("url") or "")
                m_gh = re.search(r"github\.com[:/]([^/\s]+/[^/\s.#]+)", repo_url)
                if m_gh:
                    gh_slug = m_gh.group(1).removesuffix(".git")
                    _add(CandidateLead(title[:40], gh_slug, "github_repo", "npm AI", raw_url=url))
                    continue
                hp = str(npm_meta.get("homepage") or "")
                if hp.startswith("http") and "github.com" not in hp and "npmjs.com" not in hp:
                    _add(CandidateLead(title[:40], hp, "domain", "npm AI", raw_url=url))
            except Exception:
                continue
            continue

        # 5. Job Boards (Jobicy, Remotive, RemoteOK, Arbeitnow, WeWorkRemotely)
        if sk in {"jobicy_salary_jobs", "remotive_global_jobs", "remoteok_jobs", "arbeitnow_jobs", "weworkremotely_jobs"}:
            company = vendor
            if not company and ":" in title:
                company = title.split(":", 1)[0].strip()
            if not company or is_giant_brand(company):
                continue
            if probe_domains:
                guesses = _company_domain_guesses(company)
                live = _probe_live_domain(guesses, timeout=min(timeout, 4.0))
                if live:
                    _add(CandidateLead(company[:45], live, "domain", sk, contact_role="VP Engineering / CTO", raw_url=url))
            continue

        # 6. Dev.to articles (resolve author's public website/GitHub via official Dev.to API)
        if sk == "devto_trending_articles":
            if not vendor or not probe_domains:
                continue
            try:
                _, u_raw = _http_get_text(f"https://dev.to/api/users/by_username?url={urllib.parse.quote(vendor)}", timeout=min(timeout, 4.5), max_bytes=32_000)
                u_data = json.loads(u_raw)
                site = str(u_data.get("website_url") or "").strip()
                gh_user = str(u_data.get("github_username") or "").strip()
                if site.startswith("http") and not _is_social_or_platform_url(site) and "github.com" not in site:
                    _add(CandidateLead(vendor[:40], site, "domain", "Dev.to", raw_url=url))
                elif gh_user:
                    # Pick author's most starred repo via GitHub API
                    _, r_raw = _http_get_text(f"https://api.github.com/users/{gh_user}/repos?sort=updated&per_page=3", timeout=min(timeout, 4.5), max_bytes=32_000)
                    repos = json.loads(r_raw)
                    if isinstance(repos, list) and repos:
                        top_repo = repos[0].get("full_name")
                        if top_repo:
                            _add(CandidateLead(gh_user[:40], top_repo, "github_repo", "Dev.to", raw_url=url))
            except Exception:
                continue
            continue

        # 7. Google News B2B SaaS (extract clean startup/company name before " - ")
        if sk == "google_news_b2b_saas":
            if not probe_domains:
                continue
            first_word = re.split(r"\s+(?:raises|launches|announces|secures|closes|sees|unveils)\b", title, maxsplit=1, flags=re.I)[0].strip()
            if 3 <= len(first_word) <= 28 and " " not in first_word and not is_giant_brand(first_word):
                live = _probe_live_domain(_company_domain_guesses(first_word), timeout=min(timeout, 4.0))
                if live:
                    _add(CandidateLead(first_word, live, "domain", "B2B SaaS News", raw_url=url))

    return candidates


def is_hot_lead(pack_summary: dict[str, Any], *, min_risk: int = 25) -> bool:
    """Return True only for leads with high risk score or at least one CRITICAL/HIGH finding."""
    risk = int(pack_summary.get("risk_score", 0))
    sev = pack_summary.get("severity_counts") or {}
    return risk >= min_risk or int(sev.get("CRITICAL", 0)) > 0 or int(sev.get("HIGH", 0)) > 0


def filter_and_rank_hot_leads(packs: list[dict[str, Any]], *, min_risk: int = 25) -> list[dict[str, Any]]:
    """Filter for hot leads and prioritize those with direct verified email contacts."""
    hot = [p for p in packs if is_hot_lead(p, min_risk=min_risk)]
    hot.sort(
        key=lambda p: (
            0 if p.get("direct_email") else 1,
            -int(p.get("risk_score", 0)),
            -(int((p.get("severity_counts") or {}).get("CRITICAL", 0)) + int((p.get("severity_counts") or {}).get("HIGH", 0))),
            -int(p.get("findings_count", 0)),
        )
    )
    return hot


def write_hot_leads_markdown(
    hot_leads: list[dict[str, Any]],
    *,
    total_scanned: int,
    min_risk: int,
    output_path: Path,
) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with_email = sum(1 for p in hot_leads if p.get("direct_email"))
    lines = [
        "# GuardRail Security — HOT B2B LEADS ACTION LIST ($599/mo Growth Plan)",
        "",
        f"- **Generated at:** `{utc_now_iso()}`",
        f"- **Total Audited:** {total_scanned} | **Hot Leads Passing Filter (`risk >= {min_risk}` or `HIGH`/`CRITICAL`):** **{len(hot_leads)}** | **With Direct Email:** **{with_email}**",
        "- **Sender:** `udjinkrab@gmail.com` | **Site:** https://udjinkrab-prog.github.io/",
        "",
        "| # | Company | Source | Target | Risk / Grade | Direct Email / Contact | Top HIGH/CRITICAL Finding |",
        "|---|---|---|---|---|---|---|",
    ]
    for idx, p in enumerate(hot_leads, start=1):
        tf = p.get("top_finding") or {}
        contact = p.get("direct_email") or p.get("recipient_hint") or "-"
        lines.append(
            f"| {idx} | **{p.get('company_name')}** | {p.get('source_origin')} | `{p.get('target')}` "
            f"| **{p.get('risk_score')}/100 ({p.get('grade')})** | `{contact}` | [{tf.get('severity', '-')}] {tf.get('title', '-')} |"
        )

    lines.extend(["", "## Ready-to-Send Hot Outreach Packs", ""])
    for idx, p in enumerate(hot_leads, start=1):
        tf = p.get("top_finding") or {}
        files = p.get("files") or {}
        posture = p.get("compliance_posture") or {}
        lines.extend([
            f"### {idx}. {p.get('company_name')} — Risk {p.get('risk_score')}/100 (Grade {p.get('grade')})",
            f"- **Source:** {p.get('source_origin')} | **Target:** `{p.get('target')}`",
            f"- **Direct Email:** `{p.get('direct_email') or 'N/A (use contact form / GitHub below)'}`",
            f"- **Contact Channel:** `{p.get('recipient_hint', '-')}`",
            f"- **Readiness:** SOC2 `{posture.get('soc2_readiness_pct', '-')}%` | GDPR `{posture.get('gdpr_readiness_pct', '-')}%` | AI/MCP `{posture.get('ai_mcp_safety_pct', '-')}%`",
            f"- **Primary Finding:** **[{tf.get('severity', '-')}] {tf.get('title', '-')}** (`{tf.get('rule_id', '-')}`)",
            f"- **HTML Audit Report:** `{files.get('html', '')}`",
            f"- **Email Draft:** `{files.get('email_draft', '')}`",
            "",
        ])

    output_path.write_text("\n".join(lines), encoding="utf-8")
    return output_path


def run_pipeline(
    *,
    db_path: str | Path = DEFAULT_MARKET_DB,
    outreach_dir: str | Path = DEFAULT_OUTREACH_DIR,
    limit: int = 50,
    min_risk: int = 25,
    delay_sec: float = 0.25,
    timeout: float = 8.0,
) -> dict[str, Any]:
    out_root = Path(outreach_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    candidates = extract_db_candidates(db_path, limit_total=limit, probe_domains=True, timeout=min(timeout, 5.0))
    candidates.sort(key=lambda c: (0 if c.target_type == "domain" else 1))

    all_packs: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    gh_rate_limited = False

    for idx, cand in enumerate(candidates):
        if cand.target_type == "github_repo" and gh_rate_limited:
            continue
        if idx > 0 and delay_sec > 0:
            time.sleep(delay_sec)
        try:
            contact_hint, direct_email = resolve_public_contact(cand.target, cand.target_type, timeout=min(timeout, 6.0))
            pt = ProspectTarget(
                target=cand.target,
                target_type=cand.target_type,
                company_name=cand.company_name,
                contact_role=cand.contact_role,
                recipient_hint=contact_hint or cand.recipient_hint,
                source_origin=cand.source_origin,
            )
            summary = generate_prospect_pack(pt, outreach_dir=out_root, timeout=timeout)
            summary["direct_email"] = direct_email
            all_packs.append(summary)
        except Exception as exc:
            err_str = str(exc)
            if cand.target_type == "github_repo" and "403" in err_str:
                gh_rate_limited = True
            errors.append({"target": cand.target, "company": cand.company_name, "error": err_str})

    hot_leads = filter_and_rank_hot_leads(all_packs, min_risk=min_risk)
    all_packs.sort(key=lambda p: (-int(p.get("risk_score", 0)), -int(p.get("findings_count", 0))))

    manifest = {
        "generated_at": utc_now_iso(),
        "total_requested": len(candidates),
        "succeeded": len(all_packs),
        "failed": len(errors),
        "hot_leads_count": len(hot_leads),
        "packs": all_packs,
        "errors": errors,
    }
    (out_root / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    write_top_prospects_action_list(manifest, out_root / "TOP_PROSPECTS_ACTION_LIST.md")

    hot_json_path = out_root / "hot_leads.json"
    hot_json_path.write_text(
        json.dumps(
            {
                "generated_at": utc_now_iso(),
                "total_scanned": len(all_packs),
                "min_risk": min_risk,
                "hot_leads_count": len(hot_leads),
                "hot_leads": hot_leads,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    hot_md_path = write_hot_leads_markdown(
        hot_leads,
        total_scanned=len(all_packs),
        min_risk=min_risk,
        output_path=out_root / "HOT_LEADS_ACTION_LIST.md",
    )

    return {
        "candidates_discovered": len(candidates),
        "total_scanned": len(all_packs),
        "failed": len(errors),
        "hot_leads_count": len(hot_leads),
        "hot_leads_with_email": sum(1 for p in hot_leads if p.get("direct_email")),
        "hot_leads_md": str(hot_md_path),
        "hot_leads_json": str(hot_json_path),
        "hot_leads": hot_leads,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Autonomous B2B Hot-Lead Audit Pipeline Runner")
    parser.add_argument("--db-path", default=str(DEFAULT_MARKET_DB))
    parser.add_argument("--outreach-dir", default=str(DEFAULT_OUTREACH_DIR))
    parser.add_argument("--limit", type=int, default=55)
    parser.add_argument("--min-risk", type=int, default=25)
    parser.add_argument("--delay", type=float, default=0.25)
    args = parser.parse_args(argv)
    res = run_pipeline(
        db_path=args.db_path,
        outreach_dir=args.outreach_dir,
        limit=args.limit,
        min_risk=args.min_risk,
        delay_sec=args.delay,
    )
    print(json.dumps({k: v for k, v in res.items() if k != "hot_leads"}, ensure_ascii=False, indent=2))
    print("\nTOP HOT LEADS:")
    for idx, p in enumerate(res["hot_leads"][:15], start=1):
        print(
            f"{idx}. {p['company_name']} ({p['source_origin']}) | {p['target']} | "
            f"Risk {p['risk_score']}/100 ({p['grade']}) | email={p.get('direct_email') or '-'} | "
            f"[{p['top_finding']['severity']}] {p['top_finding']['title']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
