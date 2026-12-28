from __future__ import annotations

import argparse
import sys
from pathlib import Path

MVP_DIR = Path(__file__).resolve().parent
PARENT_DIR = MVP_DIR.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))
if not __package__:
    __package__ = "mvp"

from .evidence import to_html, to_json, to_markdown, to_sarif
from .scanner import ScanResult, scan_directory, scan_domain, scan_github_repo

SEVERITY_RANK = {
    "none": 99,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _detect_mode(target: str, explicit_mode: str) -> str:
    if explicit_mode != "auto":
        return explicit_mode
    cleaned = target.strip()
    if cleaned.startswith(("http://", "https://")):
        return "domain"
    p = Path(cleaned)
    if p.exists():
        return "directory"
    if cleaned.count("/") == 1 and not cleaned.startswith(".") and " " not in cleaned:
        return "github"
    if "." in cleaned and "/" not in cleaned:
        return "domain"
    return "directory"


def _render_output(result: ScanResult, fmt: str) -> str:
    norm = fmt.lower()
    if norm == "json":
        return to_json(result)
    if norm == "sarif":
        return to_sarif(result)
    if norm == "html":
        return to_html(result)
    if norm in {"md", "markdown"}:
        return to_markdown(result)
    raise ValueError(f"Unsupported output format: {fmt}")


def _should_fail(result: ScanResult, fail_on: str) -> bool:
    threshold = SEVERITY_RANK.get(fail_on.lower(), 99)
    if threshold >= 99:
        return False
    for f in result.findings:
        if SEVERITY_RANK.get(f.severity.lower(), -1) >= threshold:
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardrail-scan",
        description="GuardRail Security CLI — Secret, PII, MCP/AI-Skill & Domain Compliance Auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a local directory, domain URL, or public GitHub repo.")
    scan_p.add_argument("target", help="Local path, https://domain.com, or owner/repo.")
    scan_p.add_argument("--mode", choices=["auto", "directory", "domain", "github"], default="auto")
    scan_p.add_argument("--format", choices=["json", "sarif", "html", "md"], default="md")
    scan_p.add_argument("--output", "-o", default="", help="Write report to file instead of stdout.")
    scan_p.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Exit with code 2 if findings meet or exceed this severity.",
    )
    scan_p.add_argument("--timeout", type=float, default=10.0)

    args = parser.parse_args(argv)
    if args.command == "scan":
        mode = _detect_mode(args.target, args.mode)
        if mode == "directory":
            result = scan_directory(args.target)
        elif mode == "domain":
            result = scan_domain(args.target, timeout=args.timeout, respect_robots=True)
        elif mode == "github":
            result = scan_github_repo(args.target, timeout=args.timeout)
        else:
            raise ValueError(f"Unsupported mode: {mode}")

        rendered = _render_output(result, args.format)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        else:
            print(rendered)

        if _should_fail(result, args.fail_on):
            return 2
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
