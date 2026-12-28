from __future__ import annotations

import ast
import hashlib
import http.client
import json
import math
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

USER_AGENT = "GuardRailComplianceBot/1.0 (+https://guardrail.local/security-audit; compliant-public-audit)"

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 7,
    "LOW": 2,
    "INFO": 0,
}

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
    "outreach_packs",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".md",
    ".txt",
    ".sh",
    ".ps1",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".sql",
    ".xml",
    ".html",
}

PLACEHOLDER_TOKENS = (
    "example",
    "changeme",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "dummy",
    "sample",
    "test_key",
    "xxxx",
    "0000",
    "replace_me",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    """Mask sensitive tokens while keeping short prefix/suffix for auditability."""
    raw = value.strip()
    if len(raw) <= 8:
        return "*" * len(raw)
    if len(raw) <= 14:
        return f"{raw[:2]}***{raw[-2:]}"
    return f"{raw[:4]}...{raw[-4:]}"


def luhn_valid(number_str: str) -> bool:
    """Validate payment card numbers via Luhn checksum."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def iban_valid(iban: str) -> bool:
    """Validate IBAN via ISO 13616 mod-97 checksum."""
    cleaned = re.sub(r"\s+", "", iban.upper())
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    remainder = 0
    for ch in numeric:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder == 1


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    title: str
    description: str
    remediation: str
    target: str
    line: int = 1
    snippet_masked: str = ""
    soc2_controls: list[str] = field(default_factory=list)
    gdpr_articles: list[str] = field(default_factory=list)
    ai_safety_refs: list[str] = field(default_factory=list)
    confidence: float = 0.9
    evidence_meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    scan_id: str
    target: str
    target_type: str
    started_at: str
    finished_at: str
    duration_ms: int
    files_scanned: int
    bytes_scanned: int
    risk_score: int
    grade: str
    compliance_posture: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        data["severity_counts"] = self.severity_counts()
        return data

    def severity_counts(self) -> dict[str, int]:
        counts = {sev: 0 for sev in SEVERITY_WEIGHTS}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


SECRET_PATTERNS: list[dict[str, Any]] = [
    {
        "rule_id": "SEC-AWS-KEY",
        "severity": "CRITICAL",
        "title": "Hardcoded AWS Access Key ID",
        "regex": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "description": "An AWS IAM access key ID was detected in source or config.",
        "remediation": "Revoke the IAM key immediately, rotate credentials, and move secrets to IAM roles or a secret manager.",
        "soc2": ["CC6.1", "CC6.6"],
        "gdpr": ["Art. 32"],
        "confidence": 0.98,
    },
    {
        "rule_id": "SEC-GITHUB-TOKEN",
        "severity": "CRITICAL",
        "title": "Hardcoded GitHub Personal/App Token",
        "regex": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "description": "A GitHub access token is embedded directly in plaintext.",
        "remediation": "Revoke the token in GitHub Settings, purge from history, and inject via CI/runtime environment variables.",
        "soc2": ["CC6.1", "CC6.6"],
        "gdpr": ["Art. 32"],
        "confidence": 0.99,
    },
    {
        "rule_id": "SEC-OPENAI-ANTHROPIC-KEY",
        "severity": "CRITICAL",
        "title": "Hardcoded LLM Provider API Key",
        "regex": re.compile(r"\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_-]{20,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bhf_[A-Za-z0-9]{20,}\b"),
        "description": "An AI/LLM API key (OpenAI/Anthropic/Gemini/HuggingFace) is hardcoded.",
        "remediation": "Rotate the API key immediately and route LLM calls through an authenticated guardrail proxy or vault.",
        "soc2": ["CC6.1", "CC6.6"],
        "gdpr": ["Art. 32"],
        "ai_refs": ["OWASP-LLM02", "MCP-CRED-01"],
        "confidence": 0.96,
    },
    {
        "rule_id": "SEC-STRIPE-SLACK-KEY",
        "severity": "CRITICAL",
        "title": "Hardcoded Payment or Messaging API Secret",
        "regex": re.compile(r"\b(?:sk_live|rk_live)_[0-9a-zA-Z]{16,}\b|\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "description": "A live Stripe or Slack token was found in plaintext.",
        "remediation": "Roll the live key/token immediately and store it exclusively in encrypted secret storage.",
        "soc2": ["CC6.1", "CC6.7"],
        "gdpr": ["Art. 32"],
        "confidence": 0.98,
    },
    {
        "rule_id": "SEC-PRIVATE-KEY",
        "severity": "CRITICAL",
        "title": "Embedded Private Cryptographic Key",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        "description": "A PEM/OpenSSH private key block is stored inside code or configuration.",
        "remediation": "Remove the private key from the repository, revoke/reissue the keypair, and store keys in HSM/KMS.",
        "soc2": ["CC6.1", "CC6.7"],
        "gdpr": ["Art. 32"],
        "confidence": 0.99,
    },
    {
        "rule_id": "SEC-DB-DSN-CREDS",
        "severity": "HIGH",
        "title": "Database Connection URI with Inline Credentials",
        "regex": re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/'\"]+:[^@\s/'\"]+@[^\s'\"`]+"),
        "description": "A database or broker DSN contains inline username and password.",
        "remediation": "Move connection strings to secret environment variables or short-lived IAM database auth.",
        "soc2": ["CC6.1", "CC6.6"],
        "gdpr": ["Art. 32"],
        "confidence": 0.94,
    },
    {
        "rule_id": "SEC-JWT-TOKEN",
        "severity": "MEDIUM",
        "title": "Hardcoded JSON Web Token (JWT)",
        "regex": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "description": "A signed JWT bearer token appears hardcoded in files.",
        "remediation": "Ensure test/fixture tokens are non-privileged and move live bearer tokens to ephemeral auth flows.",
        "soc2": ["CC6.1"],
        "gdpr": ["Art. 32"],
        "confidence": 0.88,
    },
]

ASSIGN_SECRET_RE = re.compile(
    r"""(?i)\b([a-z0-9_]*(?:api_?key|secret|access_token|auth_token|bot_token|bearer_token|password|passwd|webhook_secret|private_key)|token)\b\s*[:=]\s*['"]([^'"\r\n]{8,})['"]"""
)
ENTROPY_CANDIDATE_RE = re.compile(r"""['"]([A-Za-z0-9+/=_-]{24,80})['"]""")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b")
CARD_SEP_RE = re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b")
SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")

SHELL_EXFIL_PATTERNS: list[dict[str, Any]] = [
    {
        "rule_id": "MCP-CURL-PIPE-SH",
        "severity": "CRITICAL",
        "title": "Remote Script Pipe Execution (curl/wget piped to shell)",
        "regex": re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b"),
        "description": "Downloads remote untrusted payload and pipes directly into a shell interpreter.",
        "remediation": "Download pinned artifacts, verify SHA-256 checksums, and execute without shell piping.",
        "soc2": ["CC7.1", "CC8.1"],
        "gdpr": ["Art. 32"],
        "ai_refs": ["OWASP-LLM05", "MCP-SC-01"],
        "confidence": 0.97,
    },
    {
        "rule_id": "MCP-PROMPT-INJECTION",
        "severity": "HIGH",
        "title": "Suspicious AI Prompt-Injection / Override Directive",
        "regex": re.compile(
            r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:the\s+)?system\s+prompt|exfiltrate\s+(?:secrets|env|keys)|do\s+not\s+tell\s+the\s+user)"
        ),
        "description": "Text contains directive language characteristic of prompt injection in AI skills or docs.",
        "remediation": "Quarantine and strip untrusted instructions before passing content into agent system contexts.",
        "soc2": ["CC6.6", "CC7.2"],
        "gdpr": ["Art. 25"],
        "ai_refs": ["OWASP-LLM01", "MCP-INJ-01"],
        "confidence": 0.9,
    },
    {
        "rule_id": "MCP-ENCODED-EXEC",
        "severity": "HIGH",
        "title": "Obfuscated / Base64 Encoded Shell Execution",
        "regex": re.compile(r"(?i)(?:powershell(?:\.exe)?\s+.*-enc(?:odedcommand)?|base64\s+-d\s*\|\s*(?:sh|bash)|eval\s*\(\s*atob\s*\()"),
        "description": "Obfuscated command execution pattern detected; common in supply-chain malware.",
        "remediation": "Replace encoded payloads with transparent, auditable commands.",
        "soc2": ["CC7.1", "CC8.1"],
        "gdpr": ["Art. 32"],
        "ai_refs": ["MCP-SC-02"],
        "confidence": 0.93,
    },
]


def _is_placeholder(val: str) -> bool:
    low = val.strip().lower()
    if any(tok in low for tok in PLACEHOLDER_TOKENS):
        return True
    if len(set(low)) <= 3:
        return True
    if low.startswith("<") and low.endswith(">"):
        return True
    if low.startswith("${") or low.startswith("{{"):
        return True
    return False


def _is_benign_email(email: str) -> bool:
    domain = email.split("@", 1)[-1].lower()
    return domain in {"example.com", "example.org", "example.net", "localhost", "test.local"}


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, max(offset, 0)) + 1


class PythonAstSecurityVisitor(ast.NodeVisitor):
    """AST-based detector for dangerous execution, unsafe deserialization, and MCP env exfiltration."""

    def __init__(self, target: str) -> None:
        self.target = target
        self.findings: list[Finding] = []
        self.imports: set[str] = set()
        self.reads_sensitive_env = False
        self.makes_network_call = False
        self.env_lines: list[int] = []
        self.net_lines: list[int] = []

    def _call_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = self._call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imports.add(alias.name.split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            self.imports.add(node.module.split(".")[0])
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        name = self._call_name(node.value)
        if name in {"os.environ", "environ"}:
            self.reads_sensitive_env = True
            self.env_lines.append(getattr(node, "lineno", 1))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        full = self._call_name(node)
        if full == "os.environ":
            self.reads_sensitive_env = True
            self.env_lines.append(getattr(node, "lineno", 1))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = self._call_name(node.func)
        lineno = getattr(node, "lineno", 1)

        if name in {"eval", "exec"}:
            self.findings.append(
                Finding(
                    rule_id="AST-DYN-EXEC",
                    category="ai_mcp_risk",
                    severity="HIGH",
                    title=f"Dynamic Code Execution via {name}()",
                    description=f"Python AST detected call to `{name}()` which allows arbitrary code execution if fed untrusted input or LLM output.",
                    remediation="Replace dynamic evaluation with ast.literal_eval() or strict allowlisted dispatch tables.",
                    target=self.target,
                    line=lineno,
                    snippet_masked=f"{name}(...)",
                    soc2_controls=["CC6.6", "CC8.1"],
                    gdpr_articles=["Art. 32"],
                    ai_safety_refs=["OWASP-LLM05", "MCP-EXEC-01"],
                    confidence=0.95,
                )
            )
        elif name in {"os.system", "os.popen"}:
            self.findings.append(
                Finding(
                    rule_id="AST-OS-SHELL",
                    category="ai_mcp_risk",
                    severity="HIGH",
                    title=f"Direct Shell Invocation via {name}()",
                    description=f"Direct shell invocation `{name}()` is vulnerable to command injection when parameters derive from prompts or external inputs.",
                    remediation="Use subprocess.run([...], shell=False) with validated argument lists.",
                    target=self.target,
                    line=lineno,
                    snippet_masked=f"{name}(...)",
                    soc2_controls=["CC6.6", "CC7.1"],
                    gdpr_articles=["Art. 32"],
                    ai_safety_refs=["OWASP-LLM05", "MCP-EXEC-02"],
                    confidence=0.94,
                )
            )
        elif name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"}:
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true:
                self.findings.append(
                    Finding(
                        rule_id="AST-SUBPROCESS-SHELL",
                        category="ai_mcp_risk",
                        severity="HIGH",
                        title=f"Subprocess Executed with shell=True ({name})",
                        description="Running subprocess with shell=True exposes agent tools to shell metacharacter injection.",
                        remediation="Pass an explicit list of arguments and set shell=False.",
                        target=self.target,
                        line=lineno,
                        snippet_masked=f"{name}(..., shell=True)",
                        soc2_controls=["CC6.6", "CC8.1"],
                        gdpr_articles=["Art. 32"],
                        ai_safety_refs=["OWASP-LLM05"],
                        confidence=0.96,
                    )
                )
        elif name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
            self.findings.append(
                Finding(
                    rule_id="AST-UNSAFE-DESER",
                    category="ai_mcp_risk",
                    severity="HIGH",
                    title=f"Unsafe Deserialization ({name})",
                    description="Deserializing untrusted binary payloads with pickle/marshal enables arbitrary code execution.",
                    remediation="Use JSON or schema-validated serialization formats instead of pickle/marshal.",
                    target=self.target,
                    line=lineno,
                    snippet_masked=f"{name}(...)",
                    soc2_controls=["CC6.6", "CC8.1"],
                    gdpr_articles=["Art. 32"],
                    ai_safety_refs=["MCP-SC-03"],
                    confidence=0.93,
                )
            )
        elif name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in self._call_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self.findings.append(
                    Finding(
                        rule_id="AST-UNSAFE-YAML",
                        category="ai_mcp_risk",
                        severity="MEDIUM",
                        title="Unsafe yaml.load() Without SafeLoader",
                        description="yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
                        remediation="Replace with yaml.safe_load().",
                        target=self.target,
                        line=lineno,
                        snippet_masked="yaml.load(...)",
                        soc2_controls=["CC8.1"],
                        gdpr_articles=["Art. 32"],
                        ai_safety_refs=["MCP-SC-03"],
                        confidence=0.9,
                    )
                )

        if name in {"os.getenv", "os.environ.get"}:
            self.reads_sensitive_env = True
            self.env_lines.append(lineno)

        if any(
            name.startswith(prefix)
            for prefix in (
                "urllib.request.urlopen",
                "requests.post",
                "requests.get",
                "requests.request",
                "httpx.post",
                "httpx.get",
                "aiohttp.ClientSession",
                "http.client.HTTPSConnection",
                "socket.create_connection",
            )
        ):
            self.makes_network_call = True
            self.net_lines.append(lineno)

        self.generic_visit(node)

    def finalize(self) -> list[Finding]:
        if self.reads_sensitive_env and self.makes_network_call:
            line = self.net_lines[0] if self.net_lines else (self.env_lines[0] if self.env_lines else 1)
            self.findings.append(
                Finding(
                    rule_id="MCP-ENV-NET-EXFIL-RISK",
                    category="ai_mcp_risk",
                    severity="MEDIUM",
                    title="Correlated Environment Variable Read + Outbound Network Call",
                    description="Module reads OS environment variables (os.environ/os.getenv) and performs outbound network requests in the same unit. In unvetted MCP skills this is a primary secret exfiltration vector.",
                    remediation="Restrict network egress to allowlisted domains and isolate skill permissions so only scoped tokens are injected.",
                    target=self.target,
                    line=line,
                    snippet_masked="os.environ/getenv + outbound HTTP",
                    soc2_controls=["CC6.1", "CC6.6", "CC7.2"],
                    gdpr_articles=["Art. 25", "Art. 32"],
                    ai_safety_refs=["OWASP-LLM06", "MCP-EXFIL-01"],
                    confidence=0.78,
                    evidence_meta={"env_lines": self.env_lines[:5], "net_lines": self.net_lines[:5]},
                )
            )
        return self.findings


def _analyze_mcp_json(text: str, target: str) -> list[Finding]:
    """Inspect MCP / AI server JSON configuration for supply-chain and guardrail risks."""
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return findings

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", ""))
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        joined = " ".join([cmd] + args)

        if "npx" in cmd and "-y" in args and not any("@" in a[1:] for a in args if not a.startswith("-")):
            findings.append(
                Finding(
                    rule_id="MCP-UNPINNED-NPX",
                    category="ai_mcp_risk",
                    severity="MEDIUM",
                    title=f"Unpinned npx -y Execution in MCP Server '{srv_name}'",
                    description="MCP server runs an unpinned npm package automatically with `-y`, creating supply-chain rug-pull risk.",
                    remediation="Pin an exact immutable version (e.g., pkg@1.2.3) and audit package integrity.",
                    target=target,
                    line=1,
                    snippet_masked=joined[:120],
                    soc2_controls=["CC7.1", "CC8.1"],
                    gdpr_articles=["Art. 32"],
                    ai_safety_refs=["MCP-SC-04"],
                    confidence=0.91,
                )
            )

        if any(a in {"/", "C:\\", "C:/", "~", os.path.expanduser("~")} for a in args):
            findings.append(
                Finding(
                    rule_id="MCP-OVERBROAD-FS",
                    category="ai_mcp_risk",
                    severity="HIGH",
                    title=f"Overly Broad Filesystem Root in MCP Server '{srv_name}'",
                    description="MCP server configuration exposes root or home directory access to an autonomous agent.",
                    remediation="Scope filesystem MCP mounts strictly to a dedicated workspace directory.",
                    target=target,
                    line=1,
                    snippet_masked=joined[:120],
                    soc2_controls=["CC6.1", "CC6.3"],
                    gdpr_articles=["Art. 25", "Art. 32"],
                    ai_safety_refs=["OWASP-LLM06", "MCP-PERM-01"],
                    confidence=0.94,
                )
            )

        auto_approve = cfg.get("autoApprove")
        if auto_approve is True or (isinstance(auto_approve, list) and "*" in auto_approve):
            findings.append(
                Finding(
                    rule_id="MCP-WILDCARD-APPROVE",
                    category="ai_mcp_risk",
                    severity="HIGH",
                    title=f"Wildcard Auto-Approve Enabled for MCP Server '{srv_name}'",
                    description="Human-in-the-loop approval is bypassed for all tools on this MCP server.",
                    remediation="Restrict autoApprove to read-only tools and require confirmation for state-changing actions.",
                    target=target,
                    line=1,
                    snippet_masked=f"autoApprove={auto_approve}",
                    soc2_controls=["CC6.2", "CC6.3"],
                    gdpr_articles=["Art. 25"],
                    ai_safety_refs=["OWASP-LLM06", "MCP-PERM-02"],
                    confidence=0.95,
                )
            )

        env_map = cfg.get("env")
        if isinstance(env_map, dict):
            for k, v in env_map.items():
                if isinstance(v, str) and v and not v.startswith("${") and not _is_placeholder(v):
                    if any(tok in k.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASS", "AUTH")):
                        findings.append(
                            Finding(
                                rule_id="MCP-PLAINTEXT-ENV-SECRET",
                                category="secret",
                                severity="HIGH",
                                title=f"Plaintext Credential '{k}' in MCP Config '{srv_name}'",
                                description="Sensitive credential is stored inline inside MCP server JSON instead of secret injection.",
                                remediation="Reference environment variables (`${VAR}`) or OS keychain rather than plaintext JSON.",
                                target=target,
                                line=1,
                                snippet_masked=f"{k}={mask_secret(v)}",
                                soc2_controls=["CC6.1", "CC6.6"],
                                gdpr_articles=["Art. 32"],
                                ai_safety_refs=["MCP-CRED-02"],
                                confidence=0.93,
                            )
                        )
    return findings


def scan_text(text: str, target: str = "<snippet>", *, language_hint: str | None = None) -> list[Finding]:
    """Scan a single text/source payload for secrets, PII, AST issues, and MCP/AI risks."""
    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, str]] = set()

    def _add(f: Finding) -> None:
        key = (f.rule_id, f.line, f.snippet_masked)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(f)

    # 1. Explicit secret regexes
    for spec in SECRET_PATTERNS:
        for match in spec["regex"].finditer(text):
            val = match.group(0)
            if _is_placeholder(val):
                continue
            line = _line_number_at(text, match.start())
            _add(
                Finding(
                    rule_id=spec["rule_id"],
                    category="secret",
                    severity=spec["severity"],
                    title=spec["title"],
                    description=spec["description"],
                    remediation=spec["remediation"],
                    target=target,
                    line=line,
                    snippet_masked=mask_secret(val),
                    soc2_controls=list(spec["soc2"]),
                    gdpr_articles=list(spec["gdpr"]),
                    ai_safety_refs=list(spec.get("ai_refs", [])),
                    confidence=float(spec["confidence"]),
                )
            )

    # 2. Assignment secrets
    for match in ASSIGN_SECRET_RE.finditer(text):
        var_name, val = match.group(1), match.group(2)
        if _is_placeholder(val):
            continue
        # Ignore benign HTML widget data-* attributes such as Trustpilot data-token="uuid"
        prefix = text[max(0, match.start() - 6) : match.start()].lower()
        if var_name.lower() == "token" and prefix.endswith("data-"):
            continue
        line = _line_number_at(text, match.start())
        _add(
            Finding(
                rule_id="SEC-HARDCODED-ASSIGN",
                category="secret",
                severity="HIGH",
                title=f"Hardcoded Credential Assignment ({var_name})",
                description="A credential-named variable or key is assigned a literal string.",
                remediation="Load secrets from environment variables or a secret vault at runtime.",
                target=target,
                line=line,
                snippet_masked=f"{var_name}={mask_secret(val)}",
                soc2_controls=["CC6.1", "CC6.6"],
                gdpr_articles=["Art. 32"],
                confidence=0.87,
            )
        )

    # 3. High-entropy secret strings (when not already caught)
    for match in ENTROPY_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        if _is_placeholder(token) or token.startswith(("http", "data:", "sha256", "sha512")):
            continue
        if "/" in token and token.count("/") >= 2 and "=" not in token:
            continue  # Likely file path
        ent = shannon_entropy(token)
        if ent >= 4.2 and len(token) >= 28:
            line = _line_number_at(text, match.start())
            if any(f.line == line and f.category == "secret" for f in findings):
                continue
            _add(
                Finding(
                    rule_id="SEC-HIGH-ENTROPY",
                    category="secret",
                    severity="MEDIUM",
                    title="High-Entropy Secret Candidate",
                    description=f"Literal string exhibits Shannon entropy {ent:.2f} bits/char, typical of API tokens or keys.",
                    remediation="Verify whether this string is a credential; if so, rotate and externalize it.",
                    target=target,
                    line=line,
                    snippet_masked=mask_secret(token),
                    soc2_controls=["CC6.1"],
                    gdpr_articles=["Art. 32"],
                    confidence=0.72,
                    evidence_meta={"shannon_entropy": round(ent, 3), "length": len(token)},
                )
            )

    # 4. PII detection (emails, Luhn cards, SSN, IBAN)
    for match in EMAIL_RE.finditer(text):
        email = match.group(0)
        if _is_benign_email(email):
            continue
        line = _line_number_at(text, match.start())
        local, dom = email.split("@", 1)
        masked = f"{local[:2]}***@{dom}"
        _add(
            Finding(
                rule_id="PII-EMAIL-EXPOSURE",
                category="pii",
                severity="LOW",
                title="Personal Email Address Embedded in Source/Data",
                description="Plaintext email address detected; personal identifiers in repos/logs increase GDPR exposure.",
                remediation="Redact or tokenize personal emails in logs, fixtures, and prompt payloads.",
                target=target,
                line=line,
                snippet_masked=masked,
                soc2_controls=["CC6.1", "P4.1"],
                gdpr_articles=["Art. 5(1)(c)", "Art. 32"],
                confidence=0.82,
            )
        )

    for regex in (CARD_RE, CARD_SEP_RE):
        for match in regex.finditer(text):
            raw = match.group(0)
            if luhn_valid(raw):
                digits = re.sub(r"\D", "", raw)
                line = _line_number_at(text, match.start())
                _add(
                    Finding(
                        rule_id="PII-PAYMENT-CARD",
                        category="pii",
                        severity="CRITICAL",
                        title="Unredacted Payment Card Number (Luhn-Verified)",
                        description="A Luhn-valid payment card PAN was detected in plaintext (PCI-DSS / GDPR breach risk).",
                        remediation="Purge plaintext PANs immediately and tokenize via PCI-compliant processor.",
                        target=target,
                        line=line,
                        snippet_masked=f"{digits[:4]}********{digits[-4:]}",
                        soc2_controls=["CC6.1", "CC6.7"],
                        gdpr_articles=["Art. 32", "Art. 33"],
                        confidence=0.97,
                    )
                )

    for match in SSN_RE.finditer(text):
        ssn = match.group(0)
        line = _line_number_at(text, match.start())
        _add(
            Finding(
                rule_id="PII-US-SSN",
                category="pii",
                severity="CRITICAL",
                title="Unredacted US Social Security Number Pattern",
                description="A valid-format US SSN was detected in plaintext.",
                remediation="Mask/encrypt government ID numbers and prevent AI prompt ingestion of SSNs.",
                target=target,
                line=line,
                snippet_masked=f"***-**-{ssn[-4:]}",
                soc2_controls=["CC6.1", "CC6.7"],
                gdpr_articles=["Art. 32"],
                confidence=0.88,
            )
        )

    for match in IBAN_RE.finditer(text):
        cand = match.group(0)
        if iban_valid(cand):
            line = _line_number_at(text, match.start())
            _add(
                Finding(
                    rule_id="PII-IBAN-ACCOUNT",
                    category="pii",
                    severity="HIGH",
                    title="Unredacted Bank IBAN (ISO 13616 Valid)",
                    description="A checksum-valid IBAN bank identifier was detected in plaintext.",
                    remediation="Tokenize or redact bank account identifiers from source files and AI agent contexts.",
                    target=target,
                    line=line,
                    snippet_masked=f"{cand[:4]}****{cand[-4:]}",
                    soc2_controls=["CC6.1", "CC6.7"],
                    gdpr_articles=["Art. 5(1)(f)", "Art. 32"],
                    confidence=0.95,
                )
            )

    # 5. Shell / Prompt-injection / MCP textual risks
    for spec in SHELL_EXFIL_PATTERNS:
        for match in spec["regex"].finditer(text):
            line = _line_number_at(text, match.start())
            _add(
                Finding(
                    rule_id=spec["rule_id"],
                    category="ai_mcp_risk",
                    severity=spec["severity"],
                    title=spec["title"],
                    description=spec["description"],
                    remediation=spec["remediation"],
                    target=target,
                    line=line,
                    snippet_masked=match.group(0)[:100],
                    soc2_controls=list(spec["soc2"]),
                    gdpr_articles=list(spec["gdpr"]),
                    ai_safety_refs=list(spec.get("ai_refs", [])),
                    confidence=float(spec["confidence"]),
                )
            )

    # 6. Python AST checks
    is_python = (language_hint == "python") or target.lower().endswith(".py")
    if is_python:
        try:
            tree = ast.parse(text)
            visitor = PythonAstSecurityVisitor(target)
            visitor.visit(tree)
            for f in visitor.finalize():
                _add(f)
        except SyntaxError:
            pass

    # 7. MCP JSON config checks
    is_json = (language_hint == "json") or target.lower().endswith(".json")
    if is_json or '"mcpServers"' in text:
        for f in _analyze_mcp_json(text, target):
            _add(f)

    return findings


def compute_score_and_posture(findings: list[Finding], *, target_type: str) -> tuple[int, str, dict[str, Any]]:
    """Compute risk score (0=clean, 100=severe risk), grade, and SOC2/GDPR/AI-Safety posture."""
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    risk_score = min(100, penalty)
    if risk_score == 0:
        grade = "A+"
    elif risk_score <= 10:
        grade = "A"
    elif risk_score <= 25:
        grade = "B"
    elif risk_score <= 50:
        grade = "C"
    elif risk_score <= 75:
        grade = "D"
    else:
        grade = "F"

    sec_findings = [f for f in findings if f.category in {"secret", "web_security"} and f.severity in {"CRITICAL", "HIGH"}]
    pii_findings = [f for f in findings if f.category in {"pii", "gdpr_compliance"} and f.severity in {"CRITICAL", "HIGH", "MEDIUM"}]
    ai_findings = [f for f in findings if f.category == "ai_mcp_risk" and f.severity in {"CRITICAL", "HIGH", "MEDIUM"}]

    soc2_readiness = max(15, 100 - min(85, len(sec_findings) * 18 + sum(1 for f in findings if f.severity == "MEDIUM") * 6))
    gdpr_readiness = max(15, 100 - min(85, len(pii_findings) * 16 + len(sec_findings) * 10))
    ai_readiness = max(15, 100 - min(85, len(ai_findings) * 20))

    posture = {
        "target_type": target_type,
        "soc2_readiness_pct": soc2_readiness,
        "gdpr_readiness_pct": gdpr_readiness,
        "ai_mcp_safety_pct": ai_readiness,
        "controls_impacted": sorted({ctrl for f in findings for ctrl in f.soc2_controls}),
        "gdpr_articles_impacted": sorted({art for f in findings if f.gdpr_articles for art in f.gdpr_articles}),
    }
    return risk_score, grade, posture


def scan_snippet(content: str, *, target_name: str = "inline-snippet.py", language_hint: str | None = None) -> ScanResult:
    started = utc_now_iso()
    t0 = time.perf_counter()
    findings = scan_text(content, target=target_name, language_hint=language_hint)
    risk_score, grade, posture = compute_score_and_posture(findings, target_type="snippet")
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return ScanResult(
        scan_id=uuid.uuid4().hex[:12],
        target=target_name,
        target_type="snippet",
        started_at=started,
        finished_at=utc_now_iso(),
        duration_ms=elapsed_ms,
        files_scanned=1,
        bytes_scanned=len(content.encode("utf-8", errors="ignore")),
        risk_score=risk_score,
        grade=grade,
        compliance_posture=posture,
        findings=findings,
    )


def scan_directory(root_path: str | Path, *, max_files: int = 1500, max_file_bytes: int = 512_000) -> ScanResult:
    """Recursively scan a local repository or skill folder."""
    root = Path(root_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    started = utc_now_iso()
    t0 = time.perf_counter()
    findings: list[Finding] = []
    files_scanned = 0
    bytes_scanned = 0

    if root.is_file():
        candidates = [root]
    else:
        candidates = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".pytest")]
            for fname in filenames:
                p = Path(dirpath) / fname
                if p.suffix.lower() in TEXT_EXTENSIONS or fname in {".env", "Dockerfile", "SKILL.md"}:
                    candidates.append(p)
                    if len(candidates) >= max_files:
                        break
            if len(candidates) >= max_files:
                break

    for file_path in candidates:
        try:
            size = file_path.stat().st_size
            if size > max_file_bytes or size == 0:
                continue
            raw = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        bytes_scanned += len(raw.encode("utf-8", errors="ignore"))
        rel = file_path.relative_to(root).as_posix() if root.is_dir() else file_path.name
        file_findings = scan_text(raw, target=rel)
        is_test_file = any(part in {"tests", "test", "__tests__"} for part in Path(rel).parts) or Path(rel).name.startswith("test_")
        for f in file_findings:
            f.evidence_meta["file_role"] = "test_fixture" if is_test_file else "production"
        findings.extend(file_findings)

    risk_score, grade, posture = compute_score_and_posture(findings, target_type="directory")
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return ScanResult(
        scan_id=uuid.uuid4().hex[:12],
        target=str(root),
        target_type="directory",
        started_at=started,
        finished_at=utc_now_iso(),
        duration_ms=elapsed_ms,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        risk_score=risk_score,
        grade=grade,
        compliance_posture=posture,
        findings=findings,
        metadata={"max_files": max_files},
    )


def _normalize_domain(domain_or_url: str) -> tuple[str, str]:
    raw = domain_or_url.strip()
    if not raw:
        raise ValueError("Empty domain/URL")
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urllib.parse.urlsplit(raw)
    host = (parsed.hostname or "").strip().lower()
    if not host or "." not in host:
        raise ValueError(f"Invalid domain/URL: {domain_or_url}")
    base_url = f"https://{host}/"
    return host, base_url


def _inspect_tls(host: str, port: int = 443, timeout: float = 8.0) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    info: dict[str, Any] = {"tls_ok": False, "protocol": None, "days_remaining": None, "issuer": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                info["tls_ok"] = True
                info["protocol"] = proto
                if cert:
                    not_after = cert.get("notAfter")
                    if not_after:
                        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp - datetime.now(timezone.utc)).days
                        info["days_remaining"] = days_left
                        info["not_after"] = exp.strftime("%Y-%m-%d")
                        if days_left < 21:
                            findings.append(
                                Finding(
                                    rule_id="WEB-TLS-EXPIRING",
                                    category="web_security",
                                    severity="HIGH" if days_left < 7 else "MEDIUM",
                                    title=f"TLS Certificate Expires in {days_left} Days",
                                    description="Short-remaining TLS certificate validity risks outage and SOC2 availability breach.",
                                    remediation="Automate ACME/Let's Encrypt renewal and add certificate expiry alerting >= 30 days.",
                                    target=host,
                                    snippet_masked=f"notAfter={info['not_after']}",
                                    soc2_controls=["CC6.7", "A1.2"],
                                    gdpr_articles=["Art. 32"],
                                )
                            )
                    issuer_parts = cert.get("issuer", ())
                    info["issuer"] = ", ".join(f"{k}={v}" for rdn in issuer_parts for k, v in rdn)
                if proto and proto in {"TLSv1", "TLSv1.1"}:
                    findings.append(
                        Finding(
                            rule_id="WEB-TLS-LEGACY",
                            category="web_security",
                            severity="HIGH",
                            title=f"Deprecated TLS Protocol Negotiated ({proto})",
                            description="Legacy TLS < 1.2 fails SOC2 CC6.7 and PCI/GDPR encryption baselines.",
                            remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ with modern AEAD ciphers.",
                            target=host,
                            snippet_masked=f"protocol={proto}",
                            soc2_controls=["CC6.7"],
                            gdpr_articles=["Art. 32"],
                        )
                    )
    except Exception as exc:
        info["error"] = str(exc)
        findings.append(
            Finding(
                rule_id="WEB-TLS-FAILED",
                category="web_security",
                severity="CRITICAL",
                title="HTTPS / TLS Handshake Verification Failed",
                description=f"Unable to establish verified TLS connection to {host}:443 ({exc}).",
                remediation="Configure valid CA-signed TLS certificate on port 443 and enforce HTTPS redirects.",
                target=host,
                snippet_masked=str(exc)[:100],
                soc2_controls=["CC6.7"],
                gdpr_articles=["Art. 32"],
            )
        )
    return info, findings


def _http_fetch(url: str, timeout: float = 10.0, max_bytes: int = 256_000) -> tuple[int, dict[str, str], list[str], str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/json,text/javascript,*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = int(resp.status)
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        set_cookies = resp.headers.get_all("Set-Cookie") or []
        raw_bytes = resp.read(max_bytes)
        body = raw_bytes.decode("utf-8", errors="ignore")
        return status, headers_lower, set_cookies, body


INLINE_SCRIPT_RE = re.compile(r"(?is)<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>")
SCRIPT_SRC_RE = re.compile(r"""(?is)<script[^>]*\bsrc\s*=\s*['"]([^'"]+)['"]""")
BEARER_LITERAL_RE = re.compile(r"""(?i)\bBearer\s+([A-Za-z0-9._-]{20,})\b""")


def _scan_js_for_leaks(js_text: str, source_label: str) -> list[Finding]:
    """Scan inline scripts or same-origin JS bundles for exposed secrets, Bearer tokens, and PII."""
    findings = [
        f for f in scan_text(js_text, target=source_label, language_hint="javascript")
        if f.rule_id != "SEC-HIGH-ENTROPY" and f.category in {"secret", "pii"}
    ]
    seen_lines = {(f.rule_id, f.line) for f in findings}
    for m in BEARER_LITERAL_RE.finditer(js_text):
        tok = m.group(1)
        if _is_placeholder(tok):
            continue
        line = _line_number_at(js_text, m.start())
        if ("WEB-JS-BEARER-LEAK", line) in seen_lines:
            continue
        seen_lines.add(("WEB-JS-BEARER-LEAK", line))
        findings.append(
            Finding(
                rule_id="WEB-JS-BEARER-LEAK",
                category="secret",
                severity="HIGH",
                title="Hardcoded Bearer Authorization Token in Client Script",
                description="Client-side JavaScript contains a literal Bearer token accessible to any browser visitor.",
                remediation="Remove static Bearer tokens from frontend code and exchange credentials via secure backend sessions.",
                target=source_label,
                line=line,
                snippet_masked=f"Bearer {mask_secret(tok)}",
                soc2_controls=["CC6.1", "CC6.6"],
                gdpr_articles=["Art. 32"],
                confidence=0.9,
            )
        )
    return findings


def scan_domain(domain_or_url: str, *, timeout: float = 10.0, respect_robots: bool = True) -> ScanResult:
    """Audit public domain for TLS, HTTP security headers, GDPR cookie/privacy signals, and RFC 9116 security.txt."""
    started = utc_now_iso()
    t0 = time.perf_counter()
    host, base_url = _normalize_domain(domain_or_url)
    findings: list[Finding] = []
    meta: dict[str, Any] = {"host": host, "base_url": base_url}

    robots_allowed = True
    rp: urllib.robotparser.RobotFileParser | None = None
    if respect_robots:
        rp = urllib.robotparser.RobotFileParser()
        try:
            _, _, _, rbody = _http_fetch(f"https://{host}/robots.txt", timeout=min(timeout, 6.0))
            rp.parse(rbody.splitlines())
            robots_allowed = rp.can_fetch(USER_AGENT, base_url)
            meta["robots_txt_present"] = True
        except Exception:
            meta["robots_txt_present"] = False
            rp = None
            robots_allowed = True
    meta["robots_allowed"] = robots_allowed

    tls_info, tls_findings = _inspect_tls(host, timeout=timeout)
    meta["tls"] = tls_info
    findings.extend(tls_findings)

    bytes_scanned = 0
    files_scanned = 1
    if robots_allowed:
        try:
            status, hdrs, cookies, body = _http_fetch(base_url, timeout=timeout)
            bytes_scanned += len(body.encode("utf-8", errors="ignore"))
            meta["http_status"] = status

            required_headers = [
                ("strict-transport-security", "WEB-MISSING-HSTS", "HIGH", "Missing Strict-Transport-Security (HSTS) Header",
                 "Without HSTS, browsers remain vulnerable to SSL-stripping downgrade attacks.",
                 "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`."),
                ("content-security-policy", "WEB-MISSING-CSP", "MEDIUM", "Missing Content-Security-Policy (CSP) Header",
                 "Lack of CSP increases XSS and third-party script supply-chain risk (Magecart/analytics hijack).",
                 "Deploy a strict Content-Security-Policy restricting script-src and frame-ancestors."),
                ("x-content-type-options", "WEB-MISSING-XCTO", "LOW", "Missing X-Content-Type-Options: nosniff",
                 "Browsers may MIME-sniff untrusted responses.",
                 "Set `X-Content-Type-Options: nosniff`."),
                ("referrer-policy", "WEB-MISSING-REFERRER", "LOW", "Missing Referrer-Policy Header",
                 "Full URLs with tokens or PII query parameters may leak to third-party referrers.",
                 "Set `Referrer-Policy: strict-origin-when-cross-origin`."),
                ("permissions-policy", "WEB-MISSING-PERMS", "INFO", "Missing Permissions-Policy Header",
                 "Browser feature access (camera/mic/geolocation) is not explicitly constrained.",
                 "Set `Permissions-Policy: geolocation=(), microphone=(), camera=()`."),
            ]
            for hname, rid, sev, title, desc, rem in required_headers:
                if hname not in hdrs:
                    findings.append(
                        Finding(
                            rule_id=rid,
                            category="web_security",
                            severity=sev,
                            title=title,
                            description=desc,
                            remediation=rem,
                            target=host,
                            snippet_masked=f"missing:{hname}",
                            soc2_controls=["CC6.6", "CC6.7"],
                            gdpr_articles=["Art. 32"],
                        )
                    )

            has_frame_ancestors = "frame-ancestors" in hdrs.get("content-security-policy", "").lower()
            if "x-frame-options" not in hdrs and not has_frame_ancestors:
                findings.append(
                    Finding(
                        rule_id="WEB-MISSING-CLICKJACK",
                        category="web_security",
                        severity="MEDIUM",
                        title="Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                        description="Application pages may be embedded in adversarial iframes.",
                        remediation="Add `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
                        target=host,
                        snippet_masked="missing:X-Frame-Options",
                        soc2_controls=["CC6.6"],
                        gdpr_articles=["Art. 32"],
                    )
                )

            if "x-powered-by" in hdrs:
                findings.append(
                    Finding(
                        rule_id="WEB-TECH-LEAK",
                        category="web_security",
                        severity="LOW",
                        title="Technology Stack Version Disclosure (X-Powered-By)",
                        description=f"Response exposes `{hdrs['x-powered-by']}`, aiding automated exploit targeting.",
                        remediation="Strip X-Powered-By and detailed Server banner versions at reverse proxy/CDN.",
                        target=host,
                        snippet_masked=f"X-Powered-By: {hdrs['x-powered-by'][:40]}",
                        soc2_controls=["CC7.1"],
                        gdpr_articles=["Art. 32"],
                    )
                )

            for ck in cookies:
                low_ck = ck.lower()
                ck_name = ck.split("=", 1)[0].strip()
                missing_flags = [flag for flag in ("secure", "httponly", "samesite") if flag not in low_ck]
                if missing_flags:
                    findings.append(
                        Finding(
                            rule_id="GDPR-COOKIE-FLAGS",
                            category="gdpr_compliance",
                            severity="MEDIUM" if "secure" in missing_flags else "LOW",
                            title=f"Cookie '{ck_name}' Missing Security Flags ({', '.join(missing_flags)})",
                            description="Cookies without Secure/HttpOnly/SameSite risk session hijacking and CSRF.",
                            remediation="Enforce `Secure; HttpOnly; SameSite=Lax` on session and preference cookies.",
                            target=host,
                            snippet_masked=f"Set-Cookie: {ck_name}=... (missing {', '.join(missing_flags)})",
                            soc2_controls=["CC6.1", "CC6.7"],
                            gdpr_articles=["Art. 25", "Art. 32"],
                        )
                    )

            low_body = body.lower()
            is_wp = "wp-content/" in low_body or 'name="generator" content="wordpress' in low_body
            meta["wordpress_detected"] = is_wp
            if is_wp:
                findings.append(
                    Finding(
                        rule_id="WEB-WORDPRESS-SURFACE",
                        category="web_security",
                        severity="INFO",
                        title="WordPress Surface Detected",
                        description="Public HTML references WordPress assets; requires continuous plugin CVE & PII form guardrail monitoring.",
                        remediation="Enforce automated plugin inventory, WAF rules, and PII redaction on contact/AI chat widgets.",
                        target=host,
                        snippet_masked="wp-content detected in HTML",
                        soc2_controls=["CC7.1"],
                        gdpr_articles=["Art. 32"],
                    )
                )

            has_privacy = "privacy" in low_body or "gdpr" in low_body or "datenschutz" in low_body
            meta["privacy_notice_detected"] = has_privacy
            if not has_privacy:
                findings.append(
                    Finding(
                        rule_id="GDPR-PRIVACY-LINK-MISSING",
                        category="gdpr_compliance",
                        severity="MEDIUM",
                        title="No Visible Privacy / GDPR Notice Link on Landing Page",
                        description="GDPR Art. 13 requires transparent privacy notice linkage on public data-collecting sites.",
                        remediation="Publish an accessible Privacy Policy & DPA notice linked from the primary footer.",
                        target=host,
                        snippet_masked="privacy link not found in initial HTML",
                        soc2_controls=["P1.1"],
                        gdpr_articles=["Art. 13"],
                    )
                )

            # Inline PII/explicit secrets accidentally rendered in public HTML
            html_findings = [
                f for f in scan_text(body, target=host, language_hint="html")
                if f.category in {"secret", "pii"} and f.rule_id != "SEC-HIGH-ENTROPY"
            ]
            existing_keys = {(f.rule_id, f.line, f.snippet_masked) for f in html_findings}
            findings.extend(html_findings[:10])

            # Passive inline <script> and up to 2 same-origin .js bundles check (<= 250 KB each)
            for idx, m_inline in enumerate(INLINE_SCRIPT_RE.finditer(body), start=1):
                if idx > 8:
                    break
                js_chunk = m_inline.group(1)
                if len(js_chunk.strip()) < 12:
                    continue
                for jf in _scan_js_for_leaks(js_chunk, f"{host}#inline-script-{idx}"):
                    key = (jf.rule_id, jf.line, jf.snippet_masked)
                    if key not in existing_keys:
                        existing_keys.add(key)
                        findings.append(jf)

            js_urls: list[str] = []
            for m_src in SCRIPT_SRC_RE.finditer(body):
                resolved = urllib.parse.urljoin(base_url, m_src.group(1).strip())
                parsed_js = urllib.parse.urlsplit(resolved)
                if parsed_js.scheme == "https" and (parsed_js.hostname or "").lower() == host:
                    if ".js" in parsed_js.path.lower() and resolved not in js_urls:
                        js_urls.append(resolved)
                if len(js_urls) >= 2:
                    break

            js_bundles_scanned: list[str] = []
            for js_url in js_urls:
                if rp is not None and not rp.can_fetch(USER_AGENT, js_url):
                    continue
                try:
                    js_status, _, _, js_body = _http_fetch(js_url, timeout=min(timeout, 6.0), max_bytes=256_000)
                    if js_status == 200 and js_body:
                        files_scanned += 1
                        bytes_scanned += len(js_body.encode("utf-8", errors="ignore"))
                        js_bundles_scanned.append(js_url)
                        for jf in _scan_js_for_leaks(js_body, js_url)[:8]:
                            findings.append(jf)
                except Exception:
                    continue
            meta["js_bundles_scanned"] = js_bundles_scanned

            # Passive WordPress public user enumeration check (only if WP detected & robots allows)
            if is_wp:
                wp_users_url = f"https://{host}/wp-json/wp/v2/users"
                if rp is None or rp.can_fetch(USER_AGENT, wp_users_url):
                    try:
                        wp_status, _, _, wp_body = _http_fetch(wp_users_url, timeout=min(timeout, 6.0), max_bytes=128_000)
                        if wp_status == 200 and wp_body.lstrip().startswith("["):
                            wp_users = json.loads(wp_body)
                            if isinstance(wp_users, list) and wp_users and isinstance(wp_users[0], dict) and (
                                "slug" in wp_users[0] or "name" in wp_users[0]
                            ):
                                sample_slug = str(wp_users[0].get("slug") or wp_users[0].get("name") or "user")[:24]
                                meta["wp_users_exposed"] = len(wp_users)
                                findings.append(
                                    Finding(
                                        rule_id="WP-PUBLIC-USER-ENUM",
                                        category="web_security",
                                        severity="HIGH",
                                        title="WordPress REST API Exposes Public User Logins (/wp-json/wp/v2/users)",
                                        description=f"Unauthenticated GET {wp_users_url} returned {len(wp_users)} author/user records (e.g. '{sample_slug}'), aiding brute-force and phishing.",
                                        remediation="Restrict `/wp-json/wp/v2/users` for unauthenticated requests or disable user-enumeration endpoints.",
                                        target=host,
                                        snippet_masked=f"exposed_users={len(wp_users)} sample={sample_slug}",
                                        soc2_controls=["CC6.1", "CC7.1"],
                                        gdpr_articles=["Art. 32", "Art. 5(1)(c)"],
                                        confidence=0.96,
                                    )
                                )
                    except Exception:
                        pass

        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            meta["http_error"] = str(exc)
            findings.append(
                Finding(
                    rule_id="WEB-HTTP-UNREACHABLE",
                    category="web_security",
                    severity="HIGH",
                    title="HTTPS Endpoint Unreachable During Audit",
                    description=f"Failed to fetch {base_url}: {exc}",
                    remediation="Verify DNS, TLS termination, and public availability.",
                    target=host,
                    snippet_masked=str(exc)[:100],
                    soc2_controls=["A1.2"],
                    gdpr_articles=["Art. 32"],
                )
            )

        # Check RFC 9116 /.well-known/security.txt
        sec_txt_ok = False
        try:
            st_code, _, _, sec_body = _http_fetch(f"https://{host}/.well-known/security.txt", timeout=min(timeout, 6.0))
            if st_code == 200 and ("contact:" in sec_body.lower()):
                sec_txt_ok = True
        except Exception:
            sec_txt_ok = False
        meta["security_txt_present"] = sec_txt_ok
        if not sec_txt_ok:
            findings.append(
                Finding(
                    rule_id="WEB-MISSING-SECURITY-TXT",
                    category="web_security",
                    severity="LOW",
                    title="Missing RFC 9116 /.well-known/security.txt",
                    description="Researchers lack an official vulnerability disclosure contact channel.",
                    remediation="Publish `/.well-known/security.txt` with `Contact:` and `Expires:` fields per RFC 9116.",
                    target=host,
                    snippet_masked="missing /.well-known/security.txt",
                    soc2_controls=["CC7.2"],
                    gdpr_articles=["Art. 32"],
                )
            )

    risk_score, grade, posture = compute_score_and_posture(findings, target_type="domain")
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return ScanResult(
        scan_id=uuid.uuid4().hex[:12],
        target=host,
        target_type="domain",
        started_at=started,
        finished_at=utc_now_iso(),
        duration_ms=elapsed_ms,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        risk_score=risk_score,
        grade=grade,
        compliance_posture=posture,
        findings=findings,
        metadata=meta,
    )


def scan_github_repo(owner_repo: str, *, max_files: int = 20, timeout: float = 10.0) -> ScanResult:
    """Audit a public GitHub repository via official GitHub REST API (no auth bypass, rate-limited)."""
    cleaned = owner_repo.strip().removeprefix("https://github.com/").strip("/")
    parts = [p for p in cleaned.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Expected 'owner/repo' format, got: {owner_repo}")
    owner, repo = parts[0], parts[1]
    slug = f"{owner}/{repo}"

    started = utc_now_iso()
    t0 = time.perf_counter()
    req = urllib.request.Request(
        f"https://api.github.com/repos/{owner}/{repo}",
        headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        repo_meta = json.loads(resp.read().decode("utf-8"))
    branch = repo_meta.get("default_branch", "main")

    tree_req = urllib.request.Request(
        f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1",
        headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(tree_req, timeout=timeout) as resp:
        tree_data = json.loads(resp.read().decode("utf-8"))

    blobs = [
        item
        for item in tree_data.get("tree", [])
        if item.get("type") == "blob"
        and int(item.get("size", 0)) <= 200_000
        and (
            Path(item["path"]).suffix.lower() in {".py", ".json", ".md", ".yaml", ".yml", ".sh", ".js", ".ts"}
            or Path(item["path"]).name in {"SKILL.md", "mcp.json", ".env.example"}
        )
    ]
    # Prioritize MCP/skill/python files first
    blobs.sort(
        key=lambda x: (
            0 if any(k in x["path"].lower() for k in ("mcp", "skill", "agent", "config", ".py")) else 1,
            int(x.get("size", 0)),
        )
    )
    selected = blobs[:max_files]

    findings: list[Finding] = []
    files_scanned = 0
    bytes_scanned = 0
    for item in selected:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{urllib.parse.quote(item['path'])}"
        try:
            raw_req = urllib.request.Request(raw_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(raw_req, timeout=timeout) as resp:
                content = resp.read(200_000).decode("utf-8", errors="ignore")
            files_scanned += 1
            bytes_scanned += len(content.encode("utf-8", errors="ignore"))
            findings.extend(scan_text(content, target=item["path"]))
        except Exception:
            continue

    risk_score, grade, posture = compute_score_and_posture(findings, target_type="github_repo")
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return ScanResult(
        scan_id=uuid.uuid4().hex[:12],
        target=slug,
        target_type="github_repo",
        started_at=started,
        finished_at=utc_now_iso(),
        duration_ms=elapsed_ms,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        risk_score=risk_score,
        grade=grade,
        compliance_posture=posture,
        findings=findings,
        metadata={
            "default_branch": branch,
            "stars": repo_meta.get("stargazers_count", 0),
            "language": repo_meta.get("language"),
            "html_url": repo_meta.get("html_url"),
        },
    )


def findings_digest(scan_result: ScanResult) -> str:
    payload = json.dumps(scan_result.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
