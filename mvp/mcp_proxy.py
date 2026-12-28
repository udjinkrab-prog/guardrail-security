"""GuardRail MCP Tool-Call Safety Proxy & EU AI Act (Art. 12/14/4) Audit Trail.

Zero-dependency Python 3.11+ stdio JSON-RPC 2.0 policy proxy that:
  - Evaluates MCP `tools/call` and `resources/read` requests against declarative rules
    (`allow`, `require_approval`, `block`).
  - Redacts secrets and checksum-validated PII before writing anything to disk,
    reusing `mvp.scanner` patterns and masking helpers.
  - Records tamper-evident SHA-256 hash-chained JSONL audit entries (Art. 12).
  - Enforces human-in-the-loop approval gates for mutating/external tools (Art. 14).
  - Generates JSON and Markdown EU AI Act readiness reports including honest
    Art. 4 AI-literacy attestation tracking.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, IO

MVP_DIR = Path(__file__).resolve().parent
PARENT_DIR = MVP_DIR.parent
if str(PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(PARENT_DIR))
if not __package__:
    __package__ = "mvp"

from .scanner import (
    ASSIGN_SECRET_RE,
    CARD_RE,
    CARD_SEP_RE,
    EMAIL_RE,
    IBAN_RE,
    SECRET_PATTERNS,
    SSN_RE,
    iban_valid,
    luhn_valid,
    mask_secret,
)

GENESIS_HASH = "GENESIS"
VALID_DECISIONS = frozenset({"allow", "require_approval", "block"})
ERR_POLICY_BLOCKED = -32001
ERR_APPROVAL_REQUIRED = -32002
ERR_PARSE_ERROR = -32700
ERR_UPSTREAM_ERROR = -32010

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api_?key|secret|token|password|passwd|private_?key|authorization|bearer|credential|cookie)"
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class PolicyRule:
    rule_id: str
    decision: str
    reason: str
    methods: tuple[str, ...] = ("tools/call",)
    tool_regex: str | None = None
    args_regex: str | None = None
    eu_ai_act_refs: tuple[str, ...] = ("Art. 12",)

    def __post_init__(self) -> None:
        if self.decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid policy decision '{self.decision}' for rule {self.rule_id}")
        if self.tool_regex:
            re.compile(self.tool_regex)
        if self.args_regex:
            re.compile(self.args_regex)

    def matches(self, method: str, tool_name: str, args_text: str) -> bool:
        if self.methods and method not in self.methods:
            return False
        tool_ok = True if not self.tool_regex else bool(re.search(self.tool_regex, tool_name))
        args_ok = True if not self.args_regex else bool(re.search(self.args_regex, args_text))
        return tool_ok and args_ok


DEFAULT_POLICY: tuple[PolicyRule, ...] = (
    # --- BLOCK rules (evaluated first: highest safety priority) ---
    PolicyRule(
        rule_id="MCP-BLK-SHELL-PIPE",
        decision="block",
        reason="Remote script piped directly into a shell interpreter is forbidden.",
        methods=("tools/call",),
        args_regex=r"(?i)\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    PolicyRule(
        rule_id="MCP-BLK-FS-RECURSIVE-DELETE",
        decision="block",
        reason="Destructive recursive filesystem deletion is blocked by guardrail policy.",
        methods=("tools/call",),
        args_regex=r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\bremove-item\b[^\n]*-recurse|\bshutil\.rmtree\b|\bdel\s+/s\s+/q\b)",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    PolicyRule(
        rule_id="MCP-BLK-CLOUD-DB-DESTRUCTIVE",
        decision="block",
        reason="Destructive cloud infrastructure or database operation (delete/drop/terminate/truncate) blocked.",
        methods=("tools/call",),
        tool_regex=r"(?i)(?:^|[_.:/-])(?:delete|destroy|terminate|purge|drop|truncate|wipe|nuke)(?:[_.:/-]|$)|(?:aws|gcp|azure|ec2|rds|s3|k8s|kubectl|terraform).*(?:delete|destroy|terminate|rm|wipe)",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    PolicyRule(
        rule_id="MCP-BLK-SQL-DESTRUCTIVE",
        decision="block",
        reason="Destructive SQL statement (DROP/TRUNCATE/DELETE without WHERE) blocked.",
        methods=("tools/call",),
        args_regex=r"(?i)\b(?:drop\s+(?:table|database|schema|index)|truncate\s+table)\b|\bdelete\s+from\s+[a-z0-9_.\"`]+\s*(?:;|$)",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    PolicyRule(
        rule_id="MCP-BLK-CREDENTIAL-READ",
        decision="block",
        reason="Access to credential files, SSH keys, or OS secret stores is blocked.",
        methods=("tools/call", "resources/read"),
        args_regex=r"(?i)(?:^|[\s/'\"\\])(?:\.env(?:\.[a-z0-9_-]+)?|id_rsa|id_ed25519|\.ssh[\\/]|aws[\\/]credentials|etc[\\/]shadow|credentials\.json|secrets\.json|\.npmrc|\.pypirc)(?:$|[\s/'\"\\])",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    PolicyRule(
        rule_id="MCP-BLK-AWS-CLI-DELETE",
        decision="block",
        reason="AWS/cloud CLI destructive subcommand blocked in tool arguments.",
        methods=("tools/call",),
        args_regex=r"(?i)\b(?:aws\s+(?:s3\s+rm|s3\s+rb|ec2\s+terminate-instances|rds\s+delete-db-instance|iam\s+delete-|dynamodb\s+delete-table)|terraform\s+destroy|kubectl\s+delete\s+namespace)\b",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    # --- REQUIRE_APPROVAL rules (EU AI Act Art. 14 human oversight) ---
    PolicyRule(
        rule_id="MCP-APR-EXTERNAL-COMM",
        decision="require_approval",
        reason="External communication or publishing action requires explicit human approval (EU AI Act Art. 14).",
        methods=("tools/call",),
        tool_regex=r"(?i)(?:send_?email|post_?message|publish|tweet|broadcast|slack_?post|webhook_?send|notify_?external)",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    PolicyRule(
        rule_id="MCP-APR-FINANCE-BILLING",
        decision="require_approval",
        reason="Financial transfer, refund, or billing mutation requires explicit human approval (EU AI Act Art. 14).",
        methods=("tools/call",),
        tool_regex=r"(?i)(?:transfer|payout|refund|charge|withdraw|swap_?tokens|(?:create|send|pay|issue|update|void|cancel|post)[_.-]?(?:invoice|billing|payment))",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
    PolicyRule(
        rule_id="MCP-APR-MUTATING-OPS",
        decision="require_approval",
        reason="State-changing write, deploy, or shell execution tool requires explicit human approval (EU AI Act Art. 14).",
        methods=("tools/call",),
        tool_regex=r"(?i)(?:^|[_.:/-])(?:write|create|update|upsert|patch|modify|put|deploy|apply|exec|execute|run_?command|shell|bash|sql_?write|insert)(?:[_.:/-]|$)",
        eu_ai_act_refs=("Art. 12", "Art. 14"),
    ),
)


def load_policy(policy_path: str | Path | None = None) -> list[PolicyRule]:
    """Load declarative JSON policy rules; falls back to DEFAULT_POLICY when path is omitted."""
    if not policy_path:
        return list(DEFAULT_POLICY)
    raw = json.loads(Path(policy_path).read_text(encoding="utf-8"))
    entries = raw.get("rules", raw) if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise ValueError("Policy JSON must be a list or an object with a 'rules' list.")
    rules: list[PolicyRule] = []
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("Each policy rule must be a JSON object.")
        rules.append(
            PolicyRule(
                rule_id=str(item["rule_id"]),
                decision=str(item["decision"]).lower(),
                reason=str(item.get("reason", "Matched policy rule")),
                methods=tuple(item.get("methods", ["tools/call"])),
                tool_regex=item.get("tool_regex"),
                args_regex=item.get("args_regex"),
                eu_ai_act_refs=tuple(item.get("eu_ai_act_refs", ["Art. 12"])),
            )
        )
    return rules


def redact_text(value: str) -> str:
    """Redact known secrets, hardcoded assignments, payment cards, IBANs, SSNs, and emails."""
    out = value
    for spec in SECRET_PATTERNS:
        out = spec["regex"].sub(lambda m: f"[REDACTED:{spec['rule_id']}:{mask_secret(m.group(0))}]", out)

    out = ASSIGN_SECRET_RE.sub(
        lambda m: f"{m.group(1)}='[REDACTED:{mask_secret(m.group(2))}]'",
        out,
    )

    def _mask_card(m: re.Match[str]) -> str:
        raw = m.group(0)
        if not luhn_valid(raw):
            return raw
        digits = re.sub(r"\D", "", raw)
        return f"[REDACTED:PAN:{digits[:4]}****{digits[-4:]}]"

    out = CARD_RE.sub(_mask_card, out)
    out = CARD_SEP_RE.sub(_mask_card, out)
    out = SSN_RE.sub(lambda m: f"[REDACTED:SSN:***-**-{m.group(0)[-4:]}]", out)

    def _mask_iban(m: re.Match[str]) -> str:
        cand = m.group(0)
        if not iban_valid(cand):
            return cand
        return f"[REDACTED:IBAN:{cand[:4]}****{cand[-4:]}]"

    out = IBAN_RE.sub(_mask_iban, out)

    def _mask_email(m: re.Match[str]) -> str:
        email = m.group(0)
        local, dom = email.split("@", 1)
        return f"{local[:2]}***@{dom}"

    out = EMAIL_RE.sub(_mask_email, out)
    return out


def redact_value(obj: Any, *, key_hint: str = "") -> Any:
    """Recursively redact secrets and PII inside JSON-compatible structures."""
    if isinstance(obj, dict):
        return {str(k): redact_value(v, key_hint=str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_value(item, key_hint=key_hint) for item in obj]
    if isinstance(obj, str):
        if key_hint and SENSITIVE_KEY_RE.search(key_hint) and obj.strip():
            return f"[REDACTED_FIELD:{mask_secret(obj)}]"
        return redact_text(obj)
    return obj


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(entry_without_hash).encode("utf-8")).hexdigest()


def _read_last_hash(log_path: Path) -> str:
    if not log_path.exists() or log_path.stat().st_size == 0:
        return GENESIS_HASH
    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return GENESIS_HASH
    last = json.loads(lines[-1])
    return str(last.get("entry_hash", GENESIS_HASH))


class AuditLogger:
    """Append-only SHA-256 hash-chained JSONL logger (EU AI Act Art. 12 record-keeping)."""

    def __init__(self, log_path: str | Path, *, actor: str = "agent", session_id: str | None = None) -> None:
        self.log_path = Path(log_path)
        self.actor = actor
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._prev_hash = _read_last_hash(self.log_path)

    def append(
        self,
        *,
        method: str,
        tool_name: str,
        args: Any,
        decision: str,
        rule_id: str,
        reason: str,
        eu_ai_act_refs: list[str] | tuple[str, ...],
        human_approved: bool = False,
        request_id: Any = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "timestamp_utc": utc_now_iso(),
            "actor": self.actor,
            "session_id": self.session_id,
            "request_id": request_id,
            "method": method,
            "tool_name": tool_name,
            "args_redacted": redact_value(args),
            "decision": decision,
            "rule_id": rule_id,
            "reason": reason,
            "eu_ai_act_refs": list(eu_ai_act_refs),
            "human_approved": human_approved,
            "prev_hash": self._prev_hash,
        }
        entry_hash = _compute_entry_hash(payload)
        entry = dict(payload)
        entry["entry_hash"] = entry_hash
        with self.log_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(_canonical_json(entry) + "\n")
        self._prev_hash = entry_hash
        return entry


def verify_audit_chain(log_path: str | Path) -> dict[str, Any]:
    """Verify full SHA-256 chain integrity across a JSONL audit log."""
    path = Path(log_path)
    if not path.exists():
        return {"ok": False, "total_entries": 0, "first_bad_line": None, "error": f"Log file not found: {path}"}

    expected_prev = GENESIS_HASH
    total = 0
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {"ok": False, "total_entries": total, "first_bad_line": line_no, "error": f"Invalid JSON: {exc}"}
        if not isinstance(obj, dict):
            return {"ok": False, "total_entries": total, "first_bad_line": line_no, "error": "Entry is not a JSON object"}

        recorded_prev = obj.get("prev_hash")
        recorded_hash = obj.get("entry_hash")
        if recorded_prev != expected_prev:
            return {
                "ok": False,
                "total_entries": total,
                "first_bad_line": line_no,
                "error": f"Broken prev_hash link at line {line_no}: expected {expected_prev[:12]}, got {str(recorded_prev)[:12]}",
            }
        body = {k: v for k, v in obj.items() if k != "entry_hash"}
        recomputed = _compute_entry_hash(body)
        if not isinstance(recorded_hash, str) or not hmac.compare_digest(recomputed, recorded_hash):
            return {
                "ok": False,
                "total_entries": total,
                "first_bad_line": line_no,
                "error": f"entry_hash mismatch at line {line_no}: expected {recomputed[:12]}, got {str(recorded_hash)[:12]}",
            }
        expected_prev = recorded_hash
        total += 1

    return {"ok": True, "total_entries": total, "first_bad_line": None, "error": None, "head_hash": expected_prev}


@dataclass
class EvaluationDecision:
    decision: str
    rule_id: str
    reason: str
    eu_ai_act_refs: list[str] = field(default_factory=list)
    tool_name: str = ""
    method: str = "tools/call"
    human_approved: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_call_target(message: dict[str, Any]) -> tuple[str, str, Any, str]:
    method = str(message.get("method", ""))
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        args = params.get("arguments", {})
    elif method == "resources/read":
        tool_name = str(params.get("uri", ""))
        args = {"uri": tool_name}
    else:
        tool_name = method
        args = params
    args_text = f"{tool_name} {json.dumps(args, ensure_ascii=False, sort_keys=True)}"
    return method, tool_name, args, args_text


def _has_valid_approval(message: dict[str, Any], expected_token: str | None) -> bool:
    if not expected_token:
        return False
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    provided = meta.get("guardrail_approval_token") or params.get("approval_token") or ""
    if not isinstance(provided, str) or not provided:
        return False
    return hmac.compare_digest(provided, expected_token)


def evaluate_request(
    message: dict[str, Any],
    policy: list[PolicyRule] | tuple[PolicyRule, ...] = DEFAULT_POLICY,
    *,
    approval_token: str | None = None,
) -> EvaluationDecision:
    """Evaluate a JSON-RPC MCP message against ordered policy rules."""
    method, tool_name, _args, args_text = _extract_call_target(message)
    if method not in {"tools/call", "resources/read"}:
        return EvaluationDecision(
            decision="allow",
            rule_id="MCP-ALLOW-PROTOCOL",
            reason="Non-tool MCP protocol method permitted.",
            eu_ai_act_refs=["Art. 12"],
            tool_name=tool_name,
            method=method,
        )

    matched: PolicyRule | None = None
    for rule in policy:
        if rule.matches(method, tool_name, args_text):
            if rule.decision == "block":
                return EvaluationDecision(
                    decision="block",
                    rule_id=rule.rule_id,
                    reason=rule.reason,
                    eu_ai_act_refs=list(rule.eu_ai_act_refs),
                    tool_name=tool_name,
                    method=method,
                )
            if matched is None:
                matched = rule

    if matched is not None and matched.decision == "require_approval":
        if _has_valid_approval(message, approval_token):
            return EvaluationDecision(
                decision="allow",
                rule_id=matched.rule_id,
                reason=f"Explicit human approval token verified ({matched.reason})",
                eu_ai_act_refs=list(matched.eu_ai_act_refs),
                tool_name=tool_name,
                method=method,
                human_approved=True,
            )
        return EvaluationDecision(
            decision="require_approval",
            rule_id=matched.rule_id,
            reason=matched.reason,
            eu_ai_act_refs=list(matched.eu_ai_act_refs),
            tool_name=tool_name,
            method=method,
        )

    return EvaluationDecision(
        decision="allow",
        rule_id="MCP-ALLOW-READONLY",
        reason="No block or approval-gate rule matched.",
        eu_ai_act_refs=["Art. 12"],
        tool_name=tool_name,
        method=method,
    )


def _jsonrpc_error(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _forward_to_upstream(proc: subprocess.Popen[str], raw_line: str) -> dict[str, Any]:
    if proc.stdin is None or proc.stdout is None:
        raise RuntimeError("Upstream process pipes are unavailable.")
    proc.stdin.write(raw_line.rstrip("\n") + "\n")
    proc.stdin.flush()
    resp_line = proc.stdout.readline()
    if not resp_line:
        raise RuntimeError("Upstream MCP server closed stdout unexpectedly.")
    return json.loads(resp_line)


def process_jsonrpc_message(
    raw_line: str,
    *,
    policy: list[PolicyRule] | tuple[PolicyRule, ...],
    logger: AuditLogger,
    approval_token: str | None = None,
    upstream_proc: subprocess.Popen[str] | None = None,
) -> dict[str, Any] | None:
    """Process one JSON-RPC line: evaluate policy, log redacted entry, optionally forward."""
    try:
        message = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        return _jsonrpc_error(None, ERR_PARSE_ERROR, f"Invalid JSON-RPC payload: {exc}")

    if not isinstance(message, dict):
        return _jsonrpc_error(None, ERR_PARSE_ERROR, "JSON-RPC payload must be an object.")

    req_id = message.get("id")
    is_notification = "id" not in message
    method, tool_name, args, _args_text = _extract_call_target(message)
    verdict = evaluate_request(message, policy, approval_token=approval_token)

    if method in {"tools/call", "resources/read"}:
        logger.append(
            method=method,
            tool_name=tool_name,
            args=args,
            decision=verdict.decision,
            rule_id=verdict.rule_id,
            reason=verdict.reason,
            eu_ai_act_refs=verdict.eu_ai_act_refs,
            human_approved=verdict.human_approved,
            request_id=req_id,
        )

    if verdict.decision == "block":
        if is_notification:
            return None
        return _jsonrpc_error(
            req_id,
            ERR_POLICY_BLOCKED,
            "Blocked by GuardRail MCP Policy",
            {"rule_id": verdict.rule_id, "reason": verdict.reason, "eu_ai_act_refs": verdict.eu_ai_act_refs},
        )

    if verdict.decision == "require_approval":
        if is_notification:
            return None
        return _jsonrpc_error(
            req_id,
            ERR_APPROVAL_REQUIRED,
            "Human approval required (EU AI Act Art. 14)",
            {"rule_id": verdict.rule_id, "reason": verdict.reason, "eu_ai_act_refs": verdict.eu_ai_act_refs},
        )

    if upstream_proc is not None:
        try:
            resp = _forward_to_upstream(upstream_proc, raw_line)
            return None if is_notification else resp
        except Exception as exc:
            return _jsonrpc_error(req_id, ERR_UPSTREAM_ERROR, f"Upstream MCP forwarding failed: {exc}")

    if is_notification:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "guardrail_mode": "policy_check_dry_run",
            "decision": verdict.decision,
            "rule_id": verdict.rule_id,
            "human_approved": verdict.human_approved,
            "tool_name": tool_name,
        },
    }


def run_stdio_proxy(
    *,
    policy: list[PolicyRule] | tuple[PolicyRule, ...],
    audit_log: str | Path,
    actor: str = "agent",
    session_id: str | None = None,
    approval_token: str | None = None,
    upstream_cmd: list[str] | None = None,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
) -> int:
    """Run line-delimited JSON-RPC 2.0 MCP guardrail proxy over stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    logger = AuditLogger(audit_log, actor=actor, session_id=session_id)
    upstream_proc: subprocess.Popen[str] | None = None
    try:
        if upstream_cmd:
            upstream_proc = subprocess.Popen(
                upstream_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=sys.stderr,
                text=True,
                bufsize=1,
            )
        for line in in_stream:
            if not line.strip():
                continue
            response = process_jsonrpc_message(
                line,
                policy=policy,
                logger=logger,
                approval_token=approval_token,
                upstream_proc=upstream_proc,
            )
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
                out_stream.flush()
    finally:
        if upstream_proc is not None:
            if upstream_proc.stdin:
                upstream_proc.stdin.close()
            upstream_proc.terminate()
            try:
                upstream_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                upstream_proc.kill()
    return 0


DEFAULT_LITERACY_CHECKLIST: tuple[dict[str, str], ...] = (
    {
        "item_id": "ART4-ROLE-TRAINING",
        "requirement": "Staff operating or overseeing AI agents completed role-specific AI risk and prompt-injection training.",
    },
    {
        "item_id": "ART4-MCP-SCOPE-REVIEW",
        "requirement": "Owners of connected MCP servers reviewed least-privilege scopes and blocked destructive defaults.",
    },
    {
        "item_id": "ART4-INCIDENT-ESCALATION",
        "requirement": "Operators know how to halt agent runs, inspect tamper-evident audit logs, and escalate anomalies.",
    },
)


def generate_eu_ai_act_report(
    log_path: str | Path,
    *,
    literacy_records: list[dict[str, Any]] | None = None,
    output_format: str = "markdown",
) -> str:
    """Summarize EU AI Act Art. 12, Art. 14, and Art. 4 posture from a hash-chained audit log."""
    verification = verify_audit_chain(log_path)
    path = Path(log_path)
    entries: list[dict[str, Any]] = []
    if path.exists():
        for raw in path.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    entries.append(obj)
            except json.JSONDecodeError:
                continue

    by_decision: dict[str, int] = {"allow": 0, "require_approval": 0, "block": 0}
    by_tool: dict[str, int] = {}
    human_approved_count = 0
    for entry in entries:
        dec = str(entry.get("decision", "unknown"))
        by_decision[dec] = by_decision.get(dec, 0) + 1
        tool = str(entry.get("tool_name", "unknown"))
        by_tool[tool] = by_tool.get(tool, 0) + 1
        if entry.get("human_approved"):
            human_approved_count += 1

    provided_map: dict[str, dict[str, Any]] = {}
    if literacy_records:
        for rec in literacy_records:
            if isinstance(rec, dict) and rec.get("item_id"):
                provided_map[str(rec["item_id"])] = rec

    art4_items: list[dict[str, Any]] = []
    for base in DEFAULT_LITERACY_CHECKLIST:
        rec = provided_map.get(base["item_id"])
        if rec and rec.get("status") == "ATTESTED" and rec.get("attested_by") and rec.get("attested_at"):
            status = "ATTESTED"
            attested_by = str(rec["attested_by"])
            attested_at = str(rec["attested_at"])
        else:
            status = "PENDING_ATTESTATION"
            attested_by = None
            attested_at = None
        art4_items.append(
            {
                "item_id": base["item_id"],
                "requirement": base["requirement"],
                "status": status,
                "attested_by": attested_by,
                "attested_at": attested_at,
            }
        )

    art4_overall = "ATTESTED" if all(i["status"] == "ATTESTED" for i in art4_items) else "PENDING_ATTESTATION"

    report: dict[str, Any] = {
        "generated_at_utc": utc_now_iso(),
        "audit_log_path": str(path),
        "art_12_record_keeping": {
            "total_events": len(entries),
            "chain_integrity_ok": bool(verification.get("ok")),
            "verification_error": verification.get("error"),
            "first_bad_line": verification.get("first_bad_line"),
            "events_by_decision": by_decision,
            "events_by_tool": dict(sorted(by_tool.items(), key=lambda kv: (-kv[1], kv[0]))),
        },
        "art_14_human_oversight": {
            "blocked_calls": by_decision.get("block", 0),
            "approval_gated_calls": by_decision.get("require_approval", 0),
            "explicit_human_approvals": human_approved_count,
        },
        "art_4_ai_literacy": {
            "overall_status": art4_overall,
            "checklist": art4_items,
        },
    }

    fmt = output_format.lower()
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False)

    integrity_label = "INTACT (SHA-256 chain verified)" if report["art_12_record_keeping"]["chain_integrity_ok"] else (
        f"FAILED (line {verification.get('first_bad_line')}: {verification.get('error')})"
    )
    lines = [
        "# GuardRail EU AI Act Readiness Report (Art. 12 / Art. 14 / Art. 4)",
        "",
        f"- **Generated (UTC):** `{report['generated_at_utc']}`",
        f"- **Audit Log:** `{report['audit_log_path']}`",
        "",
        "## Article 12 — Record-Keeping & Tamper-Evident Logging",
        f"- **Chain Integrity:** **{integrity_label}**",
        f"- **Total Logged Events:** `{len(entries)}`",
        f"- **By Decision:** allow=`{by_decision.get('allow', 0)}`, require_approval=`{by_decision.get('require_approval', 0)}`, block=`{by_decision.get('block', 0)}`",
        "",
        "### Event Breakdown by Tool",
        "| Tool / Resource | Calls |",
        "|---|---|",
    ]
    if by_tool:
        for tool, count in sorted(by_tool.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"| `{tool}` | {count} |")
    else:
        lines.append("| *(no events logged)* | 0 |")

    lines.extend(
        [
            "",
            "## Article 14 — Human Oversight",
            f"- **Blocked Destructive/High-Risk Calls:** `{by_decision.get('block', 0)}`",
            f"- **Approval-Gated Calls (`-32002`):** `{by_decision.get('require_approval', 0)}`",
            f"- **Explicit Human-Approved Executions:** `{human_approved_count}`",
            "",
            f"## Article 4 — AI Literacy (`{art4_overall}`)",
            "| Item ID | Status | Requirement | Attested By |",
            "|---|---|---|---|",
        ]
    )
    for item in art4_items:
        who = f"{item['attested_by']} ({item['attested_at']})" if item["attested_by"] else "—"
        lines.append(f"| `{item['item_id']}` | `{item['status']}` | {item['requirement']} | {who} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardrail-mcp-proxy",
        description="GuardRail MCP Tool-Call Safety Proxy & EU AI Act (Art. 12/14/4) Tamper-Evident Audit Trail.",
    )
    parser.add_argument("--policy", default="", help="Optional path to declarative policy JSON file.")
    parser.add_argument("--audit-log", default="guardrail_mcp_audit.jsonl", help="Path to SHA-256 hash-chained JSONL log.")
    parser.add_argument("--actor", default="agent", help="Actor identifier written to audit records.")
    parser.add_argument("--session-id", default="", help="Optional explicit session identifier.")
    parser.add_argument(
        "--approval-token",
        default=os.environ.get("GUARDRAIL_APPROVAL_TOKEN", ""),
        help="Explicit token authorizing human-approved Art. 14 calls (or set GUARDRAIL_APPROVAL_TOKEN).",
    )
    parser.add_argument("--verify", default="", metavar="LOG_PATH", help="Verify SHA-256 chain integrity of an audit log.")
    parser.add_argument("--report", default="", metavar="LOG_PATH", help="Generate EU AI Act Art. 12/14/4 report from log.")
    parser.add_argument("--format", choices=["md", "markdown", "json"], default="md", help="Report output format.")
    parser.add_argument("--literacy-file", default="", help="Optional JSON file containing Art. 4 attestation records.")
    parser.add_argument("--check-call", default="", metavar="JSON_STR", help="Evaluate a single JSON-RPC request and print response.")
    parser.add_argument(
        "--upstream",
        nargs=argparse.REMAINDER,
        default=[],
        help="Optional upstream MCP stdio command to forward allowed calls to.",
    )

    args = parser.parse_args(argv)
    if args.verify:
        result = verify_audit_chain(args.verify)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 2

    if args.report:
        literacy: list[dict[str, Any]] | None = None
        if args.literacy_file:
            raw_lit = json.loads(Path(args.literacy_file).read_text(encoding="utf-8"))
            literacy = raw_lit if isinstance(raw_lit, list) else raw_lit.get("records", [])
        fmt = "json" if args.format == "json" else "markdown"
        print(generate_eu_ai_act_report(args.report, literacy_records=literacy, output_format=fmt), end="")
        return 0

    policy = load_policy(args.policy or None)
    approval_tok = args.approval_token or None
    session_id = args.session_id or None

    if args.check_call:
        logger = AuditLogger(args.audit_log, actor=args.actor, session_id=session_id)
        resp = process_jsonrpc_message(
            args.check_call,
            policy=policy,
            logger=logger,
            approval_token=approval_tok,
        )
        print(json.dumps(resp, indent=2, ensure_ascii=False))
        return 0

    upstream_cmd = list(args.upstream) if args.upstream else None
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    return run_stdio_proxy(
        policy=policy,
        audit_log=args.audit_log,
        actor=args.actor,
        session_id=session_id,
        approval_token=approval_tok,
        upstream_cmd=upstream_cmd or None,
    )


if __name__ == "__main__":
    raise SystemExit(main())
