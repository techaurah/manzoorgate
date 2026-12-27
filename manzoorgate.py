#!/usr/bin/env python3
"""ManzoorGate: approval receipt auditor for AI agents approved from a phone.

Manzoor means approved in Urdu and Hindi. Agent harnesses now let you
approve a shell command from your phone while the agent runs on your
desk. That is convenient, and it makes one question easy to skip later:
who approved exactly what, on which device, for how long, and was the
thing that ran the thing that was approved?

ManzoorGate reads one JSON file holding approval records and reports
the missing receipts. Standard library only, read-only, no network.
It never runs a command and never talks to an agent.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
HIGH_RISK_ACTIONS = {"shell", "delete", "publish", "payment", "network", "file_edit"}
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*\S+"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[A-Z0-9]{16}"),
]
HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def parse_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def finding(severity, record_id, message):
    return {"severity": severity, "record": record_id, "message": message}


def audit(records):
    findings = []
    if not isinstance(records, list):
        return [finding("high", "-", "Top level must be a list of approval records.")]
    seen_ids = {}
    seen_hashes = {}
    for index, rec in enumerate(records):
        if not isinstance(rec, dict):
            findings.append(finding("high", str(index), "Record is not an object."))
            continue
        rid = str(rec.get("approval_id") or f"record-{index}")
        if rid in seen_ids:
            findings.append(finding("high", rid, "Duplicate approval_id; one id must mean one approval."))
        seen_ids[rid] = True

        action = str(rec.get("action_type") or "").lower()
        risk = str(rec.get("risk") or "").lower()
        high = risk == "high" or action in HIGH_RISK_ACTIONS
        status = str(rec.get("status") or "").lower()
        scope = str(rec.get("scope") or "").lower()
        channel = str(rec.get("channel") or "").lower()

        if not rec.get("agent"):
            findings.append(finding("medium", rid, "Missing agent name; record which agent asked."))
        if not action:
            findings.append(finding("medium", rid, "Missing action_type (shell, file_edit, delete, publish, payment, network)."))
        if high and status != "approved":
            findings.append(finding(
                "high", rid,
                f"High-risk action ({action or 'unknown'}) has status '{status or 'missing'}', not 'approved'. "
                "File edits and deletes need the same receipt as shell commands."))
        if not rec.get("summary"):
            findings.append(finding("medium", rid, "Missing plain-language summary of what was approved."))
        if channel == "phone" and not rec.get("summary_roman_urdu"):
            findings.append(finding(
                "low", rid,
                "Phone approval has no Roman Urdu summary; the approver may have tapped through developer English."))
        command_hash = rec.get("command_sha256")
        if high and not (isinstance(command_hash, str) and HASH_RE.match(command_hash)):
            findings.append(finding(
                "high", rid,
                "No valid command_sha256; the approval is not bound to the exact command that ran."))
        elif isinstance(command_hash, str) and HASH_RE.match(command_hash):
            if command_hash in seen_hashes and seen_hashes[command_hash] != rid:
                findings.append(finding(
                    "medium", rid,
                    "Same command_sha256 as an earlier approval; check this is not a replayed approval."))
            seen_hashes[command_hash] = rid
        if scope == "always" and high:
            findings.append(finding(
                "high", rid,
                "Scope is 'always' for a high-risk action; one tap must not approve every future command."))
        elif scope not in {"once", "session", "always"}:
            findings.append(finding("medium", rid, "Missing or unknown scope; record once, session, or always."))
        if status == "approved" and not rec.get("approved_by"):
            findings.append(finding("high", rid, "Missing approved_by; an approval with no approver is not a receipt."))
        if channel == "phone" and not rec.get("device"):
            findings.append(finding("medium", rid, "Phone approval has no device recorded."))
        if channel == "phone" and high and rec.get("device_locked") is not True:
            findings.append(finding(
                "medium", rid,
                "High-risk phone approval without device_locked=true; a lost unlocked phone could approve commands."))
        workspace = str(rec.get("workspace") or "")
        if high and workspace in {"", "/", "~", "/home"}:
            findings.append(finding(
                "medium", rid,
                "Workspace is missing or the whole machine; record the exact folder the approval covered."))
        if rec.get("reversible") is False and not rec.get("rollback"):
            findings.append(finding(
                "high", rid,
                "Action is marked irreversible with no rollback note; record a backup or undo step before approving."))

        requested = parse_time(rec.get("requested_at"))
        approved = parse_time(rec.get("approved_at"))
        expires = parse_time(rec.get("expires_at"))
        executed = parse_time(rec.get("executed_at"))
        if status == "approved" and approved is None:
            findings.append(finding("medium", rid, "Missing or unreadable approved_at timestamp."))
        if requested and approved and approved < requested:
            findings.append(finding("high", rid, "approved_at is before requested_at; the receipt timeline is impossible."))
        if expires is None:
            if high:
                findings.append(finding("high", rid, "No expires_at; a high-risk approval must not stay valid forever."))
        elif approved:
            window_hours = (expires - approved).total_seconds() / 3600
            if high and window_hours > 24:
                findings.append(finding(
                    "medium", rid,
                    f"Approval window is {window_hours:.0f} hours; keep high-risk approvals under 24 hours."))
            elif window_hours > 24 * 7:
                findings.append(finding(
                    "medium", rid,
                    f"Approval window is {window_hours / 24:.0f} days; long windows invite stale approvals."))
        if executed and approved and executed < approved:
            findings.append(finding("high", rid, "executed_at is before approved_at; it ran before anyone approved it."))
        if executed and expires and executed > expires:
            findings.append(finding("high", rid, "executed_at is after expires_at; an expired approval was used."))
        if executed and approved and high and (executed - approved).total_seconds() > 3600:
            findings.append(finding(
                "medium", rid,
                "High-risk action ran over an hour after approval; context may have changed since the tap."))

        for field in ("summary", "command", "rollback"):
            value = rec.get(field)
            if isinstance(value, str) and any(p.search(value) for p in SECRET_PATTERNS):
                findings.append(finding(
                    "high", rid,
                    f"Secret-looking string in '{field}'; receipts must never store keys or passwords."))
                break
    return findings


def roman_urdu_summary(findings, total):
    high = sum(1 for f in findings if f["severity"] == "high")
    if not findings:
        return (f"ManzoorGate: {total} approval record check hue, sab theek hai. "
                "Har manzoori ka saboot maujood hai.")
    return (f"ManzoorGate: {total} approval record check hue, {len(findings)} maslay mile, "
            f"jin mein {high} high severity hain. Pehle high walay theek karein, "
            "phir agent ko phone se manzoori dein.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Audit AI agent approval receipts.")
    parser.add_argument("path", help="JSON file with a list of approval records")
    parser.add_argument("--json", action="store_true", help="print JSON report")
    parser.add_argument("--fail-on", choices=["low", "medium", "high"],
                        help="exit 1 if a finding at or above this severity exists")
    args = parser.parse_args(argv)
    try:
        with open(args.path, encoding="utf-8") as handle:
            records = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ManzoorGate: cannot read {args.path}: {exc}", file=sys.stderr)
        return 2
    findings = audit(records)
    total = len(records) if isinstance(records, list) else 0
    if args.json:
        print(json.dumps({"records": total, "findings": findings,
                          "summary_roman_urdu": roman_urdu_summary(findings, total)}, indent=2))
    else:
        for item in findings:
            print(f"[{item['severity']}] {item['record']}: {item['message']}")
        if not findings:
            print("No findings. Every approval has a complete receipt.")
        print(roman_urdu_summary(findings, total))
    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
