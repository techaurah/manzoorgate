# ManzoorGate

Approval receipt auditor for AI agents you approve from your phone, by [TechAura](https://techaurah.com).

Manzoor means approved in Urdu and Hindi. Agent harnesses now show every coding agent as a chat and let you answer, and approve shell commands, from your phone while the agent runs on your desk. That is genuinely useful. It also makes one set of questions easy to skip later: who approved exactly what, on which device, for how long, and was the command that ran the command that was approved?

ManzoorGate reads one JSON file of approval records and reports the missing receipts. Standard library only, read-only, no network calls. It never runs a command and never talks to an agent.

## What it checks

- Binding: a valid `command_sha256`, so an approval covers one exact command, and reused hashes that look like replayed approvals.
- Scope creep: `scope: "always"` on a high-risk action, missing expiry, and approval windows longer than 24 hours for high-risk actions.
- Timeline honesty: executed before approved, executed after expiry, approved before requested, and high-risk actions that ran over an hour after the tap.
- Coverage: high-risk actions (shell, file edit, delete, publish, payment, network) whose status is not `approved`. File edits need the same receipt as shell commands.
- Approver and device: `approved_by`, the phone `device`, and `device_locked` for high-risk phone approvals.
- Plain language: a `summary` a non-developer can read, and a `summary_roman_urdu` for phone approvals, so a small business owner is not tapping through developer English.
- Safety: irreversible actions with no rollback note, whole-machine workspaces, and secret-looking strings stored in the receipt itself.

Every report ends with a plain Roman Urdu summary.

## Quick start

```bash
python manzoorgate.py examples/good-approvals.json
python manzoorgate.py examples/risky-approvals.json --fail-on high
python manzoorgate.py path/to/approvals.json --json
```

Exit code is 1 when `--fail-on` is set and a finding at or above that severity exists, so it can gate a CI job or an agent wrapper. Exit code 2 means the file could not be read.

The risky example is intentionally incomplete: one tap approves every future shell command forever, with no approver, no command hash, no expiry and no rollback, and a second record auto-approves file edits. Auditing it should report all of that. The good example passes the high gate, and CI proves both on Ubuntu and Windows.

## Honest limits

ManzoorGate checks the receipts you wrote down, not the truth behind them. It cannot verify that the hash matches the command that really ran, or that the named approver really tapped approve. Treat a clean report as "the paperwork is complete", then still keep approvals short-lived and scoped to once. It is an auditor, not a security product.

## Why this exists

Built after studying trending agent tooling, including [yetone/alma](https://github.com/yetone/alma) (MIT), an AI agent harness and herdr GUI that shows Claude Code, Codex and pi agents as chats on desktop and phone, so you can answer and approve from anywhere. The harness answers "which agent needs me right now". The gap ManzoorGate fills sits one step later: a small, checkable receipt that each approval was scoped, bound to one command, time-limited and given by a named person on a locked device, whichever harness asked. Original TechAura code, no copied implementation.

## Development

```bash
python -m unittest -v
python manzoorgate.py examples/good-approvals.json --fail-on high
```

MIT licence. Issues and small pull requests welcome; see CONTRIBUTING.md.
