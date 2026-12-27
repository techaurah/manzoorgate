import copy
import unittest

from manzoorgate import audit, roman_urdu_summary

GOOD = {
    "approval_id": "apr-001",
    "agent": "coding-agent",
    "action_type": "shell",
    "risk": "high",
    "status": "approved",
    "scope": "once",
    "channel": "phone",
    "device": "owner phone",
    "device_locked": True,
    "approved_by": "owner",
    "summary": "Run the test suite in the project folder",
    "summary_roman_urdu": "Project folder mein test chalana hai",
    "command_sha256": "a" * 64,
    "workspace": "/work/project",
    "reversible": True,
    "requested_at": "2026-12-27T10:00:00Z",
    "approved_at": "2026-12-27T10:01:00Z",
    "expires_at": "2026-12-27T11:01:00Z",
    "executed_at": "2026-12-27T10:02:00Z",
}


def variant(**changes):
    rec = copy.deepcopy(GOOD)
    rec.update(changes)
    return [rec]


def messages(findings):
    return " ".join(f["message"] for f in findings)


class ManzoorGateTests(unittest.TestCase):
    def test_good_record_passes(self):
        self.assertEqual(audit([GOOD]), [])

    def test_always_scope_high_risk_flagged(self):
        self.assertIn("always", messages(audit(variant(scope="always"))))

    def test_missing_command_hash_flagged(self):
        self.assertIn("command_sha256", messages(audit(variant(command_sha256=None))))

    def test_auto_file_edit_flagged(self):
        findings = audit(variant(action_type="file_edit", status="auto"))
        self.assertIn("not 'approved'", messages(findings))

    def test_expired_approval_used_flagged(self):
        findings = audit(variant(executed_at="2026-12-27T12:00:00Z"))
        self.assertIn("expired approval", messages(findings))

    def test_executed_before_approved_flagged(self):
        findings = audit(variant(executed_at="2026-12-27T09:00:00Z"))
        self.assertIn("before anyone approved", messages(findings))

    def test_missing_approver_flagged(self):
        self.assertIn("approved_by", messages(audit(variant(approved_by=None))))

    def test_irreversible_without_rollback_flagged(self):
        findings = audit(variant(reversible=False))
        self.assertIn("rollback", messages(findings))

    def test_secret_in_summary_flagged(self):
        findings = audit(variant(summary="Deploy with api_key=abc123secret"))
        self.assertIn("Secret-looking", messages(findings))

    def test_duplicate_id_flagged(self):
        findings = audit([GOOD, copy.deepcopy(GOOD)])
        self.assertIn("Duplicate approval_id", messages(findings))

    def test_no_expiry_high_risk_flagged(self):
        self.assertIn("expires_at", messages(audit(variant(expires_at=None))))

    def test_roman_urdu_summary(self):
        self.assertIn("sab theek hai", roman_urdu_summary([], 1))
        self.assertIn("maslay mile", roman_urdu_summary(audit(variant(scope="always")), 1))


if __name__ == "__main__":
    unittest.main()
