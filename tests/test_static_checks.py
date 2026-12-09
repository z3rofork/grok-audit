"""Tests for the static checks, using the bundled example contracts."""

import unittest
from pathlib import Path

from grok_audit.report import merge_findings
from grok_audit.static_checks import run_all

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestStaticChecks(unittest.TestCase):
    def test_vulnerable_contract(self):
        findings = run_all((EXAMPLES / "vulnerable_bank.sol").read_text())
        by_id = {}
        for f in findings:
            by_id.setdefault(f.id, []).append(f)
        self.assertIn("REENTRANCY", by_id)
        self.assertEqual(by_id["REENTRANCY"][0].severity, "High")
        self.assertIn("TX-ORIGIN", by_id)
        self.assertIn("SELFDESTRUCT", by_id)
        self.assertIn("WEAK-RANDOMNESS", by_id)

    def test_secure_contract_is_clean(self):
        findings = run_all((EXAMPLES / "secure_bank.sol").read_text())
        self.assertEqual(findings, [])

    def test_unchecked_call(self):
        src = """
        contract C {
            function f(address to) external {
                to.call("");
            }
        }
        """
        ids = {f.id for f in run_all(src)}
        self.assertIn("UNCHECKED-CALL", ids)

    def test_checked_call_is_not_flagged(self):
        src = """
        contract C {
            function f(address to) external {
                (bool ok, ) = to.call("");
                require(ok);
            }
        }
        """
        ids = {f.id for f in run_all(src)}
        self.assertNotIn("UNCHECKED-CALL", ids)

    def test_delegatecall(self):
        src = """
        contract C {
            function f(address impl, bytes memory data) external {
                (bool ok, ) = impl.delegatecall(data);
                require(ok);
            }
        }
        """
        ids = {f.id for f in run_all(src)}
        self.assertIn("DELEGATECALL", ids)

    def test_merge_dedupes(self):
        findings = run_all((EXAMPLES / "vulnerable_bank.sol").read_text())
        merged = merge_findings(findings, list(findings))
        self.assertEqual(len(merged), len(findings))


if __name__ == "__main__":
    unittest.main()
