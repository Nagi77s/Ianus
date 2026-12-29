"""Contract tests for the optional inventory comparison CLI."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "ianus_diff.py"


class DiffTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def finding(self, **changes):
        return dict({"file": "src/a.c", "kind": "source", "symbol": "MD5_Init",
                     "algorithm": "MD5", "risk_tier": "BROKEN-CLASSIC",
                     "line": 1, "column": 1}, **changes)

    def inventory(self, name, rows, version="1", complete=True):
        p = self.root / name
        p.write_text(json.dumps({"tool": "ianus", "version": version,
                                  "summary": {"scan_complete": complete,
                                              "total_findings": len(rows)},
                                  "findings": rows}), encoding="utf-8")
        return p

    def compare(self, base, current, *options):
        return subprocess.run([sys.executable, str(TOOL), str(base), str(current), *options],
                              capture_output=True, text=True, check=False)

    def test_line_moves_do_not_regress(self):
        result = self.compare(self.inventory("b", [self.finding()]),
                              self.inventory("c", [self.finding(line=99)]))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["summary"]["added"], 0)

    def test_duplicates_are_counted(self):
        result = self.compare(self.inventory("b", [self.finding()]),
                              self.inventory("c", [self.finding(), self.finding(line=5)]))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["added"][0]["occurrences"], 1)

    def test_policy_and_removed(self):
        base = self.inventory("b", [self.finding()])
        now = self.inventory("c", [self.finding(symbol="ECDSA_sign", algorithm="ECDSA",
                                                risk_tier="QUANTUM-SIGNATURE")])
        result = self.compare(base, now, "--fail-on", "broken")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["summary"], {
            "added": 1, "removed": 1, "policy_regressions": 0})
        self.assertEqual(self.compare(base, now).returncode, 1)
        self.assertEqual(self.compare(base, now, "--fail-on", "never").returncode, 0)

    def test_pqc_only_never_fails(self):
        base = self.inventory("b", [])
        now = self.inventory("c", [self.finding(symbol="ML-KEM", algorithm="ML-KEM",
                                                risk_tier="PQC-READY", pq_form="standalone")])
        self.assertEqual(self.compare(base, now).returncode, 0)

    def test_incomplete_and_version_mismatch_fail(self):
        base = self.inventory("b", [])
        self.assertEqual(self.compare(base, self.inventory("c", [], complete=False)).returncode, 2)
        self.assertEqual(self.compare(self.inventory("b", [], complete=False), base).returncode, 2)
        self.assertEqual(self.compare(self.inventory("b", []), self.inventory("c", [], version="2")).returncode, 2)

    def test_unverified_legacy_and_invalid_json_fail(self):
        base = self.inventory("b", [])
        bad = self.root / "bad"
        bad.write_text('{"tool":"ianus","version":"1","summary":{},"findings":[]}')
        self.assertEqual(self.compare(base, bad).returncode, 2)
        bad.write_text("{")
        self.assertEqual(self.compare(base, bad).returncode, 2)


if __name__ == "__main__":
    unittest.main()
