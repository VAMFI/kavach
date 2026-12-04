"""Tests for OASIS SARIF 2.1.0 export structure and secret scrubbing."""

from __future__ import annotations

import json
import unittest

from kavach.correlate import correlate_findings
from kavach.models import Finding
from kavach.sarif_export import SARIF_SCHEMA, report_to_sarif


class TestSarifExport(unittest.TestCase):
    def test_sarif_2_1_0_schema_and_fingerprints(self) -> None:
        fake_tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8"
        f = Finding(
            tool="gitleaks",
            rule_id="github-pat",
            title="GitHub PAT exposed",
            message=f"Found token {fake_tok} in settings",
            category="secret",
            raw_severity="high",
            artifact="src/config.py",
            line=15,
        )
        report = correlate_findings([f], host="api-node-1")
        sarif = report_to_sarif(report)

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(len(sarif["runs"]), 1)

        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "kavach")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len(run["results"]), 1)

        res = run["results"][0]
        self.assertEqual(res["ruleId"], "gitleaks/github-pat")
        self.assertEqual(res["level"], "error")
        self.assertIn("kavach/v1", res["partialFingerprints"])
        self.assertEqual(res["properties"]["kavach"]["recommended_skill"], "backend-sast-secrets-audit")

        serialized = json.dumps(sarif)
        self.assertNotIn(fake_tok, serialized)
        self.assertIn("[REDACTED:github_token]", serialized)


if __name__ == "__main__":
    unittest.main()
