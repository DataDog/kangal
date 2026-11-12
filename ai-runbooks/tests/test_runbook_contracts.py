# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

"""Structural runbook checks, not proof of future agent obedience.

Manual contract scenarios: a reviewer traces each through the fix ledger,
triage, handoff and readiness rules whenever those rules change.

| ID | Scenario | Expected state | Required evidence or action |
|---|---|---|---|
| SC-1 | A blocking finding needs privileged reproduction, permission is unavailable, source inspection is inconclusive. | `unverified` | Record missing access and the next probe; lack of permission neither falsifies the premise nor accepts the risk. |
| SC-2 | Source-contract evidence proves the reported input cannot occur. | `rejected` | Record the falsifying evidence and its applicability to the current implementation; a failed reproduction is insufficient. |
| SC-3 | A redesign replaces the old code but a probe still shows the defect. | `open` | Keep the ID and return history; link replacement obligations, but do not mark `superseded` until they are verified. |
| SC-4 | A deferred pre-existing Major becomes reachable through new code. | `open` | Reevaluate under the owning policy; the old follow-up is not user risk acceptance, even if no reviewer raises it again. |
| SC-5 | A parsing fix changes field interpretation after a passing live parity comparison. | `stale` -> `current` or `unavailable` | Keep the full handoff; rerun the live receipt (its parity and completeness) or record why it is unavailable. No merge-candidate claim from old parity. |
"""
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
RUNBOOKS = ROOT / "ai-runbooks"
FIX = RUNBOOKS / "skills/kangal-implement-fix/SKILL.md"
BUILD = RUNBOOKS / "skills/kangal-build-module/SKILL.md"
RESEARCH = RUNBOOKS / "references/kangal-build-module-research.md"
TEST = RUNBOOKS / "skills/kangal-test-module/SKILL.md"
LINKS = RUNBOOKS / "review-components/kangal-review-docs/scripts/check_links.py"


def text(path):
    return path.read_text(encoding="utf-8")


class RunbookContracts(unittest.TestCase):
    def test_ledger_states_and_handoff_owners(self):
        status_row = next(line for line in text(FIX).splitlines()
                          if line.startswith("| `status` |"))
        self.assertEqual(set(re.findall(r"`([^`]+)`", status_row)) - {"status"},
                         {"open", "unverified", "fixed", "follow-up", "rejected",
                          "escalated", "accepted", "superseded"})
        handoff = text(RESEARCH).split("## Review and Fix Handoff\n", 1)[1].split("\n## ", 1)[0]
        self.assertTrue({"Original targets", "Fix-added targets", "Removed targets",
                         "Reconciled targets", "Approved specification", "Decision log",
                         "Fix ledger", "Live receipts", "Evidence validity"}
                        <= set(re.findall(r"^- ([^:\n]+):", handoff, re.M)))
        self.assertIn("kangal-implement-fix/SKILL.md#the-fix-ledger", text(RESEARCH))
        for path in (FIX, BUILD):
            with self.subTest(path=path):
                self.assertIn("kangal-build-module-research.md#review-and-fix-handoff", text(path))

    def test_runbook_links_and_anchors_resolve(self):
        # Root-relative links resolve from the repository root, as on GitHub, so
        # they also work when ai-runbooks/README.md is read as AGENTS.md.
        result = subprocess.run([sys.executable, "-B", str(LINKS), "--docs-root", str(ROOT),
                                 str(RUNBOOKS)],
                                cwd=ROOT, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_legacy_recipes_stay_removed(self):
        """123-R3: guards against reintroduced legacy recipes, robust to rewording."""
        legacy = ("CopyDBWithSidecars", "FormatBinaryData")
        guards = {path: legacy + ("rb.BuildRecord", "json.Unmarshal", "if calls > 1")
                  for path in (RUNBOOKS / "skills").rglob("*.md")}
        guards[RUNBOOKS / "agents/kangal-forensic-completeness-reviewer.md"] = legacy
        for path, forbidden in guards.items():
            for recipe in forbidden:
                with self.subTest(recipe=recipe, path=path):
                    self.assertNotIn(recipe, text(path))
        record = text(RUNBOOKS / "skills/kangal-implement-module/SKILL.md")
        record = record.split("### 6. Record Construction\n", 1)[1].split("\n### ", 1)[0]
        self.assertNotIn("time.Now()", record)
        for required in ("if calls != 1", "if calls != 2"):
            self.assertIn(required, text(TEST))

    def test_rule_copies_defer_to_conventions(self):
        """123-F01..F08: conflicting restatements stay removed; owners stay wired."""
        conflicts = {
            r"`hex`,\s*`base64`,\s*`length`,\s*`value`|hex, base64, length, value":
                "OUT-6 blob shape",
            r"`value`\s*\(original\)|value/formatted": "FIELD timestamp shape",
            r"parse_status": "OUT-7 error key",
            r"listDirEntriesSafely": "nonexistent helper",
            r'\.Str\("profile"': "ACQ-9 allowed fields",
            r"/Users[`*]* or [`*]*dscl": "ACQ-6 home discovery",
            r"expressly forbidden": "NAME preference",
        }
        for path in [*(RUNBOOKS / "skills").rglob("*.md"), *(RUNBOOKS / "agents").glob("*.md")]:
            for pattern, rule in conflicts.items():
                with self.subTest(rule=rule, path=path.name):
                    self.assertIsNone(re.search(pattern, text(path)))
        implement = "".join(text(path) for path in (RUNBOOKS / "skills/kangal-implement-module").rglob("*.md"))
        self.assertIn("io.EOF", implement)
        self.assertIn("kangal-module-conventions.md",
                      text(RUNBOOKS / "agents/go-code-reviewer.md").split("## Example Agent Prompts", 1)[1])


if __name__ == "__main__":
    unittest.main()
