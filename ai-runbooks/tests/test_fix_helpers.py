# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

"""Source the shipped helper script, never a copied implementation.

All repositories and executable failure seams are disposable. No host Git config
or index is used. The hidden pull-request template below is synthetic.
"""
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPERS = ROOT / "ai-runbooks/scripts/kangal-checks.sh"


class HelperCases:
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.repo = self.home / "repo"
        self.repo.mkdir()
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home),
                    "TMPDIR": str(self.home), "LC_ALL": "C",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
        self.git("init", "-q")
        self.git("branch", "-M", "main")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Fixture")
        self.files = {
            "internal/modules/probe/probe.go": "package probe\n",
            "cmd/fixture.txt": "fixture\n", "docs/fixture.md": "# Fixture\n",
            "ai-runbooks/fixture.md": "# Fixture\n", "README.md": "# Fixture\n",
            "Makefile": "build:\n", "mkdocs.yml": "site_name: fixture\n", "go.mod": "module fixture\n",
            "go.sum": "", ".gitignore": ".kangal/\nignored/\n",
            ".github/pull_request_template.md": "# Synthetic template\n",
            "nested/.hidden/source.go": "package hidden\n",
            "nested/.hidden/diagram.svg": "<svg/>\n",
            "ai-runbooks/tests/test_fix_helpers.py": "# fixture\n",
            "ai-runbooks/scripts/kangal-checks.sh": "# fixture\n",
            "ai-runbooks/review-components/docs/scripts/check_links.py": "# fixture\n",
            "outside.bin": "unsupported\n",
        }
        for path, content in self.files.items():
            self.put(path, content)
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")

    def put(self, path, content):
        file = self.repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)

    def git(self, *args):
        return subprocess.run(["/usr/bin/git", *args], cwd=self.repo,
                              env=self.env, text=True, capture_output=True, check=True).stdout

    def call(self, code, cwd=None, env=None):
        index = (self.repo / ".git/index").read_bytes()
        result = subprocess.run([self.shell, "-c", '. "$1"; ' + code,
                                 "fixture", str(HELPERS)], cwd=cwd or self.repo,
                                env=env or self.env, text=True, capture_output=True)
        self.assertEqual((self.repo / ".git/index").read_bytes(), index, "real index changed")
        return result

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def base(self):
        return self.ok(self.call("kangal_snapshot")).strip()

    def changed(self):
        base = self.base()
        self.put("internal/modules/probe/probe.go", "package probe\nconst cap = 64\n")
        return base

    def assert_failed(self, result):
        self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
        self.assertTrue(result.stderr, "failure must be explained")

    def test_snapshot_inventory_and_review_discovery(self):
        base = self.base()
        expected = set(self.files) - {"outside.bin"}
        self.assertEqual(set(self.git("ls-tree", "-r", "--name-only", base).splitlines()), expected)
        for path in expected:
            self.put(path, self.files[path] + "change\n")
        self.put(".kangal/notes.md", "ignored\n")
        self.put("ignored/new.go", "ignored\n")
        self.put("ai-runbooks/tests/__pycache__/probe.cpython-39.pyc", "bytecode\n")
        self.assertEqual(set(self.ok(self.call(f"kangal_fix_diff {base} --name-only")).splitlines()), expected)
        review = self.ok(self.call("kangal_review_targets", cwd=self.repo / "internal"))
        self.assertEqual({line.split("\t")[-1] for line in review.splitlines()}, expected)

    def test_hidden_only_then_mixed(self):
        base = self.base()
        path = ".github/pull_request_template.md"
        self.put(path, "# Changed template\n")
        self.assertNotEqual(self.base(), base)
        self.assertEqual(self.ok(self.call(f"kangal_fix_diff {base} --name-only")).splitlines(), [path])
        self.ok(self.call(f"kangal_fix_checks {base}"))
        self.put("internal/modules/probe/probe.go", "package probe\n++ x\nconst cap = 7\n")
        self.assertIn("CHK-5", self.ok(self.call(f"kangal_fix_checks {base}")))

    def test_additions_deletions_and_ignore_rules(self):
        self.put("ignored/tracked.md", "tracked\n")
        self.git("add", "-f", "ignored/tracked.md")
        base = self.base()
        self.put("ignored/tracked.md", "tracked change\n")
        self.put("ignored/untracked.md", "ignored\n")
        self.put("new/nested.go", "package added\n")
        self.put("new/.hidden.svg", "<svg/>\n")
        self.put("staged.md", "staged\n")
        self.git("add", "staged.md")
        (self.repo / "docs/fixture.md").unlink()
        self.git("rm", "-q", "README.md")
        expected = {"ignored/tracked.md", "new/nested.go", "new/.hidden.svg", "staged.md",
                    "docs/fixture.md", "README.md"}
        self.assertEqual(set(self.ok(self.call(f"kangal_fix_diff {base} --name-only")).splitlines()), expected)
        review = self.ok(self.call("kangal_review_targets"))
        self.assertIn("D\tdocs/fixture.md", review)
        self.assertIn("D\tREADME.md", review)
        (self.repo / "ignored/tracked.md").unlink()
        self.assertIn("ignored/tracked.md", self.ok(self.call(f"kangal_fix_diff {base} --name-only")))

    def test_subdirectory_clean_environment(self):
        base = self.changed()
        output = self.ok(self.call(f"kangal_fix_checks {base}", cwd=self.repo / "docs"))
        self.assertIn("CHK-5-new-limit internal/modules/probe/probe.go:2:", output)

    def test_all_candidates_and_compound_limits(self):
        base = self.base()
        self.put("internal/modules/probe/probe.go", '''package probe
exec.Command("tool")
os.ReadFile(path)
os.Stat(p)
filepath.WalkDir(root, fn)
os.Lstat(p)
unix.Openat(dirfd, name, flags, 0)
log.Warn()
os.Getenv("KNOB")
os.Environ()
browser.BuildCandidateHomes("")
const bytes = 64 * 1024 * 1024
const shifted = 1 << 10 * 2
const timeout = 2 * 3 * time.Second
const simple = 256 << 10
const unrelated = value
"record_type": kind,
log.Fatal().Msg("x")
log.Trace()
log.WithLevel(level)
"type": kind,
log.Debug()
catalog.Info(name)
log.Ctx(ctx).Warn()
log.Logger.Error()
zerolog.Ctx(ctx).Info()
log.Printf("x")
filepath.Glob(pattern)
os.UserHomeDir()
"source_type": kind,
data["record_kind"] = "status"
"record_kind": "collection_status",
"record_kind": "statusx",
kind := collection.StatusRecordKind
data := map[string]any{"record_kind": "collection_error"}
data["record_kind"] = collection.ExcludedRecordKind
st.Add("evidence_partial_emitted", 1)
st.SourceFailure(path, path, "open", err)
st.Excluded("roots_excluded", path, "out of scope")
''')
        self.put("internal/modules/probe/probe_test.go", 'os.Getenv("TEST")\n')
        output = self.ok(self.call(f"kangal_fix_checks {base}"))
        for number in range(1, 9):
            self.assertIn(f"CHK-{number}", output)
        self.assertEqual(output.count("CHK-5-new-limit"), 4)
        self.assertEqual(output.count("CHK-3-log-level"), 7)
        self.assertEqual(output.count("CHK-6-kind-key"), 1)
        self.assertEqual(output.count("CHK-7-status-record"), 2)
        self.assertEqual(output.count("CHK-8-helper-record"), 3)
        for line in ('"record_kind": "collection_error"', "collection.ExcludedRecordKind",
                     '"evidence_partial_emitted"'):
            self.assertIn(line, output)
        for line in ('data["record_kind"] = "status"', '"record_kind": "collection_status"'):
            self.assertIn(line, output)
        self.assertEqual(output.count("CHK-2-follow-read"), 4)
        self.assertEqual(output.count("CHK-4-env-knob"), 4)
        for line in ("log.Fatal", "log.Trace", "log.WithLevel", "log.Ctx(ctx).Warn",
                     "log.Logger.Error", "zerolog.Ctx(ctx).Info"):
            self.assertIn(line, output)
        for line in ("log.Debug", "catalog.Info", "source_type", "os.Lstat", "unix.Openat",
                     "log.Printf", '"type": kind', "statusx", "StatusRecordKind",
                     "st.SourceFailure", "st.Excluded"):
            self.assertNotIn(line, output)
        self.assertNotIn("probe_test.go", output)
        self.assertNotIn("unrelated", output)

    def test_unchanged_preexisting_candidate_not_reported(self):
        self.put("internal/modules/probe/probe.go", 'package probe\nos.Getenv("OLD")\n')
        base = self.base()
        self.put("README.md", "# Changed\n")
        self.assertEqual(self.ok(self.call(f"kangal_fix_checks {base}")), "")

    def test_invalid_and_stale_bases(self):
        base = self.base()
        for value in ("", "not-an-object", "--help"):
            for function in ("kangal_fix_diff", "kangal_fix_checks"):
                self.assert_failed(self.call(f"{function} {shlex.quote(value)}"))
        self.assert_failed(self.call(f"kangal_fix_checks {base}"))
        self.changed()
        current = self.base()
        self.assert_failed(self.call(f"kangal_fix_checks {current}"))

    def test_unsupported_targets_and_options(self):
        base = self.changed()
        for args in ("-- outside.bin", "-- absent.go", "-- .kangal/notes.md", "-- ''",
                     "-- " + shlex.quote("README.md\nai-runbooks/fixture.md"),
                     "--ext-diff", "--output=hidden.patch", "--no-prefix"):
            self.assert_failed(self.call(f"kangal_fix_diff {base} {args}"))
        self.assertIn("probe.go", self.ok(self.call(
            f"kangal_fix_diff {base} --name-only -- internal/modules/probe/probe.go")))

    def test_unsupported_filename_rejected(self):
        base = self.base()
        for name in ("bad name.go", "bad\nname.md", "bad:line.svg", 'bad"quote.md'):
            with self.subTest(name=name):
                self.put(name, "content\n")
                self.assert_failed(self.call("kangal_snapshot"))
                self.assert_failed(self.call(f"kangal_fix_diff {base}"))
                (self.repo / name).unlink()

    def test_git_display_config_and_external_drivers(self):
        self.put("internal/modules/probe/probe.go", "package probe\n// a\n// b\n")
        base = self.base()
        self.put("internal/modules/probe/probe.go",
                 "package probe\nconst first = 1\n// a\n// b\nconst second = 2\n")
        marker = self.home / "external-called"
        driver = self.home / "driver"
        driver.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(marker))}\nexit 99\n")
        driver.chmod(0o755)
        self.put(".gitattributes", "*.go diff=fixture\n")
        for key, value in (("color.ui", "always"), ("diff.noprefix", "true"),
                           ("diff.mnemonicPrefix", "true"), ("diff.srcPrefix", "old/"),
                           ("diff.dstPrefix", "new/"), ("diff.external", str(driver)),
                           ("diff.fixture.textconv", str(driver)),
                           ("diff.interHunkContext", "5")):
            self.git("config", key, value)
        output = self.ok(self.call(f"kangal_fix_checks {base}"))
        self.assertIn("CHK-5-new-limit internal/modules/probe/probe.go:2: const first", output)
        self.assertIn("CHK-5-new-limit internal/modules/probe/probe.go:5: const second", output)
        self.assertNotIn("\x1b", output)
        self.assertFalse(marker.exists())

    def test_binary_module_diff_fails_closed(self):
        (self.repo / ".git/info").mkdir(exist_ok=True)
        (self.repo / ".git/info/attributes").write_text("*.go -diff\n")
        base = self.changed()
        self.assert_failed(self.call(f"kangal_fix_checks {base}"))
        base = self.base()
        self.put("docs/image.bin", "\x00binary\n")
        self.assertEqual(self.ok(self.call(f"kangal_fix_checks {base}")), "")

    def test_bad_git_configuration_fails_closed(self):
        base = self.changed()
        self.git("config", "core.filemode", "not-a-boolean")
        self.assert_failed(self.call("kangal_snapshot"))
        self.assert_failed(self.call(f"kangal_fix_checks {base}"))

    def test_branch_changes_and_untracked_discovery(self):
        self.git("checkout", "-qb", "fixture-branch")
        self.put("committed/.hidden.md", "# Added\n")
        self.git("rm", "-q", "nested/.hidden/diagram.svg")
        self.git("add", "-A")
        self.git("commit", "-qm", "branch change")
        self.put("local/.hidden.svg", "<svg/>\n")
        self.put("ai-runbooks/tests/test_new.py", "# added\n")
        output = self.ok(self.call("kangal_review_targets"))
        self.assertEqual(set(output.splitlines()), {
            "A\tcommitted/.hidden.md", "D\tnested/.hidden/diagram.svg",
            "A\tlocal/.hidden.svg", "A\tai-runbooks/tests/test_new.py"})

    def test_missing_optional_directories_and_empty_inventory(self):
        self.git("rm", "-rq", ".")
        empty = self.base()
        self.assertEqual(self.git("ls-tree", "-r", "--name-only", empty), "")
        self.put("only.md", "# Only\n")
        self.assertEqual(self.ok(self.call(f"kangal_fix_diff {empty} --name-only")), "only.md\n")
        self.assert_failed(self.call(f"kangal_fix_diff {empty} -- ''"))

    def test_review_failures_are_not_empty_success(self):
        self.changed()
        bin_dir = self.home / "bin"
        bin_dir.mkdir()
        env = dict(self.env, PATH=str(bin_dir) + ":" + self.env["PATH"])
        for command in ("show-ref", "merge-base", "diff", "ls-files"):
            with self.subTest(command=command):
                seam = bin_dir / "git"
                seam.write_text('#!/bin/sh\nfor arg do\nif [ "$arg" = "' + command +
                                '" ]; then echo injected-discovery-failure >&2; exit 73; fi\ndone\nexec /usr/bin/git "$@"\n')
                seam.chmod(0o755)
                try:
                    self.assert_failed(self.call("kangal_review_targets", env=env))
                finally:
                    seam.unlink()
        self.git("branch", "-M", "trunk")
        self.assert_failed(self.call("kangal_review_targets"))
        self.git("branch", "-M", "main")
        self.put("bad name.md", "unsupported filename\n")
        self.assert_failed(self.call("kangal_review_targets"))
        self.git("add", "bad name.md")
        self.assert_failed(self.call("kangal_review_targets"))

    def test_checker_and_git_failures_propagate(self):
        base = self.changed()
        bin_dir = self.home / "bin"
        bin_dir.mkdir()
        env = dict(self.env, PATH=str(bin_dir) + ":" + self.env["PATH"])
        for candidate in ("awk", "CHK-1-bare-tool", "CHK-2-follow-read", "CHK-3-log-level",
                          "CHK-4-env-knob", "CHK-5-new-limit", "CHK-6-kind-key",
                          "CHK-7-status-record", "CHK-8-helper-record"):
            with self.subTest(candidate=candidate):
                tool = "awk" if candidate == "awk" else "perl"
                seam = bin_dir / tool
                seam.write_text('#!/bin/sh\nif [ "' + tool + '" = awk ] || [ "$ID" = "' +
                                candidate + '" ]; then echo injected-checker-failure >&2; exit 73; fi\n'
                                'exec /usr/bin/' + tool + ' "$@"\n')
                seam.chmod(0o755)
                try:
                    self.assert_failed(self.call(f"kangal_fix_checks {base}", env=env))
                finally:
                    seam.unlink()
        for command in ("ls-files", "update-index", "write-tree", "diff"):
            with self.subTest(command=command):
                seam = bin_dir / "git"
                seam.write_text('#!/bin/sh\nfor arg do\nif [ "$arg" = "' + command +
                                '" ]; then echo injected-git-failure >&2; exit 73; fi\ndone\nexec /usr/bin/git "$@"\n')
                seam.chmod(0o755)
                try:
                    self.assert_failed(self.call(f"kangal_fix_checks {base}", env=env))
                finally:
                    seam.unlink()
        self.assertFalse(list(self.home.glob("kangal-fix.*")), "temporary index leaked")


class BashHelpers(HelperCases, unittest.TestCase):
    shell = "/bin/bash"


class ZshHelpers(HelperCases, unittest.TestCase):
    shell = "/bin/zsh"


if __name__ == "__main__":
    unittest.main()
