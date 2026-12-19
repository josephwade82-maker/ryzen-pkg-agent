#!/usr/bin/env python3
"""Tests for cve_patch.auto_patch with the network calls stubbed."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cve_patch

CVES = ("CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003")
TRACKER = {
    "demo": {
        cve: {"releases": {"trixie": {"status": "resolved", "fixed_version": "2.0-1"}}}
        for cve in CVES
    }
}


class AutoPatchUbuntuLookupTest(unittest.TestCase):
    def run_auto_patch(self, series):
        calls = {"lookup": 0, "tar": 0, "parse": 0}

        def lookup(pkg, version, series_arg):
            calls["lookup"] += 1
            return "1.0-1ubuntu1"

        def tar(pkg, version):
            calls["tar"] += 1
            return b"fake debian tar"

        def parse(data, changelog_limit=12000):
            calls["parse"] += 1
            return [], ""

        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = Path(tmp) / "demo-1.0"
            pkg_dir.mkdir()
            with (
                mock.patch.object(cve_patch, "load_tracker", return_value=TRACKER),
                mock.patch.object(cve_patch, "ubuntu_fixed_version", side_effect=lookup),
                mock.patch.object(cve_patch, "ubuntu_debian_tar", side_effect=tar),
                mock.patch.object(cve_patch, "patches_from_debian_tar", side_effect=parse),
                mock.patch.object(cve_patch, "debian_debian_tar", return_value=None),
                mock.patch.object(cve_patch, "upstream_patch_urls", return_value=[]),
                mock.patch.object(cve_patch, "http_get", side_effect=AssertionError("network used")),
            ):
                results = cve_patch.auto_patch(
                    pkg_dir, "demo", "1.0-1", series, Path(tmp) / "cache", say=lambda _: None
                )
        return calls, results

    def test_lookup_once_per_package(self):
        calls, results = self.run_auto_patch("noble")
        self.assertEqual(len(results), len(CVES))
        self.assertEqual(calls, {"lookup": 1, "tar": 1, "parse": 1})

    def test_empty_series_skips_lookup(self):
        calls, results = self.run_auto_patch("")
        self.assertEqual(len(results), len(CVES))
        self.assertEqual(calls, {"lookup": 0, "tar": 0, "parse": 0})


SAFE_PATCH = "--- a/src/a.c\n+++ b/src/a.c\n@@ -1 +1 @@\n-x\n+y\n"
UNSAFE_PATCH = "--- a/../escape.txt\n+++ b/../escape.txt\n@@ -0,0 +1 @@\n+x\n"
UNSAFE_PATCHES = (
    (UNSAFE_PATCH, "unsafe path"),
    ("--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n", "unsafe path"),
    ("--- a/./debian/changelog\n+++ b/./debian/changelog\n@@ -1 +1 @@\n-a\n+b\n", "protected file"),
    ("diff --git a/y b/y\nnew file mode 120000\n--- /dev/null\n+++ b/y\n@@ -0,0 +1 @@\n+z\n", "symlink"),
)


class ApplyTextRunnerTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pkg_dir = Path(self._tmp.name) / "pkg"
        self.pkg_dir.mkdir()

    def test_unsafe_paths_rejected_before_runner(self):
        calls = []

        def runner(cmd, text):
            calls.append(cmd)
            return 0, "", ""

        for patch, expected in UNSAFE_PATCHES:
            with self.subTest(expected=expected):
                ok, msg = cve_patch.apply_text(
                    self.pkg_dir, patch, "CVE-2024-0001.patch", register=False, runner=runner
                )
                self.assertFalse(ok)
                self.assertIn(expected, msg)
        self.assertEqual(calls, [])

    def test_safe_patch_uses_runner_for_dry_run_and_apply(self):
        calls = []

        def runner(cmd, text):
            self.assertEqual(text, SAFE_PATCH)
            calls.append(cmd)
            return 0, "", ""

        ok, msg = cve_patch.apply_text(
            self.pkg_dir, SAFE_PATCH, "CVE-2024-0001.patch", register=False, runner=runner
        )
        self.assertTrue(ok)
        self.assertIn("applied", msg)
        self.assertEqual(len(calls), 2)
        self.assertIn("--dry-run", calls[0])
        self.assertNotIn("--dry-run", calls[1])
        self.assertTrue(all("--batch" in call for call in calls))

    def test_apply_patch_dir_passes_runner_for_safe_patch_only(self):
        patch_dir = Path(self._tmp.name) / "patches"
        patch_dir.mkdir()
        (patch_dir / "CVE-2024-0001.patch").write_text(SAFE_PATCH, encoding="utf-8")
        (patch_dir / "CVE-2024-0002.patch").write_text(UNSAFE_PATCH, encoding="utf-8")
        calls = []

        def runner(cmd, text):
            calls.append((cmd, text))
            return 0, "", ""

        results = cve_patch.apply_patch_dir(self.pkg_dir, patch_dir, runner=runner)
        self.assertEqual([name for name, _, _ in results], ["CVE-2024-0001.patch", "CVE-2024-0002.patch"])
        self.assertTrue(results[0][1])
        self.assertIn("applied", results[0][2])
        self.assertFalse(results[1][1])
        self.assertIn("unsafe path", results[1][2])
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(text == SAFE_PATCH for _, text in calls))
        self.assertIn("--dry-run", calls[0][0])
        self.assertNotIn("--dry-run", calls[1][0])

    def test_symlink_escape_rejected_before_runner(self):
        outside = Path(self._tmp.name) / "outside.txt"
        outside.write_text("old\n", encoding="utf-8")
        (self.pkg_dir / "link").symlink_to(outside)
        patch = "--- a/link\n+++ b/link\n@@ -1 +1 @@\n-old\n+new\n"
        calls = []

        def runner(cmd, text):
            calls.append(cmd)
            return 0, "", ""

        ok, msg = cve_patch.apply_text(
            self.pkg_dir, patch, "CVE-2024-0001.patch", register=False, runner=runner
        )
        self.assertFalse(ok)
        self.assertIn("escapes the source tree", msg)
        self.assertEqual(calls, [])
        self.assertEqual(outside.read_text(encoding="utf-8"), "old\n")

    def test_internal_symlink_is_allowed(self):
        (self.pkg_dir / "src").mkdir()
        (self.pkg_dir / "src" / "a.c").write_text("old\n", encoding="utf-8")
        (self.pkg_dir / "alias.c").symlink_to("src/a.c")
        patch = SAFE_PATCH.replace("src/a.c", "alias.c")
        calls = []

        def runner(cmd, text):
            calls.append(cmd)
            return 0, "", ""

        ok, msg = cve_patch.apply_text(
            self.pkg_dir, patch, "CVE-2024-0001.patch", register=False, runner=runner
        )
        self.assertTrue(ok)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
