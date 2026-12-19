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


if __name__ == "__main__":
    unittest.main()
