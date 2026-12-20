#!/usr/bin/env python3
"""Tests for cve_patch.auto_patch with the network calls stubbed."""

import json
import os
import socket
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


class TrackerCacheTest(unittest.TestCase):
    def test_bad_download_does_not_overwrite_valid_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            path = cache_dir / cve_patch.CACHE_NAME
            old_data = {"demo": {"CVE-2024-0001": {"releases": {}}}}
            old_text = json.dumps(old_data)
            path.write_text(old_text, encoding="utf-8")
            old_time = 1_000_000
            os.utime(path, (old_time, old_time))
            with mock.patch.object(cve_patch, "http_get", return_value=b"{bad json") as get_mock:
                tracker = cve_patch.load_tracker(cache_dir, max_age=10)
            get_mock.assert_called_once()
            self.assertEqual(tracker, old_data)
            self.assertEqual(path.read_text(encoding="utf-8"), old_text)

    def test_bad_download_without_cache_raises_oserror(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            with mock.patch.object(cve_patch, "http_get", return_value=b"not json"):
                with self.assertRaises(OSError):
                    cve_patch.load_tracker(cache_dir)
            self.assertFalse((cache_dir / cve_patch.CACHE_NAME).exists())

    def test_good_download_replaces_cache_without_leaving_temp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            tracker = {"demo": {"CVE-2024-0001": {"releases": {}}}}
            with mock.patch.object(
                cve_patch, "http_get", return_value=json.dumps(tracker).encode("utf-8")
            ):
                result = cve_patch.load_tracker(cache_dir, max_age=10)
            self.assertEqual(result, tracker)
            path = cache_dir / cve_patch.CACHE_NAME
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), tracker)
            self.assertEqual([p.name for p in cache_dir.iterdir()], [cve_patch.CACHE_NAME])

    def test_host_env_strips_api_key(self):
        with mock.patch.dict(os.environ, {"LLM_API_KEY": "secret", "KEEP": "yes"}):
            env = cve_patch._host_env()
        self.assertNotIn("LLM_API_KEY", env)
        self.assertEqual(env["KEEP"], "yes")


class OpenCvesReleaseTest(unittest.TestCase):
    TRACKER = {
        "demo": {
            "CVE-2024-0001": {
                "releases": {
                    "bookworm": {"status": "resolved", "fixed_version": "1.0-1"},
                    "trixie": {"status": "open"},
                }
            }
        }
    }

    def test_matching_release_does_not_use_old_fixed_version(self):
        # The old release has a lower fixed version, but trixie is still open.
        results = cve_patch.open_cves("demo", "2.0-1", self.TRACKER, release="trixie")
        self.assertEqual([r["cve"] for r in results], ["CVE-2024-0001"])
        self.assertIsNone(results[0]["fixed_version"])

    def test_matching_release_uses_its_fixed_version(self):
        tracker = {"demo": {"CVE-2024-0001": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "1.0-1"},
            "trixie": {"status": "resolved", "fixed_version": "3.0-1"},
        }}}}
        results = cve_patch.open_cves("demo", "2.0-1", tracker, release="trixie")
        self.assertEqual(results[0]["fixed_version"], "3.0-1")
        self.assertEqual(cve_patch.open_cves("demo", "3.0-1", tracker, release="trixie"), [])

    def test_unknown_release_falls_back_to_all_releases(self):
        results = cve_patch.open_cves("demo", "2.0-1", self.TRACKER, release="noble")
        self.assertEqual([r["cve"] for r in results], ["CVE-2024-0001"])
        self.assertIsNone(results[0]["fixed_version"])

    def test_unknown_release_all_resolved_below_version_is_fixed(self):
        tracker = {"demo": {"CVE-2024-0001": {"releases": {
            "bookworm": {"status": "resolved", "fixed_version": "1.0-1"},
            "trixie": {"status": "resolved", "fixed_version": "1.5-1"},
        }}}}
        results = cve_patch.open_cves("demo", "2.0-1", tracker, release="noble")
        self.assertEqual(results, [])

    def test_malformed_nested_tracker_data_is_skipped(self):
        tracker = {
            "demo": {
                "CVE-2024-0001": {"releases": ["bad"]},
                "CVE-2024-0002": {"releases": "bad"},
                "CVE-2024-0003": ["bad"],
                "CVE-2024-0004": {
                    "description": ["bad"],
                    "releases": {"trixie": ["bad"]},
                },
            }
        }
        results = cve_patch.open_cves("demo", "2.0-1", tracker, release="trixie")
        self.assertEqual(
            [entry["cve"] for entry in results],
            ["CVE-2024-0004", "CVE-2024-0002", "CVE-2024-0001"],
        )
        self.assertTrue(all(entry["fixed_version"] is None for entry in results))
        self.assertEqual(results[0]["description"], "")
        self.assertEqual(cve_patch.open_cves("demo", "2.0-1", {"demo": ["bad"]}, release="trixie"), [])
        self.assertEqual(cve_patch.open_cves("demo", "2.0-1", ["bad"], release="trixie"), [])

    def test_debian_release_reads_codename(self):
        with mock.patch.object(Path, "read_text", return_value="trixie/sid\n"):
            self.assertEqual(cve_patch.debian_release(), "trixie")
        with mock.patch.object(Path, "read_text", side_effect=OSError):
            self.assertIsNone(cve_patch.debian_release())


class CveStageSkipTest(unittest.TestCase):
    def test_cve_stage_skipped_when_version_is_unreadable(self):
        import contextlib
        import io
        from ryzen_pkg_agent import DebianOptimizerAgent, parse_args

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            agent = DebianOptimizerAgent(parse_args([
                "--package", "demo", "--default-flags", "--sandbox", "host", "--work-dir", str(work)
            ]))
            agent.pkg_work.mkdir(parents=True)
            agent.pkg_dir = work / "demo-1.0"
            agent.pkg_dir.mkdir()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                agent.check_cves()
            self.assertIn("CVE stage skipped", output.getvalue())
            self.assertIn("could not read the source version", output.getvalue())
            self.assertEqual(agent.state["stages"]["cves"], [])
            self.assertEqual(agent.state["stages"]["cve_gate"], {"applied": []})
            self.assertFalse(agent.state["cve_patched"])


class PartialPatchGroupTest(unittest.TestCase):
    def test_partial_group_is_not_reported_as_applied(self):
        tracker = {"demo": {"CVE-2024-0001": {"releases": {
            "trixie": {"status": "resolved", "fixed_version": "2.0-1"},
        }}}}
        patches = [
            ("CVE-2024-0001-a.patch", "patch a"),
            ("CVE-2024-0001-b.patch", "patch b"),
        ]
        results_seq = [
            (True, "applied (-p1)"),
            (False, "does not apply cleanly"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = Path(tmp) / "demo-1.0"
            pkg_dir.mkdir()
            with (
                mock.patch.object(cve_patch, "load_tracker", return_value=tracker),
                mock.patch.object(cve_patch, "debian_debian_tar", return_value=b"tar"),
                mock.patch.object(cve_patch, "patches_from_debian_tar", return_value=(patches, "")),
                mock.patch.object(cve_patch, "upstream_patch_urls", return_value=[]),
                mock.patch.object(cve_patch, "apply_text", side_effect=results_seq),
            ):
                results = cve_patch.auto_patch(
                    pkg_dir, "demo", "1.0-1", "", Path(tmp) / "cache", say=lambda _: None
                )
        result = results[0]
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["source"], "Debian 2.0-1 packaging")
        self.assertEqual(len(result["patches"]), 1)
        self.assertTrue(any("CVE-2024-0001-b.patch" in note for note in result["notes"]))


class UpstreamUrlTest(unittest.TestCase):
    def test_known_hosts_become_patch_urls(self):
        cases = {
            "https://github.com/foo/bar/commit/abc1234":
                "https://github.com/foo/bar/commit/abc1234.patch",
            "https://gitlab.freedesktop.org/foo/bar/commit/abc1234":
                "https://gitlab.freedesktop.org/foo/bar/commit/abc1234.diff",
            "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=abc1234":
                "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/patch/?id=abc1234",
            "https://cgit.freedesktop.org/mesa/mesa/commit/?id=abc1234":
                "https://cgit.freedesktop.org/mesa/mesa/patch/?id=abc1234",
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(cve_patch.to_patch_url(url), expected)

    def test_unknown_or_local_hosts_are_rejected(self):
        for url in (
            "https://evil.example/foo/commit/abc1234",
            "https://github.com.evil.example/foo/commit/abc1234",
            "https://notgithub.com/foo/commit/abc1234",
            "https://gitlab.local/foo/commit/abc1234",
            "http://github.com/foo/commit/abc1234",
            "http://127.0.0.1:8080/cgit/commit/abc1234",
            "https://github.com:8443/foo/commit/abc1234",
            "https://user@github.com/foo/commit/abc1234",
        ):
            with self.subTest(url=url):
                self.assertIsNone(cve_patch.to_patch_url(url))

    def test_tracker_page_links_are_filtered(self):
        page = (
            b'<a href="https://github.com/foo/bar/commit/abc1234">ok</a>'
            b'<a href="http://127.0.0.1:8080/cgit/commit/abc1234">local</a>'
            b'<a href="https://evil.example/foo/commit/abc1234">bad</a>'
        )
        with mock.patch.object(cve_patch, "http_get", return_value=page):
            urls = cve_patch.upstream_patch_urls("CVE-2024-0001")
        self.assertEqual(urls, ["https://github.com/foo/bar/commit/abc1234.patch"])


class PublicAddressTest(unittest.TestCase):
    def test_literal_and_local_names_are_blocked(self):
        with mock.patch.object(
            cve_patch.urllib.request, "build_opener", side_effect=AssertionError("network used")
        ):
            for url in (
                "http://127.0.0.1:8080/x",
                "http://[::1]:8080/x",
                "http://localhost/x",
                "http://10.0.0.5/x",
                "http://192.168.1.2/x",
                "http://169.254.169.254/latest/meta-data",
                "http://0.0.0.0/x",
                "http://[::ffff:127.0.0.1]/x",
                "file:///etc/passwd",
                "http://user:pass@example.com/x",
            ):
                with self.subTest(url=url):
                    self.assertFalse(cve_patch.url_is_public(url))
                    self.assertIsNone(cve_patch.http_get(url))

    def test_host_resolving_to_private_address_is_blocked(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]
        with (
            mock.patch.object(cve_patch.socket, "getaddrinfo", return_value=infos),
            mock.patch.object(
                cve_patch.urllib.request, "build_opener", side_effect=AssertionError("network used")
            ),
        ):
            self.assertFalse(cve_patch.url_is_public("https://tracker.example/x"))
            self.assertIsNone(cve_patch.http_get("https://tracker.example/x"))

    def test_host_with_any_private_address_is_blocked(self):
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        with mock.patch.object(cve_patch.socket, "getaddrinfo", return_value=infos):
            self.assertFalse(cve_patch.url_is_public("https://tracker.example/x"))

    def test_public_host_is_allowed(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        with mock.patch.object(cve_patch.socket, "getaddrinfo", return_value=infos):
            self.assertTrue(cve_patch.url_is_public("https://tracker.example/x"))

    def test_redirect_to_local_address_is_blocked(self):
        handler = cve_patch._PublicRedirectHandler()
        req = cve_patch.urllib.request.Request("https://github.com/x/commit/abc1234.patch")
        with self.assertRaises(cve_patch.urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://127.0.0.1:8080/admin")

    def test_connect_pins_checked_address_without_resolving_again(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        created = []

        class FakeSocket:
            def __init__(self, family, socktype, proto):
                self.connected = None
                created.append(self)

            def settimeout(self, timeout):
                pass

            def setsockopt(self, *args):
                pass

            def connect(self, address):
                self.connected = address

            def close(self):
                pass

        with (
            mock.patch.object(cve_patch.socket, "getaddrinfo", return_value=infos) as gai,
            mock.patch.object(cve_patch.socket, "socket", FakeSocket),
        ):
            conn = cve_patch._SafeHTTPConnection("tracker.example", 443)
            conn.connect()
        self.assertEqual(gai.call_count, 1)
        self.assertEqual(conn.sock.connected, ("93.184.216.34", 443))
        self.assertEqual(len(created), 1)

    def test_connect_rejects_private_address_before_socket(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with (
            mock.patch.object(cve_patch.socket, "getaddrinfo", return_value=infos),
            mock.patch.object(cve_patch.socket, "socket", side_effect=AssertionError("socket used")),
        ):
            with self.assertRaises(OSError):
                cve_patch._SafeHTTPConnection("rebind.example", 443).connect()

    def test_http_get_uses_safe_connection_handlers(self):
        handlers = []

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n=None):
                return b"ok"

        class FakeOpener:
            def open(self, req, timeout=None):
                return FakeResponse()

        def fake_build(*args):
            handlers.extend(args)
            return FakeOpener()

        with (
            mock.patch.object(cve_patch, "url_is_public", return_value=True),
            mock.patch.object(cve_patch.urllib.request, "build_opener", side_effect=fake_build),
        ):
            self.assertEqual(cve_patch.http_get("https://tracker.example/x"), b"ok")
        self.assertIn(cve_patch._SafeHTTPHandler, handlers)
        self.assertIn(cve_patch._SafeHTTPSHandler, handlers)

    def test_upstream_redirect_to_unknown_host_is_blocked(self):
        req = cve_patch.urllib.request.Request("https://github.com/x/commit/abc1234.patch")
        handler = cve_patch._PublicRedirectHandler(cve_patch.upstream_fetch_allowed)
        with self.assertRaises(cve_patch.urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/patch")
        with mock.patch.object(
            cve_patch.urllib.request, "build_opener", side_effect=AssertionError("network used")
        ):
            self.assertIsNone(cve_patch.http_get(
                "https://evil.example/patch", check=cve_patch.upstream_fetch_allowed
            ))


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
