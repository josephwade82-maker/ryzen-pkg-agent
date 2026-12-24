#!/usr/bin/env python3
"""Fast unit tests for pure helpers and journal cleanup in ryzen_pkg_agent."""

import contextlib
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import check_chroot
import check_launchpad_fallback as lp
import check_releases
import cve_patch
import ryzen_pkg_agent
import verify_provenance
from ryzen_pkg_agent import (
    ChrootLock, CleanChroot, DebianOptimizerAgent, benchmark_pin_command, compare_samples,
    launchpad_api_url_allowed, launchpad_binary_digests,
    launchpad_deb_url_allowed, median_confidence_range,
    parse_apt_changes, parse_args, parse_dep_specs, parse_hyperfine_samples, sanitize_flags,
    temporary_apt_source_list,
)


class FakeUrlResponse:
    def __init__(self, data: bytes):
        self._file = io.BytesIO(data)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size: int = -1) -> bytes:
        return self._file.read(size)


def make_agent(pkg_dir: Path | None = None) -> DebianOptimizerAgent:
    agent = object.__new__(DebianOptimizerAgent)
    if pkg_dir is not None:
        agent.pkg_dir = pkg_dir
    return agent


class ParseAptChangesTest(unittest.TestCase):
    def test_finds_upgraded_and_removed_packages(self):
        output = (
            "Inst libtext-charwidth-perl (0.04-11build3 Ubuntu:24.04/noble [amd64])\n"
            "Inst zlib1g [1:1.3.dfsg-3.1ubuntu2.2] (1:1.3.dfsg-3.1ubuntu2.3 Ubuntu:24.04/noble-updates [amd64])\n"
            "Remv old-pkg [1.0]\n"
            "Inst cowsay:amd64 [3.0] (3.1 Ubuntu:24.04/noble [amd64])\n"
            "Conf zlib1g (1:1.3.dfsg-3.1ubuntu2.3 Ubuntu:24.04/noble-updates [amd64])\n"
        )
        self.assertEqual(parse_apt_changes(output), ["zlib1g", "old-pkg", "cowsay"])


class ParseDepSpecsTest(unittest.TestCase):
    def test_splits_packages_and_keeps_versions(self):
        self.assertEqual(
            parse_dep_specs("debhelper-compat (= 13) gcc make"),
            ["debhelper-compat (= 13)", "gcc", "make"],
        )

    def test_keeps_or_groups(self):
        self.assertEqual(
            parse_dep_specs("libfoo-dev (>= 1.2) | libbar-dev python3:any"),
            ["libfoo-dev (>= 1.2) | libbar-dev", "python3:any"],
        )

    def test_empty_text(self):
        self.assertEqual(parse_dep_specs("  \n"), [])


class TemporaryAptSourceListTest(unittest.TestCase):
    def test_archive_mirror_uses_security_host(self):
        text = temporary_apt_source_list("noble", "http://archive.ubuntu.com/ubuntu/")
        self.assertEqual(text.splitlines(), [
            "deb-src https://archive.ubuntu.com/ubuntu noble main universe restricted multiverse",
            "deb-src https://archive.ubuntu.com/ubuntu noble-updates main universe restricted multiverse",
            "deb-src https://security.ubuntu.com/ubuntu noble-security main universe restricted multiverse",
        ])

    def test_custom_mirror_is_used_for_all_suites(self):
        text = temporary_apt_source_list("resolute", "http://mirror.example/ubuntu")
        self.assertNotIn("archive.ubuntu.com", text)
        self.assertIn("deb-src https://mirror.example/ubuntu resolute-security", text)

    def test_security_host_checks_the_mirror_hostname_only(self):
        text = temporary_apt_source_list("noble", "https://mirror.example/archive.ubuntu.com")
        self.assertNotIn("security.ubuntu.com", text)
        self.assertIn("deb-src https://mirror.example/archive.ubuntu.com noble-security", text)


class FetchSourceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.work = self.tmp / "work"
        self.src = self.tmp / "demo-1.0"
        (self.src / "debian").mkdir(parents=True)
        (self.src / "debian" / "control").write_text("Source: demo\n\nPackage: demo\n")
        (self.src / "debian" / "changelog").write_text(
            "demo (1.0) noble; urgency=low\n\n -- Test <t@example.com>  Thu, 01 Jan 2026 00:00:00 +0000\n"
        )
        (self.src / "hello.txt").write_text("hi\n")

    def make_agent(self, *extra: str) -> DebianOptimizerAgent:
        return DebianOptimizerAgent(parse_args([
            "--package", "demo", "--work-dir", str(self.work),
            "--sandbox", "host", "--default-flags", *extra,
        ]))

    def test_local_source_dir_is_copied(self):
        agent = self.make_agent("--source-dir", str(self.src))
        with contextlib.redirect_stdout(io.StringIO()):
            agent.fetch_source()
        self.assertEqual(agent.pkg_dir, agent.pkg_work / "demo-1.0")
        self.assertEqual((agent.pkg_dir / "hello.txt").read_text(), "hi\n")
        self.assertEqual(agent.state["stages"]["fetch"]["method"], "local")
        (agent.pkg_dir / "hello.txt").write_text("changed\n")
        self.assertEqual((self.src / "hello.txt").read_text(), "hi\n")

    def test_local_source_parent_dir_is_found(self):
        agent = self.make_agent("--source-dir", str(self.tmp))
        with contextlib.redirect_stdout(io.StringIO()):
            agent.fetch_source()
        # self.tmp has one candidate (demo-1.0); work is not created yet.
        self.assertEqual(agent.pkg_dir.name, "demo-1.0")

    def test_local_source_name_must_match_package(self):
        (self.src / "debian" / "control").write_text("Source: other\n\nPackage: other\n")
        agent = self.make_agent("--source-dir", str(self.src))
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError) as ctx:
                agent.fetch_source()
        self.assertIn("source package other, not demo", str(ctx.exception))

    def test_local_source_inside_work_is_rejected(self):
        inner = self.work / "demo" / "src"
        (inner / "debian").mkdir(parents=True)
        (inner / "debian" / "control").write_text("Source: demo\n")
        agent = self.make_agent("--source-dir", str(inner))
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError) as ctx:
                agent.fetch_source()
        self.assertIn("outside the work directory", str(ctx.exception))
        self.assertTrue((inner / "debian" / "control").is_file())

    def test_apt_fetch_falls_back_to_temporary_source_list(self):
        agent = self.make_agent()
        calls = []
        sourcelists = []

        def fake_run(cmd, cwd=None, env=None, stdin_file=None, stdin_text=None):
            cmd = [str(c) for c in cmd]
            calls.append(cmd)
            if cmd == ["apt-get", "source", "demo"]:
                return 100, "", "E: You must put some 'deb-src' URIs in your sources.list"
            if len(cmd) == 3 and cmd[:2] == ["apt-get", "source"]:
                raise AssertionError("fallback should use the temporary options")
            if cmd[-1] == "update":
                opt = [a for a in cmd if a.startswith("Dir::Etc::sourcelist=")][0]
                sourcelist = Path(opt.split("=", 1)[1])
                sourcelists.append(sourcelist)
                self.assertTrue(sourcelist.is_file())
                self.assertIn("deb-src", sourcelist.read_text())
                self.assertTrue(any(a.startswith("Dir::State::lists=") for a in cmd))
                return 0, "Fetched lists", ""
            if len(cmd) > 3 and cmd[-2] == "source":
                cwd_path = Path(cwd)
                (cwd_path / "demo-1.0" / "debian").mkdir(parents=True)
                (cwd_path / "demo-1.0" / "debian" / "control").write_text("Source: demo\n")
                return 0, "Fetched source", ""
            raise AssertionError(f"unexpected command: {cmd}")

        with mock.patch("ryzen_pkg_agent.run", side_effect=fake_run):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                agent.fetch_source()
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0], ["apt-get", "source", "demo"])
        self.assertTrue(calls[1][-1] == "update")
        self.assertTrue(calls[2][-2:] == ["source", "demo"])
        self.assertEqual(agent.pkg_dir, agent.pkg_work / "demo-1.0")
        self.assertEqual(agent.state["stages"]["fetch"]["method"], "apt-temp-sources")
        self.assertIn("temporary APT source list", out.getvalue())
        self.assertFalse(sourcelists[0].exists())
        self.assertTrue((agent.pkg_work / "apt-source-update.log").is_file())

    def test_apt_failure_reports_both_errors_and_source_dir_hint(self):
        agent = self.make_agent()

        def fake_run(cmd, cwd=None, env=None, stdin_file=None, stdin_text=None):
            if cmd[-1] == "update":
                return 100, "", "update exploded"
            return 100, "", "no deb-src"

        with mock.patch("ryzen_pkg_agent.run", side_effect=fake_run):
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(RuntimeError) as ctx:
                    agent.fetch_source()
        message = str(ctx.exception)
        self.assertIn("no deb-src", message)
        self.assertIn("update exploded", message)
        self.assertIn("--source-dir", message)


class PackageNameValidationTest(unittest.TestCase):
    def test_parse_args_rejects_unsafe_package_names(self):
        for name in ("../escape", "nested/name", "Demo", ".hidden", "-bad", "a"):
            with self.subTest(name=name), contextlib.redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit):
                parse_args(["--package", name])

    def test_agent_rejects_unsafe_package_from_direct_args(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name) / "work"
        args = parse_args(["--package", "demo", "--work-dir", str(work)])
        args.package = "../escape"
        with self.assertRaisesRegex(RuntimeError, "Invalid package name"):
            DebianOptimizerAgent(args)
        self.assertFalse((Path(tmp.name) / "escape").exists())

    def test_valid_package_name_is_accepted(self):
        args = parse_args(["--package", "libstdc++6.1"])
        self.assertEqual(args.package, "libstdc++6.1")


STOCK_TIMES = [0.0030] * 10
TUNED_TIMES = [0.0025] * 10


class HyperfineJsonTest(unittest.TestCase):
    def test_schema_1_times_support_a_reliable_verdict(self):
        data = {"results": [
            {"command": "stock", "times": STOCK_TIMES,
             "mean": 0.0030, "stddev": 0.0002},
            {"command": "tuned", "times": TUNED_TIMES,
             "mean": 0.0025, "stddev": 0.0001},
        ]}
        samples = parse_hyperfine_samples(data)
        self.assertEqual(samples, {"stock": STOCK_TIMES, "tuned": TUNED_TIMES})
        result = compare_samples(samples["stock"], samples["tuned"])
        self.assertTrue(result["reliable"])
        self.assertFalse(result["noisy"])
        self.assertEqual(result["verdict"], "faster")

    def test_schema_2_names_and_measurements_support_a_reliable_verdict(self):
        # Shape of hyperfine 2.0.0 --export-json output.
        data = {
            "schema_version": 2,
            "primary_metric": "time_wall_clock",
            "results": [
                {
                    "command": "./stock --version",
                    "name": "stock",
                    "measurements": [
                        {"time_wall_clock": {"value": value, "unit": "second"}}
                        for value in STOCK_TIMES
                    ],
                    "summary": {"time_wall_clock": {
                        "unit": "second", "count": 10,
                        "mean": 0.0030, "stddev": 0.0002,
                    }},
                },
                {
                    "command": "PATH=/tmp/tuned:$PATH ./stock --version",
                    "name": "tuned",
                    "measurements": [
                        {"time_wall_clock": {"value": value, "unit": "second"}}
                        for value in TUNED_TIMES
                    ],
                    "summary": {"time_wall_clock": {
                        "unit": "second", "count": 10,
                        "mean": 0.0025, "stddev": 0.0001,
                    }},
                },
            ],
        }
        samples = parse_hyperfine_samples(data)
        self.assertEqual(samples, {"stock": STOCK_TIMES, "tuned": TUNED_TIMES})
        result = compare_samples(samples["stock"], samples["tuned"])
        self.assertTrue(result["reliable"])
        self.assertFalse(result["noisy"])
        self.assertEqual(result["verdict"], "faster")

    def test_schema_2_without_name_uses_command(self):
        data = {
            "schema_version": 2,
            "results": [{
                "command": "stock",
                "measurements": [
                    {"time_wall_clock": {"value": 0.002, "unit": "second"}},
                ],
                "summary": {"time_wall_clock": {"mean": 0.002, "stddev": None}},
            }],
        }
        self.assertEqual(parse_hyperfine_samples(data), {"stock": [0.002]})


class CheckChrootPackagesTest(unittest.TestCase):
    @staticmethod
    def status(*packages):
        return "\n\n".join(
            f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}"
            for name, version in packages
        ) + "\n"

    def test_package_diff_reports_added_removed_and_changed(self):
        before = {"foo:amd64": "install ok installed 1.0", "bar:amd64": "install ok installed 2.0"}
        after = {"foo:amd64": "install ok installed 1.1", "baz:amd64": "install ok installed 3.0"}
        diff = check_chroot.package_diff(before, after)
        self.assertIn("added: baz:amd64", diff)
        self.assertIn("removed: bar:amd64", diff)
        self.assertIn("changed: foo:amd64: install ok installed 1.0 -> install ok installed 1.1", diff)

    def run_main(self, work, root, argv, fake_check, tools=None):
        output = io.StringIO()
        with mock.patch.object(check_chroot, "CHECKS", (("fake", "fake_check.py", False),)), \
             mock.patch.object(check_chroot.subprocess, "run", side_effect=fake_check), \
             mock.patch.object(check_chroot, "tool_versions", return_value=tools or {"python": "3.12"}), \
             mock.patch.object(sys, "argv", [
                 "check_chroot.py", "--work-dir", str(work), "--sysroot", str(root), *argv,
             ]), contextlib.redirect_stdout(output):
            rc = check_chroot.main()
        return rc, output.getvalue()

    def test_main_fails_when_a_check_leaves_a_package(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        root = work / "sysroot" / "noble-amd64"
        status = root / "var" / "lib" / "dpkg" / "status"
        status.parent.mkdir(parents=True)
        status.write_text(self.status(("foo", "1.0")), encoding="utf-8")
        (root / ".ryzen-chroot").touch()
        report_path = work / "report.json"

        def fake_check(cmd, **kwargs):
            status.write_text(self.status(("foo", "1.0"), ("leftover", "1.0")), encoding="utf-8")
            return SimpleNamespace(returncode=0)

        rc, output = self.run_main(work, root, ["--report", str(report_path)], fake_check)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL: dirty chroot after fake: package list changed", output)
        self.assertIn("added: leftover:amd64", output)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed"], ["fake"])
        self.assertEqual(report["tools"], {"python": "3.12"})
        check = report["checks"][0]
        self.assertEqual(check["name"], "fake")
        self.assertFalse(check["ok"])
        self.assertEqual(check["returncode"], 0)
        self.assertGreaterEqual(check["seconds"], 0)
        self.assertEqual(check["dirty_paths"], [])
        self.assertIn("added: leftover:amd64", " ".join(check["package_changes"]))

    def test_report_records_dirty_paths(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        root = work / "sysroot" / "noble-amd64"
        (root / "var" / "lib" / "dpkg").mkdir(parents=True)
        (root / "var" / "lib" / "dpkg" / "status").write_text(self.status(), encoding="utf-8")
        (root / ".ryzen-chroot").touch()
        journal = root / check_chroot.JOURNAL
        report_path = work / "report.json"

        def fake_check(cmd, **kwargs):
            journal.write_text("{}\n", encoding="utf-8")
            return SimpleNamespace(returncode=0)

        rc, output = self.run_main(work, root, ["--report", str(report_path)], fake_check)
        self.assertEqual(rc, 1)
        self.assertIn("dirty chroot", output)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        check = report["checks"][0]
        self.assertEqual(check["dirty_paths"], [str(journal)])
        self.assertFalse(check["ok"])
        self.assertIn("python", report["tools"])


class CheckReleasesListTest(unittest.TestCase):
    def test_supported_releases_are_not_past_end_of_life(self):
        stale = check_releases.stale_releases()
        self.assertEqual(
            stale, [],
            "Remove stale Ubuntu releases from SUPPORTED_RELEASES in check_releases.py "
            "(source: https://wiki.ubuntu.com/Releases or distro-info-data)",
        )

    def test_stale_release_is_reported_after_end_of_life(self):
        self.assertEqual(check_releases.stale_releases(date(2027, 6, 30)), [])
        self.assertEqual(check_releases.stale_releases(date(2027, 8, 1)), ["stonking"])
        self.assertEqual(
            check_releases.stale_releases(date(2031, 4, 1)),
            ["noble", "resolute", "stonking"],
        )


class CheckReleasesReportTest(unittest.TestCase):
    def run_main(self, work, report_path, rc):
        chroot = SimpleNamespace(root=work / "sysroot" / "noble-amd64")

        def fake_run_checks(chroot_obj, series, arch, run_dir, check_report):
            check_report.parent.mkdir(parents=True, exist_ok=True)
            check_report.write_text(json.dumps({
                "ok": rc == 0,
                "checks": [{
                    "name": "fake check", "ok": rc == 0, "seconds": 1.25,
                    "dirty_paths": ["/tmp/sysroot/.ryzen-build-deps.json"] if rc else [],
                }],
            }), encoding="utf-8")
            return rc

        output = io.StringIO()
        with mock.patch.object(check_releases, "prepare_chroot", return_value=(chroot, False)), \
             mock.patch.object(check_releases, "run_checks", side_effect=fake_run_checks), \
             mock.patch.object(check_releases, "tool_versions", return_value={"python": "3.12"}), \
             mock.patch.object(sys, "argv", [
                 "check_releases.py", "--work-dir", str(work), "--releases", "noble",
                 "--arch", "native", "--report", str(report_path),
             ]), contextlib.redirect_stdout(output):
            result = check_releases.main()
        return result, json.loads(report_path.read_text(encoding="utf-8"))

    def test_release_report_embeds_checks_and_tools(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        report_path = work / "report.json"
        rc, report = self.run_main(work, report_path, 0)
        self.assertEqual(rc, 0)
        self.assertTrue(report["ok"])
        self.assertEqual(report["tools"], {"python": "3.12"})
        release = report["releases"][0]
        self.assertEqual(release["series"], "noble")
        self.assertTrue(release["ok"])
        self.assertGreaterEqual(release["seconds"], 0)
        self.assertEqual(release["dirty_paths"], [])
        self.assertEqual(release["checks"][0]["name"], "fake check")
        self.assertEqual(release["checks"][0]["seconds"], 1.25)
        self.assertTrue(Path(release["run_dir"]).is_dir())
        self.assertIn("disk_use", report)
        self.assertIn("work_bytes", report["disk_use"])
        self.assertIn("sysroot_bytes", report["disk_use"])
        self.assertIn("runs_bytes", report["disk_use"])

    def test_release_report_marks_failure_and_dirty_paths(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        report_path = work / "report.json"
        rc, report = self.run_main(work, report_path, 1)
        self.assertEqual(rc, 1)
        self.assertFalse(report["ok"])
        self.assertEqual(report["failed"], ["noble"])
        release = report["releases"][0]
        self.assertFalse(release["ok"])
        self.assertEqual(release["dirty_paths"], ["/tmp/sysroot/.ryzen-build-deps.json"])


class CheckReleasesCleanupTest(unittest.TestCase):
    def make_work(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_cleans_old_and_selected_chroots_and_runs(self):
        work = self.make_work()
        old_chroot = work / "sysroot" / "plucky-amd64"
        noble_chroot = work / "sysroot" / "noble-amd64"
        stonking_chroot = work / "sysroot" / "stonking-amd64"
        for path in (old_chroot, noble_chroot, stonking_chroot):
            path.mkdir(parents=True)
            (path / "file").write_text("x", encoding="utf-8")
        lock = work / "sysroot" / ".stonking-amd64.lock"
        lock.write_text("lock", encoding="utf-8")
        old_run = work / "runs" / "plucky-native" / "20260101T000000000000Z"
        stonking_run = work / "runs" / "stonking-native" / "20260101T000000000000Z"
        old_run.mkdir(parents=True)
        stonking_run.mkdir(parents=True)

        self.assertEqual(check_releases.cleanup_old_chroots(work, "amd64"), [old_chroot])
        self.assertEqual(check_releases.cleanup_old_runs(work), [work / "runs" / "plucky-native"])
        self.assertEqual(check_releases.clean_release_artifacts(work, "stonking"),
                         [stonking_chroot, work / "runs" / "stonking-native"])
        self.assertFalse(old_chroot.exists())
        self.assertFalse((work / "runs" / "plucky-native").exists())
        self.assertFalse(stonking_chroot.exists())
        self.assertFalse(lock.exists())
        self.assertTrue(noble_chroot.exists())
        self.assertFalse((work / "runs" / "stonking-native").exists())

    def test_keep_runs_retains_newest_folders(self):
        work = self.make_work()
        base = work / "runs" / "noble-native"
        stamps = ["20260101T000000000000Z", "20260102T000000000000Z", "20260103T000000000000Z"]
        for stamp in stamps:
            (base / stamp).mkdir(parents=True)
        (base / "good").mkdir()

        removed = check_releases.prune_run_folders(work, 2)
        self.assertEqual(removed, [base / stamps[0]])
        self.assertTrue((base / stamps[1]).is_dir())
        self.assertTrue((base / stamps[2]).is_dir())
        self.assertTrue((base / "good").is_dir())
        check_releases.prune_run_folders(work, 0)
        self.assertFalse((base / stamps[1]).exists())
        self.assertFalse((base / stamps[2]).exists())

    def test_keep_chroots_protects_selected_releases(self):
        work = self.make_work()
        oldest = work / "sysroot" / "noble-amd64"
        middle = work / "sysroot" / "resolute-amd64"
        selected = work / "sysroot" / "stonking-amd64"
        for index, path in enumerate((oldest, middle, selected)):
            path.mkdir(parents=True)
            os.utime(path, (1000 + index, 1000 + index))
        lock = work / "sysroot" / ".noble-amd64.lock"
        lock.write_text("lock", encoding="utf-8")

        removed = check_releases.prune_chroots(work, {"stonking-amd64"}, 1)
        self.assertEqual(removed, [oldest])
        self.assertTrue(middle.is_dir())
        self.assertTrue(selected.is_dir())
        self.assertFalse(lock.exists())

    def test_disk_summary_counts_chroots_runs_and_prints_sizes(self):
        work = self.make_work()
        chroot = work / "sysroot" / "noble-amd64"
        chroot.mkdir(parents=True)
        (chroot / "file").write_bytes(b"a" * 2048)
        run = work / "runs" / "noble-native" / "20260101T000000000000Z"
        run.mkdir(parents=True)
        (run / "file").write_bytes(b"b" * 512)

        summary = check_releases.disk_summary(work)
        self.assertEqual(summary["chroots"]["noble-amd64"], 2048)
        self.assertEqual(summary["sysroot_bytes"], 2048)
        self.assertEqual(summary["runs"]["noble-native"], 512)
        self.assertEqual(summary["runs_bytes"], 512)
        self.assertEqual(summary["work_bytes"], 2560)
        self.assertGreaterEqual(summary["free_bytes"], 0)
        self.assertEqual(check_releases.human_size(1024), "1.0 KiB")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            check_releases.print_disk_summary(work, summary)
        text = output.getvalue()
        self.assertIn("noble-amd64: 2.0 KiB", text)
        self.assertIn("noble-native: 512 B", text)


class ProvenanceManifestTest(unittest.TestCase):
    def make_agent_with_build(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        pkg_work = root / "work" / "demo"
        pkg_dir = pkg_work / "demo-1.0"
        (pkg_dir / "debian").mkdir(parents=True)
        (pkg_dir / "debian" / "changelog").write_text(
            "demo (1.0) noble; urgency=low\n", encoding="utf-8"
        )
        deb = pkg_work / "demo_1.0_amd64.deb"
        deb.write_bytes(b"debdata")
        agent = make_agent(pkg_dir)
        agent.pkg = "demo"
        agent.arch = "native"
        agent.host = "Test Host"
        agent.pkg_work = pkg_work
        agent.linker_flag = "-fuse-ld=mold"
        agent.args = parse_args(["--package", "demo", "--pgo-workload", "demo-workload"])
        agent.plan = {
            "extra_cflags": "-fno-plt", "extra_ldflags": "", "rustflags": "",
            "use_pgo": True, "notes": "test plan",
        }
        agent.state = {
            "tuned": True,
            "stages": {
                "build": {"ok": True, "pgo": True},
                "cves": [
                    {"cve": "CVE-2026-1", "status": "applied", "source": "debian",
                     "patches": ["a.patch"], "fixed_version": "1.1"},
                    {"cve": "CVE-2026-2", "status": "conflict", "source": "debian",
                     "patches": [], "fixed_version": None},
                ],
                "local_cve_patches": [
                    {"name": "CVE-2026-3.patch", "applied": True, "message": "applied"},
                    {"name": "bad.patch", "applied": False, "message": "skipped"},
                ],
                "cve_gate": {"applied": ["CVE-2026-1", "CVE-2026-3.patch"]},
                "benchmark": {"verdict": "faster", "change_percent": -10.0},
            },
        }
        self.deb = deb
        return agent

    def fake_deb_run(self, cmd, **kwargs):
        self.assertEqual(cmd[:2], ["dpkg-deb", "-f"])
        return 0, "Package: demo\nVersion: 1.0\nArchitecture: amd64\n", ""

    def test_manifest_has_checksums_versions_cves_flags_and_benchmark(self):
        agent = self.make_agent_with_build()
        with mock.patch.object(ryzen_pkg_agent, "run", side_effect=self.fake_deb_run):
            manifest = agent.provenance_manifest()
        self.assertEqual(manifest["schema"], 1)
        self.assertEqual(manifest["package"], "demo")
        self.assertEqual(manifest["source_version"], "1.0")
        self.assertEqual(manifest["host"], "Test Host")
        self.assertTrue(manifest["generated_at"].endswith("Z"))
        artifact = manifest["artifacts"][0]
        self.assertEqual(artifact["filename"], "demo_1.0_amd64.deb")
        self.assertEqual(artifact["sha256"], hashlib.sha256(b"debdata").hexdigest())
        self.assertEqual(artifact["size"], 7)
        self.assertEqual(artifact["package"], "demo")
        self.assertEqual(artifact["version"], "1.0")
        self.assertEqual(artifact["architecture"], "amd64")
        cves = manifest["cve_patches"]
        self.assertEqual(cves["applied"], ["CVE-2026-1", "CVE-2026-3.patch"])
        self.assertEqual([item["cve"] for item in cves["official"]], ["CVE-2026-1"])
        self.assertEqual(cves["official"][0]["patches"], ["a.patch"])
        self.assertEqual([item["name"] for item in cves["local"]], ["CVE-2026-3.patch"])
        flags = manifest["build_flags"]
        self.assertEqual(flags["arch"], "native")
        self.assertIn("-march=native", flags["cflags"])
        self.assertIn("-fno-plt", flags["cflags"])
        self.assertEqual(flags["linker"], "-fuse-ld=mold")
        self.assertEqual(flags["plan"]["notes"], "test plan")
        self.assertTrue(flags["pgo_build"])
        self.assertEqual(flags["pgo_workload"], "demo-workload")
        self.assertEqual(manifest["benchmark"]["verdict"], "faster")

    def test_write_manifest_and_missing_deb(self):
        agent = self.make_agent_with_build()
        with mock.patch.object(ryzen_pkg_agent, "run", side_effect=self.fake_deb_run):
            path = agent.write_provenance_manifest()
        self.assertEqual(path, agent.pkg_work / "provenance.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["artifacts"][0]["package"], "demo")
        self.assertEqual(ryzen_pkg_agent.sha256_file(self.deb),
                         hashlib.sha256(b"debdata").hexdigest())
        self.deb.unlink()
        with self.assertRaises(RuntimeError):
            agent.provenance_manifest()


class SecretRedactionTest(unittest.TestCase):
    SECRET = "sk-test-secret-9f8e7d6c5b4a"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"LLM_API_KEY": self.SECRET})
        env.start()
        self.addCleanup(env.stop)

    def make_build_agent(self):
        pkg_work = self.root / "work" / "demo"
        pkg_dir = pkg_work / "demo-1.0"
        (pkg_dir / "debian").mkdir(parents=True)
        (pkg_dir / "debian" / "changelog").write_text(
            "demo (1.0) noble; urgency=low\n", encoding="utf-8"
        )
        agent = make_agent(pkg_dir)
        agent.pkg = "demo"
        agent.arch = "native"
        agent.host = "Test Host"
        agent.pkg_work = pkg_work
        agent.llm = ryzen_pkg_agent.LLM()
        agent.linker_flag = ""
        agent.plan = dict(ryzen_pkg_agent.DEFAULT_PLAN)
        agent.state = {"package": "demo", "arch": "native", "tuned": None, "stages": {}}
        agent.args = parse_args(["--package", "demo", "--sandbox", "host"])
        return agent

    def test_state_logs_and_manifest_redact_secret(self):
        agent = self.make_build_agent()
        agent.state["stages"]["plan"] = {"notes": f"key is {self.SECRET}"}
        agent.state["stages"]["benchmark"] = {"error": f"Bearer {self.SECRET}"}
        agent.plan["notes"] = f"plan uses {self.SECRET}"
        agent.save_state()
        state_text = (agent.pkg_work / "state.json").read_text(encoding="utf-8")
        self.assertNotIn(self.SECRET, state_text)
        self.assertIn("[REDACTED]", state_text)

        log = agent.pkg_work / "build-1.log"
        agent.write_redacted_text(log, f"compiler output {self.SECRET}\n")
        log_text = log.read_text(encoding="utf-8")
        self.assertNotIn(self.SECRET, log_text)
        self.assertIn("[REDACTED]", log_text)

        deb = agent.pkg_work / "demo_1.0_amd64.deb"
        deb.write_bytes(b"debdata")

        def fake_run(cmd, **kwargs):
            return 0, "Package: demo\nVersion: 1.0\nArchitecture: amd64\n", ""

        with mock.patch.object(ryzen_pkg_agent, "run", side_effect=fake_run):
            manifest_path = agent.write_provenance_manifest()
        manifest_text = manifest_path.read_text(encoding="utf-8")
        self.assertNotIn(self.SECRET, manifest_text)
        self.assertIn("[REDACTED]", manifest_text)

    def test_host_build_env_strips_api_key(self):
        agent = self.make_build_agent()
        agent.chroot = None
        with mock.patch.dict(os.environ, {"LLM_API_KEY": self.SECRET, "HOST_KEEP_VAR": "yes"}):
            env = agent.build_env()
        self.assertNotIn("LLM_API_KEY", env)
        self.assertEqual(env["HOST_KEEP_VAR"], "yes")

    def test_host_test_env_strips_api_key(self):
        agent = self.make_build_agent()
        agent.chroot = None
        agent.args.test_cmd = "true"
        agent._build_cache_key = None
        with mock.patch.dict(os.environ, {"LLM_API_KEY": self.SECRET, "HOST_KEEP_VAR": "yes"}), \
             mock.patch.object(ryzen_pkg_agent, "run", return_value=(0, "PASS: ok\n", "")) as run_mock, \
             contextlib.redirect_stdout(io.StringIO()):
            agent.run_tests()
        run_env = run_mock.call_args.kwargs["env"]
        self.assertNotIn("LLM_API_KEY", run_env)
        self.assertEqual(run_env["HOST_KEEP_VAR"], "yes")
        self.assertTrue(agent.state["stages"]["tests"]["ok"])

    def test_error_output_and_llm_error_redact_secret(self):
        def noisy_run(agent):
            print(f"normal output contains {self.SECRET}")
            raise RuntimeError(f"LLM HTTP 401: bad key {self.SECRET}")

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(ryzen_pkg_agent.DebianOptimizerAgent, "run", noisy_run), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = ryzen_pkg_agent.main([
                "--package", "demo", "--sandbox", "host", "--work-dir", str(self.root / "run"),
            ])
        self.assertEqual(rc, 1)
        self.assertNotIn(self.SECRET, stdout.getvalue())
        self.assertNotIn(self.SECRET, stderr.getvalue())
        self.assertIn("[REDACTED]", stdout.getvalue())
        self.assertIn("[REDACTED]", stderr.getvalue())

        llm = ryzen_pkg_agent.LLM()
        error = urllib.error.HTTPError(
            "https://example.test/v1/chat/completions", 401, "Unauthorized", {},
            io.BytesIO(f"bad key {self.SECRET}".encode("utf-8")),
        )
        with mock.patch.object(llm, "_open", side_effect=error):
            with self.assertRaises(RuntimeError) as ctx:
                llm.chat("system", "user")
        self.assertNotIn(self.SECRET, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    def test_host_commands_strip_api_key_by_default(self):
        proc = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.dict(os.environ, {"LLM_API_KEY": self.SECRET, "HOST_KEEP_VAR": "yes"}), \
             mock.patch.object(ryzen_pkg_agent.subprocess, "run", return_value=proc) as sub_mock:
            rc, _, _ = ryzen_pkg_agent.run(["true"])
        self.assertEqual(rc, 0)
        env = sub_mock.call_args.kwargs["env"]
        self.assertNotIn("LLM_API_KEY", env)
        self.assertEqual(env["HOST_KEEP_VAR"], "yes")

    def test_subprocess_output_and_reports_redact_secret(self):
        proc = mock.Mock(returncode=0, stdout=f"stdout {self.SECRET}",
                         stderr=f"stderr {self.SECRET}")
        with mock.patch.object(ryzen_pkg_agent.subprocess, "run", return_value=proc):
            rc, out, err = ryzen_pkg_agent.run(["echo"])
        self.assertEqual(rc, 0)
        self.assertNotIn(self.SECRET, out)
        self.assertNotIn(self.SECRET, err)
        self.assertIn("[REDACTED]", out)
        self.assertIn("[REDACTED]", err)

        report_path = self.root / "report.json"
        check_chroot.write_report(report_path, {
            "error": f"Bearer {self.SECRET}",
            "checks": [{"dirty_paths": [f"/tmp/{self.SECRET}"]}],
        })
        text = report_path.read_text(encoding="utf-8")
        self.assertNotIn(self.SECRET, text)
        self.assertIn("[REDACTED]", text)
        self.assertEqual(json.loads(text)["checks"][0]["dirty_paths"], ["/tmp/[REDACTED]"])


class StageCacheTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.pkg_work = self.work / "demo"
        self.pkg_dir = self.pkg_work / "demo-1.0"
        (self.pkg_dir / "debian").mkdir(parents=True)
        (self.pkg_dir / "debian" / "changelog").write_text(
            "demo (1.0) noble; urgency=low\n", encoding="utf-8"
        )
        (self.pkg_dir / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
        self.agent = make_agent(self.pkg_dir)
        self.agent.pkg = "demo"
        self.agent.arch = "native"
        self.agent.host = "Test Host"
        self.agent.work = self.work
        self.agent.pkg_work = self.pkg_work
        self.agent.llm = SimpleNamespace(key="")
        self.agent.args = parse_args(["--package", "demo", "--sandbox", "host"])
        self.agent.plan = dict(ryzen_pkg_agent.DEFAULT_PLAN)
        self.agent.linker_flag = ""
        self.agent.success_log = None
        self.agent.state = {"stages": {}}
        self.agent._build_cache_key = None

    def test_build_cache_roundtrip_and_source_change_invalidates_key(self):
        key = self.agent.build_cache_key()
        (self.pkg_dir / "built.o").write_bytes(b"built object")
        deb = self.pkg_work / "demo_1.0_amd64.deb"
        deb.write_bytes(b"debdata")
        patch = self.pkg_work / "ai_fix_1.patch"
        patch.write_text("repair diff\n", encoding="utf-8")
        log = self.pkg_work / "build-2.log"
        log.write_text("build ok\n", encoding="utf-8")
        self.agent.success_log = log
        self.agent.state["stages"]["build"] = {"ok": True, "attempts": 2}
        self.agent.save_build_cache(key)

        shutil.rmtree(self.pkg_work)
        self.pkg_work.mkdir()
        self.pkg_dir.mkdir()
        (self.pkg_dir / "main.c").write_text("fresh source\n", encoding="utf-8")
        self.agent.success_log = None
        self.agent.state = {"stages": {}}
        self.assertTrue(self.agent.restore_build_cache(key))
        self.assertTrue((self.pkg_work / deb.name).is_file())
        self.assertTrue((self.pkg_dir / "built.o").is_file())
        self.assertTrue((self.pkg_work / patch.name).is_file())
        self.assertTrue((self.pkg_work / "build-2.log").is_file())
        self.assertEqual(self.agent.success_log, self.pkg_work / "build-2.log")
        build = self.agent.state["stages"]["build"]
        self.assertTrue(build["cached"])
        self.assertEqual(build["attempts"], 2)

        key2 = self.agent.build_cache_key()
        (self.pkg_dir / "main.c").write_text("changed source\n", encoding="utf-8")
        self.assertNotEqual(self.agent.build_cache_key(), key2)

    def test_build_cache_key_ignores_plan_notes(self):
        self.agent.plan["notes"] = "first note from the LLM"
        first = self.agent.build_cache_key()
        self.agent.plan["notes"] = "new note with the same build flags"
        self.assertEqual(self.agent.build_cache_key(), first)
        self.agent.plan["extra_cflags"] = "-fno-plt"
        self.assertNotEqual(self.agent.build_cache_key(), first)

    def test_build_cache_key_includes_builder(self):
        self.agent.args.builder = "dpkg"
        dpkg_key = self.agent.build_cache_key()
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/sbuild"):
            self.agent.args.builder = "sbuild"
            sbuild_key = self.agent.build_cache_key()
        self.assertNotEqual(dpkg_key, sbuild_key)

    def test_build_cache_key_includes_sandbox_identity(self):
        versions = {"gcc": "13.2", "sbuild": "0.91"}
        with mock.patch.object(self.agent, "toolchain_versions", return_value=versions):
            base = self.agent.build_cache_key()
            self.agent.series = "resolute"
            self.assertNotEqual(self.agent.build_cache_key(), base)
            self.agent.series = "noble"
            self.agent.chroot = SimpleNamespace(root=Path("/sysroot/a"), series="noble")
            chroot_a = self.agent.build_cache_key()
            self.assertNotEqual(chroot_a, base)
            self.agent.chroot = SimpleNamespace(root=Path("/sysroot/b"), series="noble")
            self.assertNotEqual(self.agent.build_cache_key(), chroot_a)
            self.agent.chroot = None

    def test_build_cache_key_includes_compiler_and_sbuild_versions(self):
        with mock.patch.object(self.agent, "toolchain_versions",
                               return_value={"gcc": "13.2", "sbuild": "0.91"}):
            base = self.agent.build_cache_key()
        with mock.patch.object(self.agent, "toolchain_versions",
                               return_value={"gcc": "14.1", "sbuild": "0.91"}):
            self.assertNotEqual(self.agent.build_cache_key(), base)
        with mock.patch.object(self.agent, "toolchain_versions",
                               return_value={"gcc": "13.2", "sbuild": "0.92"}):
            self.assertNotEqual(self.agent.build_cache_key(), base)

    def test_build_cache_rejects_corrupt_package_and_removes_entry(self):
        key = self.agent.build_cache_key()
        deb = self.pkg_work / "demo_1.0_amd64.deb"
        deb.write_bytes(b"debdata")
        self.agent.save_build_cache(key)
        cached_deb = self.agent.cache_root() / key / "build" / "debs" / deb.name
        cached_deb.write_bytes(b"corrupt")
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse((self.agent.cache_root() / key).exists())

    def test_build_cache_rejects_symlinked_cached_package(self):
        key = self.agent.build_cache_key()
        deb = self.pkg_work / "demo_1.0_amd64.deb"
        deb.write_bytes(b"debdata")
        self.agent.save_build_cache(key)
        cached_deb = self.agent.cache_root() / key / "build" / "debs" / deb.name
        outside = self.root / "outside.deb"
        shutil.move(cached_deb, outside)
        cached_deb.symlink_to(outside)
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse((self.agent.cache_root() / key).exists())
        self.assertTrue(outside.is_file())

    def test_build_cache_rejects_symlinked_entry(self):
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        self.agent.save_build_cache(key)
        entry = self.agent.cache_root() / key / "build"
        outside = self.root / "outside-build"
        shutil.move(entry, outside)
        entry.symlink_to(outside, target_is_directory=True)
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse(entry.is_symlink())
        self.assertFalse((self.agent.cache_root() / key).exists())
        self.assertTrue(outside.is_dir())

    def test_build_cache_rejects_corrupt_source_and_removes_entry(self):
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        self.agent.save_build_cache(key)
        cached_source = self.agent.cache_root() / key / "build" / "source" / "main.c"
        cached_source.write_text("corrupt source\n", encoding="utf-8")
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse((self.agent.cache_root() / key).exists())

    def test_build_cache_rejects_old_entry_without_checksums(self):
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        self.agent.save_build_cache(key)
        meta_path = self.agent.cache_root() / key / "build" / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta.pop("checksums", None)
        meta.pop("source_hash", None)
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse((self.agent.cache_root() / key).exists())

    def test_build_cache_rejects_missing_cached_file(self):
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        log = self.pkg_work / "build-1.log"
        log.write_text("build ok\n", encoding="utf-8")
        self.agent.success_log = log
        self.agent.save_build_cache(key)
        cached_log = self.agent.cache_root() / key / "build" / "build.log"
        cached_log.unlink()
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse((self.agent.cache_root() / key).exists())

    def test_build_cache_rejects_damaged_build_log(self):
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        log = self.pkg_work / "build-1.log"
        log.write_text("build ok\n", encoding="utf-8")
        self.agent.success_log = log
        self.agent.save_build_cache(key)
        cached_log = self.agent.cache_root() / key / "build" / "build.log"
        cached_log.write_text("damaged build log\n", encoding="utf-8")
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse((self.agent.cache_root() / key).exists())

    def test_build_cache_rejects_unsafe_build_log_name(self):
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        log = self.pkg_work / "build-1.log"
        log.write_text("build ok\n", encoding="utf-8")
        self.agent.success_log = log
        self.agent.save_build_cache(key)
        meta_path = self.agent.cache_root() / key / "build" / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["build_log"] = "../escaped.log"
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        escaped = self.work / "escaped.log"
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse(escaped.exists())
        self.assertFalse((self.agent.cache_root() / key).exists())

    def test_build_cache_rejects_damaged_patch(self):
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        patch = self.pkg_work / "ai_fix_1.patch"
        patch.write_text("repair diff\n", encoding="utf-8")
        self.agent.save_build_cache(key)
        cached_patch = self.agent.cache_root() / key / "build" / "patches" / patch.name
        cached_patch.write_text("damaged patch\n", encoding="utf-8")
        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse((self.agent.cache_root() / key).exists())

    def test_build_cache_prunes_old_keys(self):
        self.agent.args = parse_args([
            "--package", "demo", "--sandbox", "host", "--cache-keep", "2"
        ])
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        old_key, keep_key, new_key = "a" * 64, "b" * 64, "c" * 64
        for key, stamp in ((old_key, 1_000_000), (keep_key, 2_000_000)):
            self.agent.save_build_cache(key)
            os.utime(self.agent.cache_root() / key, ns=(stamp, stamp))
        self.agent.save_build_cache(new_key)
        root = self.agent.cache_root()
        self.assertTrue((root / new_key / "build" / "meta.json").is_file())
        self.assertTrue((root / keep_key / "build" / "meta.json").is_file())
        self.assertFalse((root / old_key).exists())
        self.assertEqual(sorted(path.name for path in root.iterdir()), sorted([keep_key, new_key]))

    def test_cache_prunes_leftover_hidden_temp_dirs(self):
        root = self.agent.cache_root()
        key_dir = root / ("a" * 64)
        keep_dir = root / ("b" * 64)
        (keep_dir / "build").mkdir(parents=True)
        temp_dirs = [
            key_dir / ".build-tmp-2",
            key_dir / "tests" / f".{'c' * 64}.tmp-3",
            key_dir / "benchmark" / f".{'d' * 64}.tmp-4",
        ]
        for path in temp_dirs:
            path.mkdir(parents=True)
            (path / "partial").write_text("partial", encoding="utf-8")
        with mock.patch.object(ryzen_pkg_agent, "pid_is_running", return_value=False):
            removed = self.agent.prune_cache(current_key=keep_dir.name)
        self.assertEqual(set(removed), set(temp_dirs))
        for path in temp_dirs:
            self.assertFalse(path.exists())
        self.assertTrue(key_dir.is_dir())
        self.assertTrue((keep_dir / "build").is_dir())

    def test_cache_prune_skips_temp_dirs_of_running_processes(self):
        root = self.agent.cache_root()
        key_dir = root / ("a" * 64)
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(proc.wait, 5)
        self.addCleanup(proc.terminate)
        pid = proc.pid
        active = [
            key_dir / f".build-tmp-{pid}",
            key_dir / "tests" / f".{'c' * 64}.tmp-{pid}",
            key_dir / "benchmark" / f".{'d' * 64}.tmp-{pid}",
        ]
        stale = key_dir / ".build-tmp-999999999"
        overflow = key_dir / f".build-tmp-{'9' * 20}"
        for path in active + [stale, overflow]:
            path.mkdir(parents=True)
            (path / "partial").write_text("partial", encoding="utf-8")

        removed = self.agent.prune_temp_cache_dirs()
        self.assertEqual(set(removed), {stale, overflow})
        for path in active:
            self.assertTrue(path.is_dir())
        self.assertFalse(stale.exists())
        self.assertFalse(overflow.exists())

        proc.terminate()
        proc.wait(timeout=5)
        removed = self.agent.prune_temp_cache_dirs()
        self.assertEqual(set(removed), set(active))
        for path in active:
            self.assertFalse(path.exists())

    def test_pid_is_running_edge_cases(self):
        pid_is_running = ryzen_pkg_agent.pid_is_running
        self.assertFalse(pid_is_running(0))
        self.assertFalse(pid_is_running(-1))
        self.assertFalse(pid_is_running(2**64))
        self.assertTrue(pid_is_running(os.getpid()))
        with mock.patch.object(ryzen_pkg_agent.os, "kill", side_effect=PermissionError):
            self.assertTrue(pid_is_running(123))
        with mock.patch.object(ryzen_pkg_agent.os, "kill", side_effect=OSError("other")):
            self.assertTrue(pid_is_running(123))

    def test_cache_prune_keeps_hidden_source_dirs(self):
        root = self.agent.cache_root()
        key_dir = root / ("a" * 64)
        source = key_dir / "build" / "source"
        hidden_dirs = [source / ".github", source / ".pc"]
        for path in hidden_dirs:
            path.mkdir(parents=True)
            (path / "keep.txt").write_text("keep", encoding="utf-8")
        hidden_file = source / ".keep"
        hidden_file.write_text("keep", encoding="utf-8")
        unknown_hidden = key_dir / ".vendor"
        unknown_hidden.mkdir(parents=True)
        temp = key_dir / ".build-tmp-1"
        temp.mkdir()
        with mock.patch.object(ryzen_pkg_agent, "pid_is_running", return_value=False):
            removed = self.agent.prune_temp_cache_dirs()
        self.assertEqual(removed, [temp])
        for path in hidden_dirs + [unknown_hidden]:
            self.assertTrue(path.is_dir())
        self.assertTrue((source / ".github" / "keep.txt").is_file())
        self.assertTrue(hidden_file.is_file())

    def test_cache_keep_must_be_positive(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parse_args(["--package", "demo", "--cache-keep", "0"])

    def test_tests_cache_roundtrip(self):
        build_key = "a" * 64
        test_key = self.agent.tests_cache_key(build_key)
        log = self.pkg_work / "tests.log"
        log.write_text("ok 1\n", encoding="utf-8")
        result = {
            "ok": True, "command": ["make", "check"], "directory": str(self.pkg_dir),
            "log": str(log),
            "runs": [{"attempt": 1, "ok": True, "reason": "tests ran",
                      "exit_code": 0, "log": str(log)}],
        }
        self.agent.save_test_cache(build_key, test_key, result)
        shutil.rmtree(self.pkg_work)
        self.pkg_work.mkdir()
        self.assertTrue(self.agent.restore_test_cache(build_key, test_key))
        tests = self.agent.state["stages"]["tests"]
        self.assertTrue(tests["cached"])
        self.assertTrue(tests["ok"])
        self.assertEqual(Path(tests["log"]), self.pkg_work / "tests.log")
        self.assertEqual((self.pkg_work / "tests.log").read_text(encoding="utf-8"), "ok 1\n")

    def test_benchmark_cache_roundtrip(self):
        build_key = "b" * 64
        bench_key = self.agent.benchmark_cache_key(
            build_key, "demo", 6, 2, "demo 1.0", "hyperfine 2.0.0", "c" * 64
        )
        out_json = self.pkg_work / "bench.json"
        out_json.write_text('{"results": []}\n', encoding="utf-8")
        stage = {"command": "demo", "verdict": "faster", "reliable": True,
                 "runs": 6, "hyperfine_json": str(out_json)}
        self.agent.save_benchmark_cache(build_key, bench_key, stage, out_json)
        shutil.rmtree(self.pkg_work)
        self.pkg_work.mkdir()
        self.assertTrue(self.agent.restore_benchmark_cache(build_key, bench_key))
        cached = self.agent.state["stages"]["benchmark"]
        self.assertTrue(cached["cached"])
        self.assertEqual(cached["verdict"], "faster")
        self.assertEqual(Path(cached["hyperfine_json"]), self.pkg_work / "bench.json")
        self.assertTrue((self.pkg_work / "bench.json").is_file())

    def _save_sample_test_and_benchmark_cache(self, key):
        test_key = self.agent.tests_cache_key(key)
        log = self.pkg_work / "tests.log"
        log.write_text("ok 1\n", encoding="utf-8")
        test_result = {
            "ok": True, "command": ["make", "check"], "directory": str(self.pkg_dir),
            "log": str(log),
            "runs": [{"attempt": 1, "ok": True, "reason": "tests ran",
                      "exit_code": 0, "log": str(log)}],
        }
        self.agent.save_test_cache(key, test_key, test_result)
        bench_key = self.agent.benchmark_cache_key(
            key, "demo", 6, 2, "demo 1.0", "hyperfine 2.0.0", "c" * 64
        )
        out_json = self.pkg_work / "bench.json"
        out_json.write_text('{"results": []}\n', encoding="utf-8")
        stage = {"command": "demo", "verdict": "faster", "reliable": True,
                 "runs": 6, "hyperfine_json": str(out_json)}
        self.agent.save_benchmark_cache(key, bench_key, stage, out_json)
        return test_key, bench_key

    def test_test_cache_rejects_damaged_log_and_removes_entry(self):
        build_key = "a" * 64
        test_key, _ = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "tests" / test_key
        (entry / "logs" / "tests.log").write_text("damaged log\n", encoding="utf-8")
        self.assertFalse(self.agent.restore_test_cache(build_key, test_key))
        self.assertFalse(entry.exists())

    def test_test_cache_rejects_damaged_result_and_removes_entry(self):
        build_key = "a" * 64
        test_key, _ = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "tests" / test_key
        result_path = entry / "result.json"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        result["command"] = ["false"]
        result_path.write_text(json.dumps(result), encoding="utf-8")
        self.assertFalse(self.agent.restore_test_cache(build_key, test_key))
        self.assertFalse(entry.exists())

    def test_test_cache_rejects_entry_without_checksums(self):
        build_key = "a" * 64
        test_key, _ = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "tests" / test_key
        meta_path = entry / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta.pop("checksums", None)
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        self.assertFalse(self.agent.restore_test_cache(build_key, test_key))
        self.assertFalse(entry.exists())

    def test_test_cache_rejects_unsafe_cached_file_name(self):
        build_key = "a" * 64
        test_key, _ = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "tests" / test_key
        evil = entry / "logs" / "evil name.log"
        evil.write_text("ok 1\n", encoding="utf-8")
        meta_path = entry / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["checksums"]["logs/evil name.log"] = hashlib.sha256(
            evil.read_bytes()
        ).hexdigest()
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.restore_test_cache(build_key, test_key))
        self.assertIn("invalid cached file path", out.getvalue())
        self.assertFalse(entry.exists())

    def test_test_cache_rejects_unexpected_log_names(self):
        build_key = "a" * 64
        test_key, _ = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "tests" / test_key
        evil = entry / "logs" / "other.log"
        evil.write_text("ok 1\n", encoding="utf-8")
        meta_path = entry / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["checksums"]["logs/other.log"] = hashlib.sha256(evil.read_bytes()).hexdigest()
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.restore_test_cache(build_key, test_key))
        self.assertIn("invalid cached file name", out.getvalue())
        self.assertFalse(entry.exists())

        test_key, _ = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "tests" / test_key
        result_path = entry / "result.json"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        result["log"] = str(self.pkg_work / "notes.txt")
        result["runs"][0]["log"] = str(self.pkg_work / "notes.txt")
        result_path.write_text(json.dumps(result), encoding="utf-8")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["checksums"]["result.json"] = hashlib.sha256(
            result_path.read_bytes()
        ).hexdigest()
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.restore_test_cache(build_key, test_key))
        self.assertIn("invalid cached log name", out.getvalue())
        self.assertFalse(entry.exists())

    def test_benchmark_cache_rejects_extra_checksummed_file(self):
        build_key = "b" * 64
        _, bench_key = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "benchmark" / bench_key
        extra = entry / "extra.json"
        extra.write_text("{}\n", encoding="utf-8")
        meta_path = entry / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["checksums"]["extra.json"] = hashlib.sha256(extra.read_bytes()).hexdigest()
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.restore_benchmark_cache(build_key, bench_key))
        self.assertIn("invalid cached file set", out.getvalue())
        self.assertFalse(entry.exists())

    def test_benchmark_cache_rejects_damaged_bench_json_and_removes_entry(self):
        build_key = "b" * 64
        _, bench_key = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "benchmark" / bench_key
        (entry / "bench.json").write_text("{\"results\": [broken]\n", encoding="utf-8")
        self.assertFalse(self.agent.restore_benchmark_cache(build_key, bench_key))
        self.assertFalse(entry.exists())

    def test_benchmark_cache_rejects_damaged_result_and_removes_entry(self):
        build_key = "b" * 64
        _, bench_key = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "benchmark" / bench_key
        result_path = entry / "result.json"
        stage = json.loads(result_path.read_text(encoding="utf-8"))
        stage["runs"] = 1
        result_path.write_text(json.dumps(stage), encoding="utf-8")
        self.assertFalse(self.agent.restore_benchmark_cache(build_key, bench_key))
        self.assertFalse(entry.exists())

    def test_benchmark_cache_rejects_entry_without_checksums(self):
        build_key = "b" * 64
        _, bench_key = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "benchmark" / bench_key
        meta_path = entry / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta.pop("checksums", None)
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        self.assertFalse(self.agent.restore_benchmark_cache(build_key, bench_key))
        self.assertFalse(entry.exists())

    def test_caches_reject_unsafe_cache_keys(self):
        build_key = "c" * 64
        test_key, bench_key = self._save_sample_test_and_benchmark_cache(build_key)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.agent.restore_build_cache("../outside"))
            self.assertFalse(self.agent.restore_test_cache("../outside", test_key))
            self.assertFalse(self.agent.restore_test_cache(build_key, "../outside"))
            self.assertFalse(self.agent.restore_benchmark_cache(build_key, "../outside"))
        key_dir = self.agent.cache_root() / build_key
        self.assertTrue((key_dir / "tests" / test_key / "result.json").is_file())
        self.assertTrue((key_dir / "benchmark" / bench_key / "result.json").is_file())

    def test_test_and_benchmark_caches_reject_symlink_entry(self):
        build_key = "d" * 64
        test_key, bench_key = self._save_sample_test_and_benchmark_cache(build_key)
        for kind, key in (("tests", test_key), ("benchmark", bench_key)):
            entry = self.agent.cache_root() / build_key / kind / key
            outside = self.root / f"outside-{kind}"
            shutil.move(entry, outside)
            entry.symlink_to(outside, target_is_directory=True)
            restore = (self.agent.restore_test_cache if kind == "tests"
                       else self.agent.restore_benchmark_cache)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(restore(build_key, key))
            self.assertFalse(entry.is_symlink())
            self.assertTrue(outside.is_dir())

    def test_test_and_benchmark_caches_reject_symlinked_parent(self):
        build_key = "e" * 64
        test_key, bench_key = self._save_sample_test_and_benchmark_cache(build_key)
        for kind, key in (("tests", test_key), ("benchmark", bench_key)):
            parent = self.agent.cache_root() / build_key / kind
            outside = self.root / f"outside-parent-{kind}"
            shutil.move(parent, outside)
            parent.symlink_to(outside, target_is_directory=True)
            restore = (self.agent.restore_test_cache if kind == "tests"
                       else self.agent.restore_benchmark_cache)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(restore(build_key, key))
            self.assertTrue((outside / key / "result.json").is_file())

    def test_test_cache_rejects_non_object_run(self):
        build_key = "a" * 64
        test_key, _ = self._save_sample_test_and_benchmark_cache(build_key)
        entry = self.agent.cache_root() / build_key / "tests" / test_key
        result_path = entry / "result.json"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        result["runs"].append("broken")
        result_path.write_text(json.dumps(result), encoding="utf-8")
        meta_path = entry / "meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["checksums"]["result.json"] = hashlib.sha256(result_path.read_bytes()).hexdigest()
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(self.agent.restore_test_cache(build_key, test_key))
        self.assertFalse(entry.exists())

    def test_refresh_cache_ignores_entries_without_deleting_them(self):
        self.assertFalse(parse_args(["--package", "demo"]).refresh_cache)
        self.agent.args = parse_args([
            "--package", "demo", "--sandbox", "host", "--refresh-cache"
        ])
        self.assertTrue(self.agent.args.refresh_cache)
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        self.agent.save_build_cache(key)
        test_key, bench_key = self._save_sample_test_and_benchmark_cache(key)

        self.assertFalse(self.agent.restore_build_cache(key))
        self.assertFalse(self.agent.restore_test_cache(key, test_key))
        self.assertFalse(self.agent.restore_benchmark_cache(key, bench_key))
        key_dir = self.agent.cache_root() / key
        self.assertTrue((key_dir / "build" / "meta.json").is_file())
        self.assertTrue((key_dir / "tests" / test_key / "result.json").is_file())
        self.assertTrue((key_dir / "benchmark" / bench_key / "result.json").is_file())

    def test_refresh_build_save_clears_old_tests_and_benchmark(self):
        self.agent.args = parse_args([
            "--package", "demo", "--sandbox", "host", "--refresh-cache"
        ])
        key = self.agent.build_cache_key()
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        test_key, bench_key = self._save_sample_test_and_benchmark_cache(key)
        key_dir = self.agent.cache_root() / key
        self.assertTrue((key_dir / "tests").is_dir())
        self.assertTrue((key_dir / "benchmark").is_dir())

        self.agent.save_build_cache(key)
        self.assertTrue((key_dir / "build" / "meta.json").is_file())
        self.assertFalse((key_dir / "tests").exists())
        self.assertFalse((key_dir / "benchmark").exists())

        # An interrupted refresh leaves no old test or benchmark entry for a later run.
        self.agent.args.refresh_cache = False
        self.assertFalse(self.agent.restore_test_cache(key, test_key))
        self.assertFalse(self.agent.restore_benchmark_cache(key, bench_key))


class PackagingToolsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.pkg_work = self.work / "demo"
        self.pkg_dir = self.pkg_work / "demo-1.0"
        (self.pkg_dir / "debian").mkdir(parents=True)
        (self.pkg_dir / "debian" / "changelog").write_text(
            "demo (1.0) noble; urgency=low\n", encoding="utf-8"
        )
        self.agent = make_agent(self.pkg_dir)
        self.agent.pkg = "demo"
        self.agent.arch = "native"
        self.agent.host = "Test Host"
        self.agent.series = "noble"
        self.agent.work = self.work
        self.agent.pkg_work = self.pkg_work
        self.agent.llm = SimpleNamespace(key="")
        self.agent.args = parse_args(["--package", "demo", "--sandbox", "host"])
        self.agent.plan = dict(ryzen_pkg_agent.DEFAULT_PLAN)
        self.agent.linker_flag = ""
        self.agent.success_log = None
        self.agent.extract_dir = None
        self.agent.chroot = None
        self.agent.state = {"stages": {}}

    def test_builder_tool_selection(self):
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/sbuild"):
            self.assertEqual(self.agent.builder_tool(), "sbuild")
            self.agent.args.builder = "dpkg"
            self.assertEqual(self.agent.builder_tool(), "dpkg-buildpackage")
            self.agent.args.builder = "auto"
            self.agent.chroot = object()
            self.assertEqual(self.agent.builder_tool(), "dpkg-buildpackage")
            self.agent.args.builder = "sbuild"
            with self.assertRaisesRegex(RuntimeError, "--sandbox host"):
                self.agent.builder_tool()
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value=None):
            self.agent.chroot = None
            self.agent.args.builder = "auto"
            self.assertEqual(self.agent.builder_tool(), "dpkg-buildpackage")

    def test_sbuild_build_command_passes_flags_without_secrets(self):
        self.agent.args.builder = "sbuild"
        env = {
            "DEB_CFLAGS_APPEND": "-O3 -march=native -fno-plt",
            "DEB_BUILD_OPTIONS": "parallel=2",
            "LLM_API_KEY": "sk-secret-do-not-copy",
        }
        tarball_dir = self.root / ".cache" / "sbuild"
        tarball_dir.mkdir(parents=True)
        (tarball_dir / "noble-amd64.tar.gz").write_bytes(b"fake chroot")
        with mock.patch.dict(os.environ, {"HOME": str(self.root)}), \
             mock.patch.object(ryzen_pkg_agent, "host_deb_arch", return_value="amd64"), \
             mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/sbuild"), \
             mock.patch.object(ryzen_pkg_agent, "run", return_value=(0, "built", "")) as run_mock:
            ok, _ = self.agent.build(env, 1)
        self.assertTrue(ok)
        cmd = run_mock.call_args.args[0]
        self.assertEqual(cmd[0], "/usr/bin/sbuild")
        self.assertIn("--chroot-mode=unshare", cmd)
        self.assertEqual(cmd[cmd.index("--dist") + 1], "noble")
        run_env = run_mock.call_args.kwargs["env"]
        config = Path(run_env["SBUILD_CONFIG"])
        self.assertEqual(config, self.pkg_work / "sbuild.conf")
        text = config.read_text(encoding="utf-8")
        self.assertIn("DEB_CFLAGS_APPEND", text)
        self.assertIn("-march=native", text)
        self.assertNotIn("purge_session", text)
        self.assertNotIn("sk-secret-do-not-copy", text)
        self.assertEqual(self.agent.success_log, self.pkg_work / "build-1.log")
        self.assertTrue((self.pkg_work / "build-1.log").is_file())

    def test_sbuild_requires_unshare_chroot_tarball(self):
        self.agent.args.builder = "sbuild"
        env = {"DEB_CFLAGS_APPEND": "-O3 -march=native"}
        with mock.patch.dict(os.environ, {"HOME": str(self.root)}), \
             mock.patch.object(ryzen_pkg_agent, "host_deb_arch", return_value="amd64"), \
             mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/sbuild"), \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock:
            with self.assertRaisesRegex(
                RuntimeError,
                "Missing sbuild unshare chroot tarball for noble-amd64.*mmdebstrap.*--variant=buildd",
            ) as caught:
                self.agent.build_command(env)
            self.assertNotIn("sbuild-createchroot", str(caught.exception))
            run_mock.assert_not_called()
            self.assertFalse((self.pkg_work / "sbuild.conf").exists())

            tarball = self.root / ".cache" / "sbuild" / "noble-amd64.tar.zst"
            tarball.parent.mkdir(parents=True)
            tarball.write_bytes(b"fake chroot")
            cmd, run_env = self.agent.build_command(env)
            self.assertEqual(cmd[0], "/usr/bin/sbuild")
            self.assertIn("--chroot-mode=unshare", cmd)
            self.assertTrue((self.pkg_work / "sbuild.conf").is_file())
            self.assertEqual(run_env["SBUILD_CONFIG"], str(self.pkg_work / "sbuild.conf"))

    def test_builder_env_must_be_valid(self):
        with mock.patch.dict(os.environ, {"RYZEN_BUILDER": "bogus"}), \
             contextlib.redirect_stderr(io.StringIO()), \
             self.assertRaises(SystemExit):
            parse_args(["--package", "demo"])

    def test_reprepro_publishes_debs(self):
        deb = self.pkg_work / "demo_1.0_amd64.deb"
        deb.write_bytes(b"debdata")
        self.agent.args.repo_dir = str(self.root / "repo")
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/reprepro"), \
             mock.patch.object(ryzen_pkg_agent, "run", return_value=(0, "ok", "")) as run_mock:
            self.agent.publish_repository()
        cmd = run_mock.call_args.args[0]
        self.assertEqual(cmd, [
            "/usr/bin/reprepro", "--basedir", str(self.root / "repo"),
            "includedeb", "noble", str(deb),
        ])
        stage = self.agent.state["stages"]["repo"]
        self.assertTrue(stage["ok"])
        self.assertEqual(stage["debs"], [deb.name])
        self.assertTrue((self.root / "repo" / "conf" / "distributions").is_file())
        self.assertTrue(Path(stage["log"]).is_file())

    def test_reprepro_prints_log_when_publish_fails(self):
        deb = self.pkg_work / "demo_1.0_amd64.deb"
        deb.write_bytes(b"debdata")
        self.agent.args.repo_dir = str(self.root / "repo")
        output = io.StringIO()
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/reprepro"), \
             mock.patch.object(ryzen_pkg_agent, "run",
                               return_value=(1, "", "No section given for 'demo', skipping.")), \
             contextlib.redirect_stdout(output):
            self.agent.publish_repository()
        stage = self.agent.state["stages"]["repo"]
        self.assertFalse(stage["ok"])
        log_text = Path(stage["log"]).read_text(encoding="utf-8")
        self.assertIn("No section given for 'demo', skipping.", log_text)
        self.assertIn("No section given for 'demo', skipping.", output.getvalue())

    def test_reprepro_skips_when_missing(self):
        (self.pkg_work / "demo_1.0_amd64.deb").write_bytes(b"debdata")
        self.agent.args.repo_dir = str(self.root / "repo")
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value=None), \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock:
            self.agent.publish_repository()
        run_mock.assert_not_called()
        self.assertEqual(self.agent.state["stages"]["repo"].get("skipped"),
                         "reprepro not installed")

    def prepare_pperf(self, cmd: str = "DEMO_FLAG=1 demo --version") -> Path:
        self.agent.args.benchmark_cmd = cmd
        extract = self.pkg_work / "extracted"
        (extract / "usr" / "bin").mkdir(parents=True, exist_ok=True)
        self.agent.extract_dir = extract
        self.agent.state["stages"]["benchmark"] = {"verdict": "faster"}
        return extract

    def test_pperf_uses_sampler_and_records_profile(self):
        extract = self.prepare_pperf()
        def which(name):
            if name == "sampler":
                return "/usr/local/bin/sampler"
            if name == "perf":
                return "/usr/bin/perf"
            return None
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", side_effect=which), \
             mock.patch.object(ryzen_pkg_agent, "run", return_value=(0, "samples", "")) as run_mock:
            self.agent.run_pperf()
        cmd = run_mock.call_args.args[0]
        profile = self.pkg_work / "pperf.data"
        self.assertEqual(cmd[:3], ["/usr/local/bin/sampler", "-o", str(profile)])
        self.assertEqual(cmd[3:], ["--", "demo", "--version"])
        env = run_mock.call_args.kwargs["env"]
        self.assertEqual(env["DEMO_FLAG"], "1")
        self.assertTrue(env["PATH"].startswith(str(extract / "usr" / "bin")))
        stage = self.agent.state["stages"]["pperf"]
        self.assertTrue(stage["ok"])
        self.assertEqual(stage["requested"], "auto")
        self.assertEqual(stage["tool"], "sampler")
        self.assertIs(stage["fallback"], False)
        self.assertIn("sampler", stage["reason"])
        self.assertEqual(stage["data"], str(profile))
        self.assertEqual(Path(stage["log"]), self.pkg_work / "pperf.log")
        self.assertTrue(Path(stage["log"]).is_file())

    def test_perf_fallback_when_sampler_is_missing(self):
        extract = self.prepare_pperf("demo --version")
        with mock.patch.object(ryzen_pkg_agent.shutil, "which",
                               side_effect=lambda name: "/usr/bin/perf" if name == "perf" else None), \
             mock.patch.object(ryzen_pkg_agent, "run", return_value=(0, "cycles 1", "")) as run_mock:
            self.agent.run_pperf()
        cmd = run_mock.call_args.args[0]
        self.assertEqual(cmd[:2], ["/usr/bin/perf", "stat"])
        self.assertEqual(cmd[cmd.index("--") + 1:], ["demo", "--version"])
        self.assertTrue(run_mock.call_args.kwargs["env"]["PATH"].startswith(
            str(extract / "usr" / "bin")))
        stage = self.agent.state["stages"]["pperf"]
        self.assertTrue(stage["ok"])
        self.assertEqual(stage["requested"], "auto")
        self.assertEqual(stage["tool"], "perf")
        self.assertIs(stage["fallback"], True)
        self.assertIn("sampler is not installed", stage["reason"])
        self.assertNotIn("data", stage)
        self.assertEqual(Path(stage["log"]), self.pkg_work / "perf.log")
        self.assertTrue(Path(stage["log"]).is_file())

    def test_pperf_skips_without_sampler_or_perf(self):
        self.prepare_pperf("demo --version")
        with mock.patch.object(ryzen_pkg_agent.shutil, "which",
                               side_effect=lambda name: "/usr/bin/pperf" if name == "pperf" else None), \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock:
            self.agent.run_pperf()
        run_mock.assert_not_called()
        stage = self.agent.state["stages"]["pperf"]
        self.assertEqual(stage.get("skipped"), "sampler and perf not installed")
        self.assertEqual(stage.get("requested"), "auto")
        self.assertIsNone(stage.get("tool"))
        self.assertIn("not installed", stage.get("reason", ""))

    def test_profile_tool_choices_and_off(self):
        self.prepare_pperf("demo --version")
        self.agent.args.profile_tool = "off"
        with mock.patch.object(ryzen_pkg_agent.shutil, "which") as which, \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock:
            self.agent.run_pperf()
        which.assert_not_called()
        run_mock.assert_not_called()
        stage = self.agent.state["stages"]["pperf"]
        self.assertEqual(stage["requested"], "off")
        self.assertIsNone(stage["tool"])
        self.assertIs(stage["fallback"], False)
        self.assertEqual(stage["skipped"], "profile tool is off")
        self.assertIn("off", stage["reason"])

        self.agent.args.profile_tool = "sampler"
        with mock.patch.object(ryzen_pkg_agent.shutil, "which",
                               side_effect=lambda name: "/usr/bin/perf" if name == "perf" else None), \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock:
            self.agent.run_pperf()
        run_mock.assert_not_called()
        stage = self.agent.state["stages"]["pperf"]
        self.assertEqual(stage["requested"], "sampler")
        self.assertIsNone(stage["tool"])
        self.assertEqual(stage["skipped"], "sampler not installed")
        self.assertIn("sampler is not installed", stage["reason"])

        self.agent.args.profile_tool = "perf"
        with mock.patch.object(ryzen_pkg_agent.shutil, "which",
                               side_effect=lambda name: "/usr/bin/sampler" if name == "sampler" else "/usr/bin/perf" if name == "perf" else None), \
             mock.patch.object(ryzen_pkg_agent, "run", return_value=(0, "cycles 1", "")) as run_mock:
            self.agent.run_pperf()
        cmd = run_mock.call_args.args[0]
        self.assertEqual(cmd[:2], ["/usr/bin/perf", "stat"])
        stage = self.agent.state["stages"]["pperf"]
        self.assertEqual(stage["requested"], "perf")
        self.assertEqual(stage["tool"], "perf")
        self.assertIs(stage["fallback"], False)
        self.assertIn("requested perf", stage["reason"])

    def test_profile_tool_option_and_env(self):
        self.assertEqual(parse_args(["--package", "demo", "--profile-tool", "off"]).profile_tool, "off")
        with mock.patch.dict(os.environ, {"RYZEN_PROFILE_TOOL": "bogus"}), \
             contextlib.redirect_stderr(io.StringIO()), \
             self.assertRaises(SystemExit):
            parse_args(["--package", "demo"])


class BenchmarkOptionsTest(unittest.TestCase):
    def test_benchmark_runs_default_and_custom(self):
        self.assertEqual(parse_args(["--package", "gawk"]).benchmark_runs, 10)
        self.assertEqual(
            parse_args(["--package", "gawk", "--benchmark-runs", "25"]).benchmark_runs, 25
        )

    def test_benchmark_runs_must_be_positive(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse_args(["--package", "gawk", "--benchmark-runs", "0"])

    def test_pin_command_uses_taskset_and_first_allowed_cpu(self):
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/taskset"), \
             mock.patch.object(ryzen_pkg_agent.os, "sched_getaffinity", return_value={8, 2, 5}, create=True):
            prefix, cpu = benchmark_pin_command()
        self.assertEqual(prefix, ["taskset", "-c", "2"])
        self.assertEqual(cpu, 2)

    def test_pin_command_skips_when_not_available(self):
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value=None), \
             mock.patch.object(ryzen_pkg_agent.os, "sched_getaffinity", return_value={2}, create=True):
            self.assertEqual(benchmark_pin_command(), ([], None))
        with mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/taskset"), \
             mock.patch.object(ryzen_pkg_agent.os, "sched_getaffinity", None, create=True):
            self.assertEqual(benchmark_pin_command(), ([], None))


class CompareSamplesTest(unittest.TestCase):
    def test_faster_and_reliable(self):
        result = compare_samples([1.00, 1.01, 0.99, 1.00, 1.02, 0.98],
                                 [0.80, 0.81, 0.79, 0.80, 0.82, 0.78])
        self.assertAlmostEqual(result["change_percent"], -20.0)
        self.assertTrue(result["reliable"])
        self.assertFalse(result["noisy"])
        self.assertEqual(result["verdict"], "faster")

    def test_slower_and_reliable(self):
        result = compare_samples([1.00, 1.01, 0.99, 1.00, 1.02, 0.98],
                                 [1.20, 1.21, 1.19, 1.20, 1.22, 1.18])
        self.assertAlmostEqual(result["change_percent"], 20.0)
        self.assertTrue(result["reliable"])
        self.assertEqual(result["verdict"], "slower")

    def test_small_gap_is_marked_noisy(self):
        result = compare_samples([1.00, 1.10, 0.95, 1.05, 1.02, 0.98],
                                 [1.05, 1.12, 0.98, 1.04, 1.06, 1.01])
        self.assertFalse(result["reliable"])
        self.assertTrue(result["noisy"])
        self.assertEqual(result["verdict"], "no reliable difference")

    def test_outlier_does_not_hide_a_clear_median_gap(self):
        noisy_stock = [1.00] * 9 + [10.0]
        tuned = [0.80] * 10
        result = compare_samples(noisy_stock, tuned)
        self.assertEqual(result["stock_median"], 1.0)
        self.assertTrue(result["reliable"])
        self.assertEqual(result["verdict"], "faster")

    def test_too_few_samples_is_marked_noisy(self):
        result = compare_samples([1.00, 0.99, 1.01], [0.80, 0.79, 0.81])
        self.assertFalse(result["enough_samples"])
        self.assertFalse(result["reliable"])
        self.assertTrue(result["noisy"])
        self.assertEqual(result["verdict"], "no reliable difference")

    def test_confidence_range_uses_inner_order_statistics(self):
        median, low, high = median_confidence_range(list(range(1, 11)))
        self.assertEqual(median, 5.5)
        self.assertEqual((low, high), (2, 9))


class SanitizeFlagsTest(unittest.TestCase):
    def test_keeps_safe_flags(self):
        raw = "-O3 -march=native -Wl,-O1,--as-needed -fno-semantic-interposition"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sanitize_flags(raw, "extra_cflags"), raw)

    def test_drops_banned_flags(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags("-O3 -ffast-math -Ofast -fno-stack-protector -D_FORTIFY_SOURCE=0 -U_FORTIFY_SOURCE", "extra_cflags")
        self.assertEqual(kept, "-O3")
        log = out.getvalue()
        self.assertIn("banned flag", log)
        self.assertIn("-ffast-math", log)

    def test_drops_unsafe_tokens_and_non_strings(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags("-O3 $(touch x) foo;bar", "extra_ldflags")
            self.assertEqual(sanitize_flags(None, "extra_ldflags"), "")
        self.assertEqual(kept, "-O3")
        self.assertIn("unsafe token", out.getvalue())

    def test_drops_path_and_hardening_flags(self):
        raw = (
            "-O3 -fplugin=/tmp/x.so -specs=/tmp/s -B/tmp -no-pie -fno-pie "
            "-fcf-protection=none -Wl,-z,execstack -Wl,-z,norelro "
            "-Wl,-rpath,/tmp -I/tmp -fno-plt -Wl,-z,relro,-z,now"
        )
        with contextlib.redirect_stdout(io.StringIO()):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -fno-plt -Wl,-z,relro,-z,now")

    def test_drops_linker_escape_flags(self):
        raw = (
            "-O3 -Xlinker -R -Xlinker . -Xlinker --version-script -Xlinker map "
            "-Wl,-R,. -Wl,--rpath=. -Wl,-L,. -Wl,--library-path=. "
            "-Wl,--dynamic-linker=. -Wl,-dynamic-linker=. "
            "-Wl,--version-script=map -Wl,-version-script,map "
            "-Wl,--sysroot=evil -Wl,-O1,--sysroot,evil "
            "-Wl,-O1,--as-needed -Wl,-z,relro,-z,now"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -Wl,-O1,--as-needed -Wl,-z,relro,-z,now")
        self.assertIn("banned flag", out.getvalue())

    def test_drops_include_escape_flags_and_their_arguments(self):
        raw = (
            "-O3 -include evil.h -imacros evil.h -Wp,-include,evil.h "
            "-Xpreprocessor -include -Xpreprocessor evil.h "
            "-Xclang -load -Xclang plugin.so -DNDEBUG"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_cflags")
        self.assertEqual(kept, "-O3 -DNDEBUG")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_linker_path_injection(self):
        raw = (
            "-O3 -L. -I. -B. -Xlinker -L -Xlinker . "
            "-Wl,-T,evil.ld -Wl,--script=evil.ld -Wl,--just-symbols=evil.sym "
            "-fno-plt"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -fno-plt")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_linker_escape_after_safe_comma_options(self):
        raw = (
            "-O3 -Wl,-O1,-R,. -Wl,--as-needed,-L. -Wl,-O1,-rpath,. "
            "-Wl,-z,relro,-z,execstack -Wl,-O1,--as-needed,-T,evil.ld "
            "-Wl,-O1,--plugin=evil.so -Wl,-O1,--version-script,map "
            "-Wl,-O1,--just-symbols=evil.sym -Wl,-O1,-Map=evil.map "
            "-Wl,-O1,--as-needed -Wl,-z,relro,-z,now"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -Wl,-O1,--as-needed -Wl,-z,relro,-z,now")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_single_dash_long_linker_options(self):
        raw = (
            "-O3 -Wl,-O1,-library-path,. -Wl,-O1,-just-symbols=evil.sym "
            "-Wl,-O1,-dependency-file,evil.d -Wl,-O1,-execstack "
            "-Wl,-O1,-no-relro -Wl,-O1,-z=execstack "
            "-Wl,-O1,--as-needed -Wl,-z,relro,-z,now"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -Wl,-O1,--as-needed -Wl,-z,relro,-z,now")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_extra_include_specs_wrapper_and_linker_driver_escapes(self):
        raw = (
            "-O3 -iprefix evil -iwithprefix evil -iwithprefixbefore evil "
            "-specs evil.specs -specs=evil.specs -wrapper evil "
            "-fuse-ld=evil -fuse-ld=mold -DNDEBUG"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_cflags")
        self.assertEqual(kept, "-O3 -fuse-ld=mold -DNDEBUG")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_short_abbreviated_linker_options(self):
        raw = (
            "-O3 -Wl,--M=evil.map -Wl,--Ma,evil2.map "
            "-Wl,--ou=evil.out -Wl,--o,evil2.out "
            "-Wl,--sc=evil.ld -Wl,--sc,evil2.ld "
            "-Wl,--ju=evil.sym -Wl,--j,evil2.sym "
            "-Wl,-O1,--as-needed -Wl,-z,relro,-z,now"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -Wl,-O1,--as-needed -Wl,-z,relro,-z,now")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_abbreviated_linker_options_and_plugin_dir(self):
        raw = (
            "-O3 -Wl,-O1,--scr,evil.ld -Wl,-O1,--just,evil.sym "
            "-Wl,-O1,--just-s,evil.sym -Wl,-O1,--plug,evil.so "
            "-Wl,-O1,--rpat,. -Wl,-O1,--library-pa,. "
            "-iplugindir=evil -iplugindir evil "
            "-Wl,-O1,--as-needed"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -Wl,-O1,--as-needed")
        self.assertIn("banned flag", out.getvalue())

    def test_drops_arguments_of_denied_path_flags(self):
        raw = (
            "-O3 -isystem evil -iquote evil -idirafter evil -B evil -L evil "
            "-I evil --sysroot evil -isysroot evil -z execstack "
            "-imultilib evil -iwithsysroot evil -O2"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_cflags")
        self.assertEqual(kept, "-O3 -O2")
        self.assertIn("banned flag", out.getvalue())

    def test_rust_codegen_pair_drops_with_bad_value(self):
        raw = (
            "-C opt-level=3 -C -Wl,--version-script=map -C link-arg=-R "
            "-C target-cpu=native -C"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "rustflags")
        self.assertEqual(kept, "-C opt-level=3 -C target-cpu=native")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_rust_linker_and_llvm_argument_escapes(self):
        raw = (
            "-C opt-level=3 -C linker=evil -C link-arg=-R "
            "-C link-args=-T,map -C llvm-args=-foo -Clinker=evil "
            "-Clink-arg=-R -C target-cpu=native -C lto=thin"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "rustflags")
        self.assertEqual(kept, "-C opt-level=3 -C target-cpu=native -C lto=thin")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_joined_include_and_assembler_escapes(self):
        raw = (
            "-O3 -include=evil.h -includeevil.h -imacros=evil.h "
            "--include=evil.h -imacrosevil.h -Xlinker=-R "
            "-Wa,-I. -Wa,--noexecstack -DNDEBUG"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_cflags")
        self.assertEqual(kept, "-O3 -DNDEBUG")
        self.assertIn("banned flag", out.getvalue())

    def test_blocks_plugin_injection(self):
        raw = (
            "-O3 -fplugin=evil.so -fpass-plugin=evil.so "
            "-Xlinker --plugin -Xlinker evil.so "
            "-Xclang -load -Xclang evil.so "
            "-Wl,--plugin=evil.so -Wl,--plugin,evil.so -Wl,-plugin,evil.so "
            "-Wl,--plugin-opt=evil -Wl,-plugin-opt=evil -DNDEBUG"
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            kept = sanitize_flags(raw, "extra_ldflags")
        self.assertEqual(kept, "-O3 -DNDEBUG")
        self.assertIn("banned flag", out.getvalue())


class LLMClientSafetyTest(unittest.TestCase):
    def test_base_url_requires_https_when_a_request_is_made(self):
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": "k", "LLM_BASE_URL": "http://api.example.com/v1",
        }):
            llm = ryzen_pkg_agent.LLM()
            self.assertEqual(llm.base, "http://api.example.com/v1")
            with self.assertRaisesRegex(RuntimeError, "HTTPS"):
                llm._post({"model": "test"})
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": "k", "LLM_BASE_URL": "https://user:pass@api.example.com/v1",
        }):
            llm = ryzen_pkg_agent.LLM()
            with self.assertRaises(RuntimeError):
                llm._post({"model": "test"})
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": "k", "LLM_BASE_URL": "https://api.example.com/v1/",
        }):
            self.assertEqual(ryzen_pkg_agent.LLM().base, "https://api.example.com/v1")
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": "k", "LLM_BASE_URL": "http://127.0.0.1:1234/v1",
        }):
            self.assertEqual(ryzen_pkg_agent.LLM().base, "http://127.0.0.1:1234/v1")

    def test_cross_host_redirect_strips_authorization(self):
        handler = ryzen_pkg_agent._LLMRedirectHandler()
        req = ryzen_pkg_agent.urllib.request.Request(
            "https://api.example.com/v1/chat/completions",
            headers={"Authorization": "Bearer secret", "Content-Type": "application/json"},
        )
        moved = handler.redirect_request(
            req, None, 307, "Temporary Redirect", {},
            "https://other.example/v1/chat/completions",
        )
        self.assertNotIn("Authorization", moved.headers)
        same = handler.redirect_request(
            req, None, 307, "Temporary Redirect", {},
            "https://api.example.com/v2/chat/completions",
        )
        self.assertEqual(same.headers.get("Authorization"), "Bearer secret")
        with self.assertRaises(ryzen_pkg_agent.urllib.error.URLError):
            handler.redirect_request(
                req, None, 307, "Temporary Redirect", {},
                "http://other.example/v1/chat/completions",
            )

    def test_https_downgrade_redirect_is_blocked(self):
        handler = ryzen_pkg_agent._LLMRedirectHandler()
        req = ryzen_pkg_agent.urllib.request.Request(
            "https://localhost:8443/v1/chat/completions",
            headers={"Authorization": "Bearer secret"},
        )
        with self.assertRaises(ryzen_pkg_agent.urllib.error.URLError):
            handler.redirect_request(
                req, None, 307, "Temporary Redirect", {},
                "http://localhost:8443/v1/chat/completions",
            )

    def test_redirect_explicit_ports_use_origin(self):
        handler = ryzen_pkg_agent._LLMRedirectHandler()
        req = ryzen_pkg_agent.urllib.request.Request(
            "https://api.example.com/v1/chat/completions",
            headers={"Authorization": "Bearer secret"},
        )
        same = handler.redirect_request(
            req, None, 307, "Temporary Redirect", {},
            "https://api.example.com:443/v2/chat/completions",
        )
        self.assertEqual(same.headers.get("Authorization"), "Bearer secret")
        other = handler.redirect_request(
            req, None, 307, "Temporary Redirect", {},
            "https://api.example.com:0/v2/chat/completions",
        )
        self.assertNotIn("Authorization", other.headers)

    def test_network_errors_become_clean_runtime_errors(self):
        secret = "sk-test-network-secret"
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": secret, "LLM_BASE_URL": "https://api.example.com/v1",
        }):
            llm = ryzen_pkg_agent.LLM()
        errors = (
            ryzen_pkg_agent.urllib.error.URLError(f"dns failed for {secret}"),
            ryzen_pkg_agent.http.client.BadStatusLine("bad status"),
        )
        for error in errors:
            with self.subTest(error=type(error).__name__), \
                 mock.patch.object(llm, "_open", side_effect=error):
                with self.assertRaises(RuntimeError) as ctx:
                    llm._post({"messages": []})
                message = str(ctx.exception)
                self.assertIn("LLM request failed", message)
                self.assertNotIn(secret, message)

    def test_http_error_body_read_failure_becomes_clean_error(self):
        secret = "sk-test-body-secret"
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": secret, "LLM_BASE_URL": "https://api.example.com/v1",
        }):
            llm = ryzen_pkg_agent.LLM()

        class FailingBody(io.BytesIO):
            def read(self, *args):
                raise OSError("body read failed")

        error = urllib.error.HTTPError(
            "https://api.example.com/v1/chat/completions", 502,
            f"Bad Gateway {secret}", {}, FailingBody(),
        )
        with mock.patch.object(llm, "_open", side_effect=error):
            with self.assertRaises(RuntimeError) as ctx:
                llm._post({"messages": []})
        message = str(ctx.exception)
        self.assertIn("LLM HTTP 502", message)
        self.assertNotIn(secret, message)
        self.assertIn("[REDACTED]", message)

    def test_response_parse_errors_become_clean_runtime_errors(self):
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": "k", "LLM_BASE_URL": "https://api.example.com/v1",
        }):
            llm = ryzen_pkg_agent.LLM()
        with mock.patch.object(llm, "_open", return_value=io.BytesIO(b"not json")):
            with self.assertRaisesRegex(RuntimeError, "LLM request failed"):
                llm._post({"messages": []})
        with mock.patch.object(llm, "_open", return_value=io.BytesIO(b"[]")):
            with self.assertRaisesRegex(RuntimeError, "not a JSON object"):
                llm._post({"messages": []})

    def test_chat_validates_response_shape(self):
        with mock.patch.dict(os.environ, {
            "LLM_API_KEY": "k", "LLM_BASE_URL": "https://api.example.com/v1",
        }):
            llm = ryzen_pkg_agent.LLM()
        bad_payloads = (
            [],
            {},
            {"choices": []},
            {"choices": [{}]},
            {"choices": [{"message": {}}]},
            {"choices": [{"message": {"content": 5}}]},
        )
        for payload in bad_payloads:
            with self.subTest(payload=payload), mock.patch.object(llm, "_post", return_value=payload):
                with self.assertRaises(RuntimeError):
                    llm.chat("system", "user")
        with mock.patch.object(
            llm, "_post", return_value={"choices": [{"message": {"content": "ok"}}]}
        ):
            self.assertEqual(llm.chat("system", "user"), "ok")


class TestRunResultTest(unittest.TestCase):
    def test_failed_command(self):
        self.assertEqual(
            DebianOptimizerAgent.test_run_result(1, "PASS\n", False),
            (False, "exit code 1"),
        )

    def test_dh_auto_test_without_runner_fails(self):
        self.assertEqual(
            DebianOptimizerAgent.test_run_result(0, "dh_auto_test: nothing here\n", True),
            (False, "no test suite found"),
        )

    def test_runner_output_passes(self):
        self.assertEqual(
            DebianOptimizerAgent.test_run_result(0, "make -j2 check\n1 test passed\n", True),
            (True, "tests ran"),
        )

    def test_echo_output_is_not_test_evidence(self):
        self.assertEqual(
            DebianOptimizerAgent.test_run_result(0, "hi\n", False),
            (False, "no test output"),
        )
        self.assertFalse(DebianOptimizerAgent.tests_ran("hi\n"))
        self.assertFalse(DebianOptimizerAgent.tests_ran("make check\n"))

    def test_common_runner_result_lines_pass(self):
        samples = (
            "PASS: tests/hello-1\n",
            "# TOTAL: 5\n# PASS:  4\n",
            "1 test passed\n",
            "All 7 tests passed\n",
            "Ran 1 test in 0.001s\n\nOK\n",
            "1 passed in 0.02s\n",
            "100% tests passed, 0 tests failed out of 1\n",
            "1/1 Test #1: add ... Passed\n",
            "Ok: 1\n",
            "1/1 test OK 0.01s\n",
            "ok 1 - adds numbers\n",
            "test result: ok. 5 passed; 0 failed\n",
        )
        for output in samples:
            with self.subTest(output=output):
                self.assertTrue(DebianOptimizerAgent.tests_ran(output))

    def test_noop_or_zero_test_output_fails(self):
        for output in (
            "make: Nothing to be done for 'check'.\n",
            "",
            "no tests were found\n",
            "Ran 0 tests in 0.000s\n\nOK\n",
            "0 tests passed\n",
            "0% tests passed, 0 tests failed out of 0\n",
            "PASS: 0 tests\n",
            "1..0 # SKIP no tests\n",
        ):
            with self.subTest(output=output):
                self.assertEqual(
                    DebianOptimizerAgent.test_run_result(0, output, False),
                    (False, "no test output"),
                )


class DetectTestSuiteTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pkg_dir = Path(tmp.name) / "demo-1.0"
        self.pkg_dir.mkdir()
        self.agent = make_agent(self.pkg_dir)

    def test_makefile_check_and_test_targets(self):
        (self.pkg_dir / "Makefile").write_text("check:\n\ttrue\ntest:\n\ttrue\n")
        self.assertEqual(self.agent.detect_test_suite(), (["make", "check"], self.pkg_dir))

        (self.pkg_dir / "Makefile").write_text("test:\n\ttrue\n")
        self.assertEqual(self.agent.detect_test_suite(), (["make", "test"], self.pkg_dir))

    def test_ctest_in_obj_dir(self):
        obj = self.pkg_dir / "obj-x86_64"
        obj.mkdir()
        (obj / "CTestTestfile.cmake").write_text("# test file\n")
        self.assertEqual(self.agent.detect_test_suite(), (["ctest", "--output-on-failure"], obj))

    def test_meson_in_obj_dir(self):
        obj = self.pkg_dir / "obj-meson"
        (obj / "meson-info").mkdir(parents=True)
        (obj / "meson-info" / "intro-tests.json").write_text("[]\n")
        self.assertEqual(self.agent.detect_test_suite(), (["meson", "test", "--print-errorlogs"], obj))

    def test_no_hook(self):
        self.assertIsNone(self.agent.detect_test_suite())
        (self.pkg_dir / "Makefile").write_text("all:\n\ttrue\n")
        self.assertIsNone(self.agent.detect_test_suite())


class FakeChroot:
    def __init__(self, root: Path):
        self.root = root
        self.removed = []
        self.restored = []
        self.restored_backups = []
        self.fail = ""
        self.versions = {}
        self.changes = []
        self.fail_download_names = set()
        self.use_preload = False
        self.dpkg_unmet = "Unmet build dependencies: libfoo-dev\n"
        self.apt_specs = []

    def exists(self):
        return True

    def has_tool(self, name):
        return name == "dpkg-repack"

    def package_versions(self):
        return dict(self.versions)

    def apt_update(self):
        pass

    def repair_dpkg(self):
        if self.fail == "repair":
            raise RuntimeError("dpkg recovery failed")

    def satisfy_changes(self, specs):
        return list(self.changes)

    def available_versions(self, names):
        if self.fail == "availability":
            return {}
        return {name: {self.versions[name]} for name in names if name in self.versions}

    def apt_satisfy(self, specs, update=True):
        self.apt_specs.append(list(specs))
        self.versions["partial-dep"] = "1.0"
        raise RuntimeError("Could not install Build-Depends in the chroot:")

    def run(self, cmd, **kwargs):
        if cmd == ["dpkg-checkbuilddeps"]:
            return 1, self.dpkg_unmet, ""
        if cmd[0] == "sh" and "dpkg-repack" in cmd[2]:
            pkg = cmd[2].split()[-1]
            backup = self.root / ".ryzen-build-deps-debs"
            backup.mkdir(exist_ok=True)
            (backup / f"{pkg}_1.0_amd64.deb").write_bytes(b"deb")
        return 0, "", ""

    def remove_packages(self, names):
        if self.fail == "remove":
            raise RuntimeError("purge failed")
        self.removed.append(list(names))

    def download_old_deb(self, name, version, dest_dir):
        if self.fail in ("download", "restore_and_download") or name in self.fail_download_names:
            return None
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{name}_{version.split(':')[-1]}_amd64.deb"
        dest.write_bytes(b"deb")
        return dest

    def restore_packages(self, changed, backups=None):
        if self.fail in ("restore", "restore_and_download"):
            raise RuntimeError("restore failed")
        if self.fail == "restore_once" and not backups:
            raise RuntimeError("version not found")
        self.restored.append(dict(changed))
        self.restored_backups.append(dict(backups or {}))


class ChrootJournalTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.agent = make_agent()
        self.chroot = FakeChroot(self.root)
        self.agent.chroot = self.chroot
        self.journal = self.root / ".ryzen-build-deps.json"
        lock_path = self.root.parent / f".{self.root.name}.lock"
        self.addCleanup(lambda: lock_path.unlink(missing_ok=True))

    def test_cleanup_refuses_when_sysroot_lock_is_held_elsewhere(self):
        self.agent.update_chroot_journal(["help2man"], {})
        other = ChrootLock(self.root)
        with other.hold():
            with self.assertRaises(RuntimeError) as ctx:
                self.agent.cleanup_chroot_packages()
        self.assertIn("in use by another run", str(ctx.exception))
        self.assertTrue(self.journal.exists())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.agent.cleanup_chroot_packages())
        self.assertFalse(self.journal.exists())

    def test_sysroot_lock_is_reentrant_and_exclusive(self):
        first = ChrootLock(self.root)
        second = ChrootLock(self.root)
        with first.hold():
            with first.hold():
                with self.assertRaises(RuntimeError):
                    with second.hold():
                        pass
        with second.hold():
            with self.assertRaises(RuntimeError):
                with first.hold():
                    pass

    def test_sysroot_lock_refuses_symlink(self):
        target = self.root / "target.txt"
        target.write_text("keep", encoding="utf-8")
        lock_path = self.root.parent / f".{self.root.name}.lock"
        lock_path.unlink(missing_ok=True)
        lock_path.symlink_to(target)
        with self.assertRaises(OSError):
            with ChrootLock(self.root).hold():
                pass
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_journal_write_does_not_follow_fixed_temp_symlink(self):
        target = self.root / "target.txt"
        target.write_text("keep", encoding="utf-8")
        (self.root / ".ryzen-build-deps.json.tmp").symlink_to(target)
        self.agent.update_chroot_journal(["help2man"], {})
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")
        data = json.loads(self.journal.read_text(encoding="utf-8"))
        self.assertEqual(data["added"], ["help2man"])

    def test_update_merges_and_keeps_first_version(self):
        self.agent.update_chroot_journal(["help2man"], {"libc6": "2.39-0ubuntu8"})
        self.agent.update_chroot_journal(["texinfo", "help2man"], {"libc6": "2.40-1", "gcc": "15"})
        data = json.loads(self.journal.read_text(encoding="utf-8"))
        self.assertEqual(data["added"], ["help2man", "texinfo"])
        self.assertEqual(data["changed"], {"libc6": "2.39-0ubuntu8", "gcc": "15"})
        self.assertEqual(self.chroot.removed, [])

    def test_cleanup_removes_packages_and_deletes_journal(self):
        self.agent.update_chroot_journal(["help2man", "texinfo"], {"libc6": "2.39"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(self.agent.cleanup_chroot_packages())
        self.assertEqual(self.chroot.removed, [["help2man", "texinfo"]])
        self.assertEqual(self.chroot.restored, [{"libc6": "2.39"}])
        self.assertFalse(self.journal.exists())
        self.assertIn("Removing Build-Depends", out.getvalue())

    def test_cleanup_keeps_journal_when_purge_fails(self):
        self.agent.update_chroot_journal(["help2man"], {})
        self.chroot.fail = "remove"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.cleanup_chroot_packages())
        self.assertTrue(self.journal.exists())
        self.assertIn("Could not clean the chroot", out.getvalue())

    def test_cleanup_keeps_journal_when_dpkg_recovery_fails(self):
        self.agent.update_chroot_journal(["help2man"], {})
        self.chroot.fail = "repair"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.cleanup_chroot_packages())
        self.assertTrue(self.journal.exists())
        self.assertIn("Could not clean the chroot", out.getvalue())

    def test_cleanup_without_journal_is_a_noop(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.agent.cleanup_chroot_packages())
        self.assertEqual(self.chroot.removed, [])
        self.assertEqual(self.chroot.restored, [])

    def test_baseline_is_saved_once(self):
        self.chroot.versions = {"libc6": "2.39"}
        self.assertEqual(self.agent.save_chroot_baseline(), {"libc6": "2.39"})
        data = json.loads(self.journal.read_text(encoding="utf-8"))
        self.assertEqual(data["baseline"], {"libc6": "2.39"})
        self.chroot.versions = {"libc6": "2.40"}
        self.assertEqual(self.agent.save_chroot_baseline(), {"libc6": "2.39"})
        self.assertEqual(json.loads(self.journal.read_text(encoding="utf-8"))["baseline"], {"libc6": "2.39"})

    def test_failed_install_is_cleaned_from_baseline(self):
        self.chroot.versions = {"base": "1.0", "libc6": "2.39", "gone": "3.0"}
        self.agent.save_chroot_baseline()
        # Simulate a failed apt-get satisfy: one new package, one upgrade, one removal.
        self.chroot.versions = {"base": "1.0", "libc6": "2.40", "partial": "1.0"}
        with contextlib.redirect_stdout(io.StringIO()):
            self.agent.cleanup_chroot_packages()
        self.assertEqual(self.chroot.removed, [["partial"]])
        self.assertEqual(self.chroot.restored, [{"libc6": "2.39", "gone": "3.0"}])
        self.assertFalse(self.journal.exists())

    def test_cleanup_downloads_missing_old_version_when_apt_fails(self):
        self.chroot.versions = {"libc6": "2.39"}
        self.agent.save_chroot_baseline()
        self.chroot.versions = {"libc6": "2.40"}
        self.chroot.fail = "restore_once"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.agent.cleanup_chroot_packages())
        self.assertEqual(self.chroot.restored, [{"libc6": "2.39"}])
        self.assertEqual(
            self.chroot.restored_backups,
            [{"libc6": self.root / ".ryzen-build-deps-debs" / "libc6_2.39_amd64.deb"}],
        )
        self.assertFalse(self.journal.exists())
        self.assertFalse((self.root / ".ryzen-build-deps-debs").exists())

    def test_cleanup_keeps_journal_when_download_fails(self):
        self.chroot.versions = {"libc6": "2.39"}
        self.agent.save_chroot_baseline()
        self.chroot.versions = {"libc6": "2.40"}
        self.chroot.fail = "restore_and_download"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.cleanup_chroot_packages())
        self.assertTrue(self.journal.exists())
        self.assertIn("Could not download old package versions", out.getvalue())

    def test_cleanup_keeps_journal_after_partial_download_and_saves_backups(self):
        self.chroot.versions = {"libc6": "2.39", "zlib1g": "1.3"}
        self.agent.save_chroot_baseline()
        self.chroot.versions = {"libc6": "2.40", "zlib1g": "1.4"}
        self.chroot.fail = "restore_once"
        self.chroot.fail_download_names = {"zlib1g"}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.cleanup_chroot_packages())
        self.assertTrue(self.journal.exists())
        data = json.loads(self.journal.read_text(encoding="utf-8"))
        self.assertEqual(data["backups"], {"libc6": "libc6_2.39_amd64.deb"})
        self.assertIn("zlib1g=1.3", out.getvalue())

    def test_cleanup_ignores_backup_name_outside_backup_dir(self):
        self.chroot.versions = {"libc6": "2.39"}
        self.agent.save_chroot_baseline()
        backup_dir = self.root / ".ryzen-build-deps-debs"
        backup_dir.mkdir()
        outside = self.root / "outside.deb"
        outside.write_bytes(b"deb")
        data = json.loads(self.journal.read_text(encoding="utf-8"))
        data["backups"] = {"libc6": "../outside.deb"}
        self.journal.write_text(json.dumps(data), encoding="utf-8")
        self.chroot.versions = {"libc6": "2.40"}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(self.agent.cleanup_chroot_packages())
        self.assertIn("Ignoring bad backup file name", out.getvalue())
        self.assertEqual(self.chroot.restored_backups, [{}])
        self.assertFalse(self.journal.exists())
        self.assertFalse(backup_dir.exists())

    def test_cleanup_keeps_corrupt_journal_and_reports_error(self):
        self.journal.write_text("{bad", encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertFalse(self.agent.cleanup_chroot_packages())
        self.assertIn("Could not clean the chroot", out.getvalue())
        self.assertTrue(self.journal.exists())

    def test_install_build_deps_saves_baseline_before_install_fails(self):
        self.agent.pkg_dir = self.pkg_dir = self.root / "src"
        self.agent.pkg_work = self.root
        self.chroot.versions = {"base": "1.0"}
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError):
                self.agent.install_build_deps()
        data = json.loads(self.journal.read_text(encoding="utf-8"))
        self.assertEqual(data["baseline"], {"base": "1.0"})
        self.assertEqual(data["added"], [])
        self.assertEqual(self.chroot.removed, [])
        with contextlib.redirect_stdout(io.StringIO()):
            self.agent.cleanup_chroot_packages()
        self.assertEqual(self.chroot.removed, [["partial-dep"]])
        self.assertEqual(self.chroot.restored, [])
        self.assertFalse(self.journal.exists())
        self.assertFalse((self.root / ".ryzen-build-deps-debs").exists())

    def test_install_build_deps_parses_dpkg_message_in_any_case(self):
        self.agent.pkg_dir = self.root / "src"
        self.agent.pkg_work = self.root
        for message in (
            "Unmet build dependencies: libfoo-dev\n",
            "unmet build dependencies: libfoo-dev\n",
        ):
            with self.subTest(message=message.strip()):
                self.journal.unlink(missing_ok=True)
                self.chroot.dpkg_unmet = message
                self.chroot.apt_specs = []
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    with self.assertRaises(RuntimeError) as ctx:
                        self.agent.install_build_deps()
                self.assertEqual(self.chroot.apt_specs, [["libfoo-dev"]])
                self.assertIn("Installing Build-Depends in the chroot: libfoo-dev", out.getvalue())
                self.assertIn("Could not install Build-Depends", str(ctx.exception))

    def test_install_refuses_when_old_version_is_missing_from_apt(self):
        self.agent.pkg_dir = self.root / "src"
        self.agent.pkg_work = self.root
        self.chroot.versions = {"base": "1.0", "upgraded": "1.0"}
        self.chroot.changes = ["upgraded"]
        self.chroot.fail = "availability"
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError) as ctx:
                self.agent.install_build_deps()
        self.assertIn("Refusing to install Build-Depends", str(ctx.exception))
        self.assertIn("upgraded=1.0", str(ctx.exception))
        self.assertNotIn("partial-dep", self.chroot.versions)
        self.assertEqual(self.chroot.removed, [])
        self.assertFalse(self.journal.exists())

    def test_changed_package_is_backed_up_before_install(self):
        self.agent.pkg_dir = self.root / "src"
        self.agent.pkg_work = self.root
        self.chroot.versions = {"base": "1.0", "upgraded": "1.0"}
        self.chroot.changes = ["upgraded", "upgraded"]
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError):
                self.agent.install_build_deps()
        data = json.loads(self.journal.read_text(encoding="utf-8"))
        self.assertEqual(data["backups"], {"upgraded": "upgraded_1.0_amd64.deb"})
        self.assertTrue((self.root / ".ryzen-build-deps-debs" / "upgraded_1.0_amd64.deb").is_file())
        # An upgrade happened before cleanup; restore must receive the saved .deb.
        self.chroot.versions["upgraded"] = "2.0"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.agent.cleanup_chroot_packages())
        self.assertEqual(self.chroot.removed, [["partial-dep"]])
        self.assertEqual(self.chroot.restored, [{"upgraded": "1.0"}])
        self.assertEqual(
            self.chroot.restored_backups,
            [{"upgraded": self.root / ".ryzen-build-deps-debs" / "upgraded_1.0_amd64.deb"}],
        )
        self.assertFalse(self.journal.exists())
        self.assertFalse((self.root / ".ryzen-build-deps-debs").exists())


class DebootstrapFallbackTest(unittest.TestCase):
    def test_base_image_url_picks_newest_point_release(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = CleanChroot(
            Path(tmp.name) / "sysroot" / "resolute-amd64", "resolute",
            "http://archive.ubuntu.com/ubuntu", "amd64", Path(tmp.name) / "state",
        )
        html = (
            '<a href="ubuntu-base-26.04-base-amd64.tar.gz">old</a>'
            '<a href="ubuntu-base-26.04.1-base-amd64.tar.gz">new</a>'
        )
        resp = mock.MagicMock()
        resp.__enter__.return_value.read.return_value = html.encode()
        with mock.patch("ryzen_pkg_agent.https_urlopen", return_value=resp):
            url = chroot._base_image_url()
        self.assertTrue(url.endswith("/ubuntu-base-26.04.1-base-amd64.tar.gz"))

    def test_bootstrap_uses_debootstrap_when_base_image_is_missing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / "sysroot" / "plucky-amd64"
        chroot = CleanChroot(
            root, "plucky", "http://archive.ubuntu.com/ubuntu", "amd64", Path(tmp.name) / "state"
        )
        with mock.patch.object(chroot, "_base_image_url",
                               side_effect=RuntimeError("No Ubuntu base image")), \
             mock.patch.object(chroot, "_bootstrap_debootstrap") as debootstrap, \
             mock.patch.object(chroot, "_finish_bootstrap") as finish:
            self.assertTrue(chroot.bootstrap(say=lambda *_: None))
        debootstrap.assert_called_once()
        finish.assert_called_once()


class ChrootDownloadVerificationTest(unittest.TestCase):
    def make_chroot(self, tmp):
        root = Path(tmp.name) / "sysroot" / "resolute-amd64"
        return CleanChroot(
            root, "resolute", "http://archive.ubuntu.com/ubuntu", "amd64",
            Path(tmp.name) / "state",
        )

    def test_base_image_download_uses_https_and_checksum(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        data = b"fake base tarball"
        name = "ubuntu-base-26.04-base-amd64.tar.gz"
        html = f'<a href="{name}">base</a>'.encode()
        sums = f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode()
        urls = []

        def fake_urlopen(url, timeout=None):
            urls.append(url)
            if url.endswith("/release/"):
                return FakeUrlResponse(html)
            if url.endswith("/SHA256SUMS"):
                return FakeUrlResponse(sums)
            if url.endswith(name):
                return FakeUrlResponse(data)
            raise AssertionError(url)

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen), \
             mock.patch.object(ryzen_pkg_agent, "run", return_value=(0, "", "")), \
             mock.patch.object(chroot, "_finish_bootstrap") as finish:
            self.assertTrue(chroot.bootstrap(say=lambda *_: None))
        self.assertTrue(all(url.startswith("https://") for url in urls))
        self.assertTrue(any(url.endswith("/SHA256SUMS") for url in urls))
        finish.assert_called_once()

    def test_base_image_bootstrap_rejects_checksum_mismatch(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        name = "ubuntu-base-26.04-base-amd64.tar.gz"
        html = f'<a href="{name}">base</a>'.encode()
        sums = f"{'0' * 64}  {name}\n".encode()

        def fake_urlopen(url, timeout=None):
            if url.endswith("/release/"):
                return FakeUrlResponse(html)
            if url.endswith("/SHA256SUMS"):
                return FakeUrlResponse(sums)
            if url.endswith(name):
                return FakeUrlResponse(b"tampered tarball")
            raise AssertionError(url)

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen), \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock, \
             mock.patch.object(chroot, "_finish_bootstrap") as finish:
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                chroot.bootstrap(say=lambda *_: None)
        run_mock.assert_not_called()
        finish.assert_not_called()

    def _debootstrap_fixture(self, chroot, deb_data: bytes, digest: str):
        packages = (
            "Package: debootstrap\nVersion: 1.0.140\n"
            "Filename: pool/main/d/debootstrap/debootstrap_1.0.140_all.deb\n"
            f"SHA256: {digest}\n"
        ).encode()
        return gzip.compress(packages), packages

    def test_debootstrap_download_uses_https_and_checksum(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        deb_data = b"fake debootstrap package"
        digest = hashlib.sha256(deb_data).hexdigest()
        packages_gz, _ = self._debootstrap_fixture(chroot, deb_data, digest)
        urls = []

        def fake_urlopen(url, timeout=None):
            urls.append(url)
            if url.endswith("/Packages.gz"):
                return FakeUrlResponse(packages_gz)
            if url.endswith("/debootstrap_1.0.140_all.deb"):
                return FakeUrlResponse(deb_data)
            raise AssertionError(url)

        def fake_run(cmd, **kwargs):
            self.assertEqual(cmd[:2], ["dpkg-deb", "-x"])
            extract = Path(cmd[3])
            (extract / "usr" / "sbin").mkdir(parents=True)
            (extract / "usr" / "sbin" / "debootstrap").write_text("#!/bin/sh\n")
            (extract / "usr" / "share" / "debootstrap").mkdir(parents=True)
            return 0, "", ""

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen), \
             mock.patch.object(ryzen_pkg_agent, "run", side_effect=fake_run):
            script, db_dir = chroot._debootstrap_from_mirror(say=lambda *_: None)
        self.assertTrue(all(url.startswith("https://") for url in urls))
        self.assertTrue(script.is_file())
        self.assertTrue(db_dir.is_dir())

    def test_debootstrap_extract_failure_cleans_partial_extract(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        deb_data = b"fake debootstrap package"
        digest = hashlib.sha256(deb_data).hexdigest()
        packages_gz, _ = self._debootstrap_fixture(chroot, deb_data, digest)

        def fake_urlopen(url, timeout=None):
            if url.endswith("/Packages.gz"):
                return FakeUrlResponse(packages_gz)
            if url.endswith("/debootstrap_1.0.140_all.deb"):
                return FakeUrlResponse(deb_data)
            raise AssertionError(url)

        def fake_run(cmd, **kwargs):
            target = Path(cmd[3])
            (target / "usr" / "sbin").mkdir(parents=True)
            (target / "usr" / "sbin" / "debootstrap").write_text("#!/bin/sh\n")
            (target / "usr" / "share" / "debootstrap").mkdir(parents=True)
            return 1, "", "extract failed"

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen), \
             mock.patch.object(ryzen_pkg_agent, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "Could not extract debootstrap"):
                chroot._debootstrap_from_mirror(say=lambda *_: None)
        self.assertFalse((chroot.state_dir / "debootstrap-root").exists())
        self.assertEqual(list(chroot.state_dir.glob(".debootstrap-root.*.tmp")), [])
        self.assertFalse((chroot.state_dir / "debootstrap.deb").exists())

    def test_debootstrap_rejects_checksum_mismatch(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        deb_data = b"tampered debootstrap package"
        packages_gz, _ = self._debootstrap_fixture(chroot, deb_data, "0" * 64)

        def fake_urlopen(url, timeout=None):
            if url.endswith("/Packages.gz"):
                return FakeUrlResponse(packages_gz)
            if url.endswith("/debootstrap_1.0.140_all.deb"):
                return FakeUrlResponse(deb_data)
            raise AssertionError(url)

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen), \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock:
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                chroot._debootstrap_from_mirror(say=lambda *_: None)
        run_mock.assert_not_called()

    def test_debootstrap_info_accepts_real_sha512_only_entry(self):
        packages_text = (
            "Package: debootstrap\n"
            "Priority: extra\n"
            "Section: admin\n"
            "Architecture: all\n"
            "Version: 1.0.144ubuntu1\n"
            "Filename: pool/main/d/debootstrap/debootstrap_1.0.144ubuntu1_all.deb\n"
            "Size: 48654\n"
            "SHA512: 0cda1bf03080d4feba74e701195d9d891f4acca54ad560caebff501037979320b25c554ebdb23ccd92c72d11c11d1cc489099ffd72d6e9d741e0c3326f1b5669\n"
            "Description: Bootstrap a basic Debian system\n"
        )
        self.assertEqual(
            ryzen_pkg_agent.debootstrap_package_info(packages_text),
            (
                "pool/main/d/debootstrap/debootstrap_1.0.144ubuntu1_all.deb",
                "0cda1bf03080d4feba74e701195d9d891f4acca54ad560caebff501037979320b25c554ebdb23ccd92c72d11c11d1cc489099ffd72d6e9d741e0c3326f1b5669",
            ),
        )

    def test_debootstrap_download_verifies_real_sha512_metadata(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        deb_data = b"fake debootstrap package"
        digest = hashlib.sha512(deb_data).hexdigest()
        packages = (
            "Package: debootstrap\nVersion: 1.0.144ubuntu1\n"
            "Filename: pool/main/d/debootstrap/debootstrap_1.0.144ubuntu1_all.deb\n"
            f"SHA512: {digest}\n"
        ).encode()
        packages_gz = gzip.compress(packages)

        def fake_urlopen(url, timeout=None):
            if url.endswith("/Packages.gz"):
                return FakeUrlResponse(packages_gz)
            if url.endswith("/debootstrap_1.0.144ubuntu1_all.deb"):
                return FakeUrlResponse(deb_data)
            raise AssertionError(url)

        def fake_run(cmd, **kwargs):
            self.assertEqual(cmd[:2], ["dpkg-deb", "-x"])
            extract = Path(cmd[3])
            (extract / "usr" / "sbin").mkdir(parents=True)
            (extract / "usr" / "sbin" / "debootstrap").write_text("#!/bin/sh\n")
            (extract / "usr" / "share" / "debootstrap").mkdir(parents=True)
            return 0, "", ""

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen), \
             mock.patch("ryzen_pkg_agent.run", side_effect=fake_run):
            script, db_dir = chroot._debootstrap_from_mirror(say=lambda *_: None)
        self.assertTrue(script.is_file())
        self.assertTrue(db_dir.is_dir())

    def test_debootstrap_rejects_tampered_sha512_only_package(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        deb_data = b"tampered debootstrap package"
        packages = (
            "Package: debootstrap\nVersion: 1.0.144ubuntu1\n"
            "Filename: pool/main/d/debootstrap/debootstrap_1.0.144ubuntu1_all.deb\n"
            f"SHA512: {'0' * 128}\n"
        ).encode()
        packages_gz = gzip.compress(packages)

        def fake_urlopen(url, timeout=None):
            if url.endswith("/Packages.gz"):
                return FakeUrlResponse(packages_gz)
            if url.endswith("/debootstrap_1.0.144ubuntu1_all.deb"):
                return FakeUrlResponse(deb_data)
            raise AssertionError(url)

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen), \
             mock.patch.object(ryzen_pkg_agent, "run") as run_mock:
            with self.assertRaisesRegex(RuntimeError, "SHA-512 checksum mismatch"):
                chroot._debootstrap_from_mirror(say=lambda *_: None)
        run_mock.assert_not_called()
        self.assertFalse((chroot.state_dir / "debootstrap.deb").exists())

    def test_debootstrap_cache_rejects_symlinked_root(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        external = Path(tmp.name) / "external-debootstrap"
        script = external / "usr" / "sbin" / "debootstrap"
        script.parent.mkdir(parents=True)
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        (external / "usr" / "share" / "debootstrap").mkdir(parents=True)
        (external / ".ryzen-complete").write_text("ok\n", encoding="utf-8")
        chroot.state_dir.mkdir(parents=True)
        (chroot.state_dir / "debootstrap-root").symlink_to(external)
        with mock.patch.object(
            chroot, "_extract_mirror_package", side_effect=RuntimeError("must redownload")
        ) as extract:
            with self.assertRaisesRegex(RuntimeError, "must redownload"):
                chroot._debootstrap_from_mirror(say=lambda *_: None)
        extract.assert_called_once_with("debootstrap", chroot.state_dir / "debootstrap-root")

    def test_mirror_download_does_not_follow_fixed_deb_symlink(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        deb_data = b"fake debootstrap package"
        digest = hashlib.sha256(deb_data).hexdigest()
        packages_gz, _ = self._debootstrap_fixture(chroot, deb_data, digest)
        chroot.state_dir.mkdir(parents=True)
        external = Path(tmp.name) / "external-target"
        external.write_bytes(b"keep")
        (chroot.state_dir / "debootstrap.deb").symlink_to(external)

        def fake_urlopen(url, timeout=None):
            if url.endswith("/Packages.gz"):
                return FakeUrlResponse(packages_gz)
            if url.endswith("/debootstrap_1.0.140_all.deb"):
                return FakeUrlResponse(deb_data)
            raise AssertionError(url)

        with mock.patch("ryzen_pkg_agent.https_urlopen", side_effect=fake_urlopen):
            deb = chroot._download_mirror_package("debootstrap")
        try:
            self.assertEqual(deb.read_bytes(), deb_data)
            self.assertNotEqual(deb.name, "debootstrap.deb")
            self.assertEqual(external.read_bytes(), b"keep")
        finally:
            deb.unlink(missing_ok=True)

    def test_debootstrap_command_uses_https_without_skipping_gpg(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        script = chroot.state_dir / "debootstrap-root" / "usr" / "sbin" / "debootstrap"
        db_dir = chroot.state_dir / "debootstrap-root" / "usr" / "share" / "debootstrap"
        script.parent.mkdir(parents=True)
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        db_dir.mkdir(parents=True)
        keyring = chroot.state_dir / "host-keyring.gpg"
        keyring.write_bytes(b"keyring")
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return 0, "", ""

        chroot.use_preload = False
        with mock.patch.object(chroot, "_debootstrap_from_mirror", return_value=(script, db_dir)), \
             mock.patch.object(chroot, "_unshare", return_value=[]), \
             mock.patch.object(chroot, "_prepare_devices"), \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_PATH", keyring), \
             mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/gpgv"), \
             mock.patch("ryzen_pkg_agent.run", side_effect=fake_run), \
             mock.patch.object(chroot, "run", return_value=(0, "", "")):
            chroot._bootstrap_debootstrap(say=lambda *_: None)
        cmd = calls[0]
        self.assertNotIn("--no-check-gpg", cmd)
        self.assertIn(f"--keyring={keyring}", cmd)
        self.assertIn("--force-check-gpg", cmd)
        self.assertEqual(cmd[-1], "https://archive.ubuntu.com/ubuntu")

    def test_debootstrap_fails_clearly_without_gpgv(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        with mock.patch.object(chroot, "_debootstrap_from_mirror") as mirror, \
             mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value=None), \
             mock.patch("ryzen_pkg_agent.run") as run_mock:
            with self.assertRaisesRegex(RuntimeError, "^debootstrap needs gpgv"):
                chroot._bootstrap_debootstrap(say=lambda *_: None)
        mirror.assert_not_called()
        run_mock.assert_not_called()

    def test_debootstrap_fails_clearly_when_keyring_is_missing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        missing = chroot.state_dir / "missing-keyring.gpg"
        missing_local = chroot.state_dir / "missing-local-keyring.gpg"
        with mock.patch.object(chroot, "_debootstrap_from_mirror") as mirror, \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_PATH", missing), \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_LOCAL_PATH", missing_local), \
             mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/gpgv"), \
             mock.patch("ryzen_pkg_agent.https_urlopen") as urlopen, \
             mock.patch("ryzen_pkg_agent.run") as run_mock:
            with self.assertRaisesRegex(
                RuntimeError, "^debootstrap needs the Ubuntu archive keyring.*will not download"
            ):
                chroot._bootstrap_debootstrap(say=lambda *_: None)
        mirror.assert_not_called()
        urlopen.assert_not_called()
        run_mock.assert_not_called()

    def test_debootstrap_uses_pinned_local_keyring_when_host_keyring_is_missing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        script = chroot.state_dir / "debootstrap-root" / "usr" / "sbin" / "debootstrap"
        db_dir = chroot.state_dir / "debootstrap-root" / "usr" / "share" / "debootstrap"
        script.parent.mkdir(parents=True)
        script.write_text("#!/bin/sh\n", encoding="utf-8")
        db_dir.mkdir(parents=True)
        missing = chroot.state_dir / "missing-keyring.gpg"
        local_keyring = chroot.state_dir / "pinned-keyring.gpg"
        local_data = b"pinned local keyring"
        local_keyring.write_bytes(local_data)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return 0, "", ""

        chroot.use_preload = False
        with mock.patch.object(chroot, "_debootstrap_from_mirror", return_value=(script, db_dir)), \
             mock.patch.object(chroot, "_unshare", return_value=[]), \
             mock.patch.object(chroot, "_prepare_devices"), \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_PATH", missing), \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_LOCAL_PATH", local_keyring), \
             mock.patch.object(
                 ryzen_pkg_agent, "UBUNTU_KEYRING_LOCAL_SHA256", hashlib.sha256(local_data).hexdigest()
             ), \
             mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/gpgv"), \
             mock.patch("ryzen_pkg_agent.https_urlopen") as urlopen, \
             mock.patch("ryzen_pkg_agent.run", side_effect=fake_run), \
             mock.patch.object(chroot, "run", return_value=(0, "", "")):
            chroot._bootstrap_debootstrap(say=lambda *_: None)
        urlopen.assert_not_called()
        cmd = next(cmd for cmd in calls if str(script) in cmd)
        self.assertIn(f"--keyring={local_keyring}", cmd)
        self.assertIn("--force-check-gpg", cmd)

    def test_debootstrap_rejects_corrupt_pinned_local_keyring(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        chroot.state_dir.mkdir(parents=True)
        missing = chroot.state_dir / "missing-keyring.gpg"
        local_keyring = chroot.state_dir / "pinned-keyring.gpg"
        local_keyring.write_bytes(b"tampered keyring")
        with mock.patch.object(chroot, "_debootstrap_from_mirror") as mirror, \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_PATH", missing), \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_LOCAL_PATH", local_keyring), \
             mock.patch.object(ryzen_pkg_agent, "UBUNTU_KEYRING_LOCAL_SHA256", "0" * 64), \
             mock.patch.object(ryzen_pkg_agent.shutil, "which", return_value="/usr/bin/gpgv"), \
             mock.patch("ryzen_pkg_agent.https_urlopen") as urlopen, \
             mock.patch("ryzen_pkg_agent.run") as run_mock:
            with self.assertRaisesRegex(
                RuntimeError, "^debootstrap needs the Ubuntu archive keyring.*does not match its expected SHA-256"
            ):
                chroot._bootstrap_debootstrap(say=lambda *_: None)
        mirror.assert_not_called()
        urlopen.assert_not_called()
        run_mock.assert_not_called()

    def test_chroot_apt_sources_use_https(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        (chroot.root / "etc" / "apt").mkdir(parents=True)
        chroot._write_config()
        text = (chroot.root / "etc" / "apt" / "sources.list").read_text(encoding="utf-8")
        self.assertNotIn("http://", text)
        self.assertIn(
            "deb https://archive.ubuntu.com/ubuntu resolute main universe restricted multiverse", text
        )
        self.assertIn(
            "deb-src https://security.ubuntu.com/ubuntu resolute-security main universe restricted multiverse",
            text,
        )

    def test_chroot_supplies_ca_certificates_for_https_apt(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        host_bundle = Path(tmp.name) / "host-ca.crt"
        host_bundle.write_bytes(b"fake ca bundle")
        with mock.patch.object(ryzen_pkg_agent, "HOST_CA_BUNDLE_PATH", host_bundle):
            chroot._supply_ca_certificates()
        bundle = chroot.root / "etc" / "ssl" / "certs" / "ca-certificates.crt"
        self.assertEqual(bundle.read_bytes(), b"fake ca bundle")
        ssl_dir = chroot.root / "usr" / "lib" / "ssl"
        self.assertEqual(os.readlink(ssl_dir / "cert.pem"), "/etc/ssl/certs/ca-certificates.crt")
        self.assertEqual(os.readlink(ssl_dir / "certs"), "/etc/ssl/certs")

    def test_chroot_ca_certificate_setup_requires_host_bundle(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chroot = self.make_chroot(tmp)
        missing = Path(tmp.name) / "missing-ca.crt"
        with mock.patch.object(ryzen_pkg_agent, "HOST_CA_BUNDLE_PATH", missing):
            with self.assertRaisesRegex(RuntimeError, "CA certificate bundle"):
                chroot._supply_ca_certificates()

    def test_chroot_download_blocks_https_to_http_redirect(self):
        handler = ryzen_pkg_agent._HTTPSOnlyRedirectHandler()
        req = ryzen_pkg_agent.urllib.request.Request("https://archive.ubuntu.com/ubuntu/")
        with self.assertRaises(ryzen_pkg_agent.urllib.error.URLError):
            handler.redirect_request(
                req, None, 302, "Found", {},
                "http://archive.ubuntu.com/ubuntu/",
            )
        moved = handler.redirect_request(
            req, None, 302, "Found", {},
            "https://archive.ubuntu.com/ubuntu/dists/",
        )
        self.assertEqual(moved.full_url, "https://archive.ubuntu.com/ubuntu/dists/")

    def test_checksum_from_sums_parses_star_and_dot_slash(self):
        digest = "a" * 64
        text = f"{digest} *ubuntu-base-26.04-base-amd64.tar.gz\n"
        self.assertEqual(
            ryzen_pkg_agent.checksum_from_sums(text, "ubuntu-base-26.04-base-amd64.tar.gz"),
            digest,
        )
        self.assertIsNone(ryzen_pkg_agent.checksum_from_sums(text, "other.tar.gz"))
        real = (
            "ff50c868fa972e956b6406d7efc6e3e47746247f5b301a7c29465e609788c3fc *ubuntu-base-26.10-base-amd64.tar.gz\n"
            "8b7ea4ed71a92873f7f4e260a3defe0d9ed85cb69c0155b12414208f79fa0f2d *ubuntu-base-26.10-base-arm64.tar.gz\n"
        )
        self.assertEqual(
            ryzen_pkg_agent.checksum_from_sums(real, "ubuntu-base-26.10-base-amd64.tar.gz"),
            "ff50c868fa972e956b6406d7efc6e3e47746247f5b301a7c29465e609788c3fc",
        )


class LaunchpadFallbackCheckTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_check_deb_accepts_all_architecture(self):
        path = self.root / "hello_1.0_all.deb"
        path.write_bytes(b"deb")
        fields = "Package: hello\nVersion: 1.0\nArchitecture: all\n"
        with mock.patch.object(lp, "run", return_value=(0, fields, "")):
            self.assertEqual(lp.check_deb(path, "hello", "1.0", "amd64"), (3, "all"))

    def test_check_deb_rejects_wrong_name(self):
        path = self.root / "hello_1.0_amd64.deb"
        path.write_bytes(b"deb")
        fields = "Package: hello\nVersion: 1.0\nArchitecture: all\n"
        with mock.patch.object(lp, "run", return_value=(0, fields, "")):
            with self.assertRaises(lp.CheckFailure):
                lp.check_deb(path, "hello", "1.0", "amd64")

    def test_choose_candidate_skips_upgrades_that_change_other_packages(self):
        class Chroot:
            use_preload = False

            def available_versions(self, names):
                return {"drops": {"2.0"}, "extra": {"2.0"}, "good": {"2.0"}, "same": {"1.0"}}

            def apt(self, *args):
                return ["apt-get", *args]

            def run(self, cmd, **kwargs):
                if cmd[-1] == "drops=2.0":
                    return 0, (
                        "Inst drops [1.0] (2.0 Ubuntu:test [amd64])\n"
                        "Remv other [1.0]\n"
                    ), ""
                if cmd[-1] == "extra=2.0":
                    return 0, (
                        "Inst extra [1.0] (2.0 Ubuntu:test [amd64])\n"
                        "Inst dep [1.0] (1.0 Ubuntu:test [amd64])\n"
                    ), ""
                if cmd[-1] == "good=2.0":
                    return 0, "Inst good [1.0] (2.0 Ubuntu:test [amd64])\n", ""
                return 1, "", "unexpected simulation"

        baseline = {"drops": "1.0", "extra": "1.0", "good": "1.0", "same": "1.0"}
        agent = mock.Mock(chroot=Chroot())
        with mock.patch.object(lp, "run", return_value=(0, "", "")):
            candidate = lp.choose_candidate(agent, baseline)
        self.assertEqual(candidate, ("good", "1.0", "2.0", {"2.0"}))

    def test_chroot_series_prefers_marker_file(self):
        root = self.root / "chroot"
        root.mkdir()
        (root / ".ryzen-chroot").write_text(json.dumps({"series": "plucky"}), encoding="utf-8")
        chroot = mock.Mock(series="noble", root=root)
        self.assertEqual(lp.chroot_series(chroot), "plucky")

    def test_superseded_versions_filters_pockets_and_sorts(self):
        entries = {"entries": [
            {"binary_package_version": "2.0", "pocket": "Updates"},
            {"binary_package_version": "1.0", "pocket": "Release"},
            {"binary_package_version": "3.0", "pocket": "Proposed"},
            {"binary_package_version": "2.0", "pocket": "Security"},
        ]}
        chroot = mock.Mock(series="plucky", arch="amd64", root=None)
        with mock.patch.object(cve_patch, "http_get", return_value=json.dumps(entries).encode()) as get:
            self.assertEqual(lp.superseded_versions(chroot, "libfoo"), ["1.0", "2.0"])
        url = get.call_args.args[0]
        self.assertIn("binary_name=libfoo", url)
        self.assertIn("status=Superseded", url)
        self.assertIn("plucky%2Famd64", url)

    def test_superseded_versions_fails_when_launchpad_is_unreachable(self):
        chroot = mock.Mock(series="plucky", arch="amd64", root=None)
        with mock.patch.object(cve_patch, "http_get", return_value=None):
            with self.assertRaises(lp.CheckFailure):
                lp.superseded_versions(chroot, "libfoo")

    def test_check_old_deb_available_requires_file_and_cleans_temp(self):
        chroot = mock.Mock(arch="amd64")
        chroot.download_old_deb.return_value = None
        with self.assertRaises(lp.CheckFailure):
            lp.check_old_deb_available(chroot, "hello", "1.0", self.root)
        path = self.root / "hello_1.0_amd64.deb"
        path.write_bytes(b"deb")
        chroot.download_old_deb.return_value = path
        with mock.patch.object(lp, "check_deb", return_value=(3, "amd64")) as check:
            lp.check_old_deb_available(chroot, "hello", "1.0", self.root)
        check.assert_called_once_with(path, "hello", "1.0", "amd64")
        self.assertEqual(list(self.root.glob("preflight-*")), [])

    def test_setup_old_version_installs_from_launchpad(self):
        work = self.root / "work"
        work.mkdir()
        chroot_root = self.root / "chroot"
        (chroot_root / "tmp").mkdir(parents=True)
        versions = {"good": "2.0"}

        class Chroot:
            root = chroot_root
            series = "plucky"
            arch = "amd64"
            use_preload = False

            def available_versions(self, names):
                return {"good": {"2.0"}}

            def apt(self, *args):
                return ["apt-get", *args]

            def download_old_deb(self, name, old, dest_dir):
                dest = dest_dir / f"{name}_{old}_amd64.deb"
                dest.write_bytes(b"deb")
                return dest

            def run(self, cmd, **kwargs):
                if cmd[-1] == "/tmp/good_1.0_amd64.deb":
                    if "-y" in cmd:
                        versions["good"] = "1.0"
                        return 0, "Setting up good (1.0) ...\n", ""
                    return 0, "Inst good [2.0] (1.0 Ubuntu:test [amd64])\n", ""
                if cmd[-1] == "good=2.0":
                    return 0, "Inst good [1.0] (2.0 Ubuntu:test [amd64])\n", ""
                return 1, "", "unexpected command"

            def package_versions(self):
                return dict(versions)

        agent = mock.Mock(chroot=Chroot())
        with mock.patch.object(lp, "superseded_versions", return_value=["1.0"]), \
             mock.patch.object(cve_patch, "dpkg_compare", return_value=True), \
             mock.patch.object(lp, "run", return_value=(0, "", "")), \
             mock.patch.object(lp, "check_deb", return_value=(3, "amd64")):
            candidate, test_baseline = lp.setup_old_version(agent, {"good": "2.0"}, work)
        self.assertEqual(candidate, ("good", "1.0", "2.0", {"2.0"}))
        self.assertEqual(test_baseline, {"good": "1.0"})
        self.assertEqual(versions["good"], "1.0")
        self.assertFalse((work / "setup-debs").exists())
        self.assertFalse((chroot_root / "tmp" / "good_1.0_amd64.deb").exists())

    def test_restore_package_allows_downgrades(self):
        calls = []

        class Chroot:
            use_preload = False

            def apt(self, *args):
                return ["apt-get", *args]

            def run(self, cmd, **kwargs):
                calls.append(cmd)
                return 0, "", ""

        agent = mock.Mock(chroot=Chroot())
        agent.hold_chroot_lock.return_value = contextlib.nullcontext()
        lp.restore_package(agent, "good", "1.0")
        self.assertIn("--allow-downgrades", calls[0])
        self.assertIn("good=1.0", calls[0])

    def test_setup_old_version_rolls_back_changed_packages(self):
        work = self.root / "work"
        work.mkdir()
        chroot_root = self.root / "chroot"
        (chroot_root / "tmp").mkdir(parents=True)
        versions = {"good": "2.0", "other": "1.0"}

        class Chroot:
            root = chroot_root
            series = "plucky"
            arch = "amd64"
            use_preload = False

            def available_versions(self, names):
                return {"good": {"2.0"}}

            def apt(self, *args):
                return ["apt-get", *args]

            def download_old_deb(self, name, old, dest_dir):
                dest = dest_dir / f"{name}_{old}_amd64.deb"
                dest.write_bytes(b"deb")
                return dest

            def run(self, cmd, **kwargs):
                if cmd[-1] == "/tmp/good_1.0_amd64.deb":
                    if "-y" in cmd:
                        versions["good"] = "1.0"
                        versions["other"] = "2.0"
                        return 0, "", ""
                    return 0, "Inst good [2.0] (1.0 Ubuntu:test [amd64])\n", ""
                if cmd[-1] == "good=2.0":
                    versions["good"] = "2.0"
                    return 0, "", ""
                return 1, "", "unexpected command"

            def package_versions(self):
                return dict(versions)

        agent = mock.Mock(chroot=Chroot())
        agent.hold_chroot_lock.return_value = contextlib.nullcontext()
        with mock.patch.object(lp, "superseded_versions", return_value=["1.0"]), \
             mock.patch.object(cve_patch, "dpkg_compare", return_value=True), \
             mock.patch.object(lp, "check_deb", return_value=(3, "amd64")):
            with self.assertRaises(lp.CheckFailure):
                lp.setup_old_version(agent, {"good": "2.0", "other": "1.0"}, work)
        self.assertEqual(versions["good"], "2.0")


class DownloadOldDebTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.chroot = CleanChroot(self.root / "sysroot", "noble", "http://archive.ubuntu.com/ubuntu", "amd64", self.root / "state")
        self.dest = self.root / ".ryzen-build-deps-debs"

    def test_download_verifies_metadata_and_url_rules(self):
        metadata = "Package: zlib1g\nVersion: 1:1.3\nArchitecture: amd64\n"
        digest = hashlib.sha256(b"deb").hexdigest()
        with mock.patch.object(cve_patch, "http_get", return_value=b"deb") as get, \
             mock.patch.object(cve_patch, "url_is_public", return_value=True), \
             mock.patch.object(ryzen_pkg_agent, "launchpad_binary_digests",
                               return_value={"zlib1g_1.3_amd64.deb": digest}) as digests, \
             mock.patch("ryzen_pkg_agent.run", return_value=(0, metadata, "")) as dpkg:
            path = self.chroot.download_old_deb("zlib1g", "1:1.3", self.dest)
        self.assertEqual(path, self.dest / "zlib1g_1.3_amd64.deb")
        self.assertEqual(path.read_bytes(), b"deb")
        self.assertFalse((self.dest / "zlib1g_1.3_amd64.deb.part").exists())
        digests.assert_called_once_with("zlib1g", "1:1.3", "amd64", "noble")
        args, kwargs = get.call_args
        self.assertEqual(
            args[0], "https://launchpad.net/ubuntu/+archive/primary/+files/zlib1g_1.3_amd64.deb"
        )
        self.assertIs(kwargs["check"], launchpad_deb_url_allowed)
        self.assertIn("Architecture", dpkg.call_args.args[0])

    def test_download_url_rules_require_https_launchpad(self):
        with mock.patch.object(cve_patch, "url_is_public", return_value=True):
            self.assertTrue(launchpad_deb_url_allowed(
                "https://launchpad.net/ubuntu/+archive/primary/+files/x_1_amd64.deb"
            ))
            self.assertTrue(launchpad_deb_url_allowed("https://launchpadlibrarian.net/1/x.deb"))
            self.assertFalse(launchpad_deb_url_allowed("http://launchpad.net/x.deb"))
            self.assertFalse(launchpad_deb_url_allowed("https://example.com/x.deb"))
            self.assertFalse(launchpad_deb_url_allowed("https://launchpad.net:8443/x.deb"))
            self.assertFalse(launchpad_deb_url_allowed("https://user@launchpad.net/x.deb"))

    def test_launchpad_api_url_rules_require_https_api_host(self):
        with mock.patch.object(cve_patch, "url_is_public", return_value=True):
            self.assertTrue(launchpad_api_url_allowed(
                "https://api.launchpad.net/devel/ubuntu/+archive/primary"
            ))
            self.assertFalse(launchpad_api_url_allowed("http://api.launchpad.net/x"))
            self.assertFalse(launchpad_api_url_allowed("https://launchpad.net/x"))
            self.assertFalse(launchpad_api_url_allowed("https://example.com/x"))
            self.assertFalse(launchpad_api_url_allowed("https://api.launchpad.net:8443/x"))
            self.assertFalse(launchpad_api_url_allowed("https://user@api.launchpad.net/x"))

    def test_launchpad_binary_digests_reads_file_metadata(self):
        entries = {"entries": [
            {"binary_package_version": "1:1.3", "pocket": "Release",
             "self_link": "https://api.launchpad.net/devel/ubuntu/+archive/primary/+binarypub/1"},
            {"binary_package_version": "9.9", "pocket": "Release",
             "self_link": "https://api.launchpad.net/devel/ubuntu/+archive/primary/+binarypub/2"},
            {"binary_package_version": "1:1.3", "pocket": "Proposed",
             "self_link": "https://api.launchpad.net/devel/ubuntu/+archive/primary/+binarypub/3"},
            {"binary_package_version": "1:1.3", "pocket": "Updates",
             "self_link": "https://example.com/+binarypub/4"},
        ]}
        digest = "ab" * 32
        files = [
            {"url": "https://launchpad.net/ubuntu/+archive/primary/+files/zlib1g_1.3_amd64.deb",
             "sha256": digest.upper()},
            {"url": "https://launchpad.net/ubuntu/+archive/primary/+files/zlib1g_1.3_all.deb",
             "sha256": "bad"},
        ]
        with mock.patch.object(cve_patch, "http_get",
                               side_effect=[json.dumps(entries).encode(),
                                            json.dumps(files).encode()]) as get, \
             mock.patch.object(cve_patch, "url_is_public", return_value=True):
            result = launchpad_binary_digests("zlib1g", "1:1.3", "amd64", "plucky")
        self.assertEqual(result, {"zlib1g_1.3_amd64.deb": digest})
        self.assertEqual(get.call_count, 2)
        self.assertIn("status=Superseded", get.call_args_list[0].args[0])
        self.assertIn("binaryFileUrls&include_meta=true", get.call_args_list[1].args[0])
        with mock.patch.object(cve_patch, "http_get", return_value=b"not json"), \
             mock.patch.object(cve_patch, "url_is_public", return_value=True):
            self.assertEqual(launchpad_binary_digests("zlib1g", "1:1.3", "amd64", "plucky"), {})

    def test_download_rejects_wrong_metadata_and_tries_all_arch(self):
        wrong = "Package: zlib1g\nVersion: 9.9\nArchitecture: amd64\n"
        right = "Package: zlib1g\nVersion: 1:1.3\nArchitecture: all\n"
        digest = hashlib.sha256(b"deb").hexdigest()
        digests = {"zlib1g_1.3_amd64.deb": digest, "zlib1g_1.3_all.deb": digest}
        with mock.patch.object(cve_patch, "http_get", return_value=b"deb") as get, \
             mock.patch.object(cve_patch, "url_is_public", return_value=True), \
             mock.patch.object(ryzen_pkg_agent, "launchpad_binary_digests", return_value=digests), \
             mock.patch("ryzen_pkg_agent.run", side_effect=[(0, wrong, ""), (0, right, "")]):
            path = self.chroot.download_old_deb("zlib1g", "1:1.3", self.dest)
        self.assertEqual(path, self.dest / "zlib1g_1.3_all.deb")
        self.assertEqual(get.call_count, 2)
        self.assertFalse((self.dest / "zlib1g_1.3_amd64.deb.part").exists())
        self.assertFalse((self.dest / "zlib1g_1.3_amd64.deb").exists())

    def test_download_rejects_wrong_or_missing_checksum(self):
        wrong = hashlib.sha256(b"other").hexdigest()
        with mock.patch.object(cve_patch, "http_get", return_value=b"deb") as get, \
             mock.patch.object(cve_patch, "url_is_public", return_value=True), \
             mock.patch.object(ryzen_pkg_agent, "launchpad_binary_digests",
                               return_value={"zlib1g_1.3_amd64.deb": wrong}), \
             mock.patch("ryzen_pkg_agent.run") as dpkg:
            self.assertIsNone(self.chroot.download_old_deb("zlib1g", "1:1.3", self.dest))
        self.assertEqual(get.call_count, 1)
        dpkg.assert_not_called()
        self.assertFalse((self.dest / "zlib1g_1.3_amd64.deb.part").exists())
        with mock.patch.object(cve_patch, "http_get") as get, \
             mock.patch.object(ryzen_pkg_agent, "launchpad_binary_digests", return_value={}):
            self.assertIsNone(self.chroot.download_old_deb("zlib1g", "1:1.3", self.dest))
        get.assert_not_called()

    def test_download_does_not_follow_fixed_part_symlink(self):
        metadata = "Package: zlib1g\nVersion: 1:1.3\nArchitecture: amd64\n"
        digest = hashlib.sha256(b"deb").hexdigest()
        self.dest.mkdir(parents=True)
        external = self.root / "external-target"
        external.write_bytes(b"keep")
        (self.dest / "zlib1g_1.3_amd64.deb.part").symlink_to(external)
        with mock.patch.object(cve_patch, "http_get", return_value=b"deb"), \
             mock.patch.object(cve_patch, "url_is_public", return_value=True), \
             mock.patch.object(ryzen_pkg_agent, "launchpad_binary_digests",
                               return_value={"zlib1g_1.3_amd64.deb": digest}), \
             mock.patch("ryzen_pkg_agent.run", return_value=(0, metadata, "")):
            path = self.chroot.download_old_deb("zlib1g", "1:1.3", self.dest)
        self.assertEqual(path, self.dest / "zlib1g_1.3_amd64.deb")
        self.assertEqual(external.read_bytes(), b"keep")

    def test_download_returns_none_and_removes_part_file_on_write_error(self):
        digest = hashlib.sha256(b"deb").hexdigest()
        with mock.patch.object(cve_patch, "http_get", return_value=b"deb"), \
             mock.patch.object(cve_patch, "url_is_public", return_value=True), \
             mock.patch.object(ryzen_pkg_agent, "launchpad_binary_digests",
                               return_value={"zlib1g_1.3_amd64.deb": digest}), \
             mock.patch.object(Path, "write_bytes", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.chroot.download_old_deb("zlib1g", "1:1.3", self.dest)
        self.assertFalse((self.dest / "zlib1g_1.3_amd64.deb.part").exists())


class VerifyProvenanceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.deb = self.root / "demo_1.0_amd64.deb"
        self.deb.write_bytes(b"debdata")
        sha = hashlib.sha256(b"debdata").hexdigest()
        self.manifest = {
            "schema": 1,
            "package": "demo",
            "source_version": "1.0",
            "arch": "amd64",
            "artifacts": [{"filename": self.deb.name, "sha256": sha, "size": 7,
                           "package": "demo", "version": "1.0", "architecture": "amd64"}],
            "cve_patches": {
                "applied": ["CVE-2026-1", "local-fix.patch"],
                "official": [{"cve": "CVE-2026-1", "source": "debian", "patches": ["a.patch"]}],
                "local": [{"name": "local-fix.patch", "message": "Fix build"}],
            },
            "build_flags": {
                "arch": "native", "cflags": "-O3 -march=native -fno-plt",
                "ldflags": "-Wl,-z,now", "linker": "mold",
                "plan": {"extra_cflags": "-fno-plt"},
            },
            "benchmark": {
                "command": "demo", "verdict": "faster", "reliable": True,
                "noisy": False, "change_percent": -10.0, "runs": 6,
                "pinned_cpu": 2, "stock_version": "demo 1.0",
                "tuned_version": "demo 1.0", "stock_median_seconds": 0.003,
                "tuned_median_seconds": 0.0027, "error": None,
            },
        }
        self.manifest_path = self.root / "provenance.json"
        self.write_manifest()

    def write_manifest(self):
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")

    def run_main(self, args, metadata=None):
        meta = metadata or {"Package": "demo", "Version": "1.0", "Architecture": "amd64"}
        out = f"Package: {meta['Package']}\nVersion: {meta['Version']}\nArchitecture: {meta['Architecture']}\n"
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(verify_provenance, "run", return_value=(0, out, "")), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = verify_provenance.main(args)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_success_prints_checksum_cve_flags_and_benchmark(self):
        rc, out, err = self.run_main([str(self.deb)])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("OK: demo_1.0_amd64.deb", out)
        self.assertIn("PASS:", out)
        self.assertIn("CVE-2026-1", out)
        self.assertIn("local-fix.patch", out)
        self.assertIn("cflags: -O3 -march=native -fno-plt", out)
        self.assertIn("plan.extra_cflags: -fno-plt", out)
        self.assertIn("verdict: faster", out)
        self.assertIn("stock_median_seconds: 3.00 ms", out)
        self.assertIn("tuned_median_seconds: 2.70 ms", out)

    def test_provenance_flag_and_positional_path_work(self):
        other = self.root / "other.json"
        other.write_text(self.manifest_path.read_text(encoding="utf-8"), encoding="utf-8")
        self.manifest_path.unlink()
        rc, out, _ = self.run_main([str(self.deb), "--provenance", str(other)])
        self.assertEqual(rc, 0)
        self.assertIn("PASS:", out)
        rc, out, _ = self.run_main([str(self.deb), str(other)])
        self.assertEqual(rc, 0)
        self.assertIn("PASS:", out)

    def test_bad_checksum_and_version_fail(self):
        self.manifest["artifacts"][0]["sha256"] = "0" * 64
        self.manifest["artifacts"][0]["version"] = "9.9"
        self.write_manifest()
        rc, out, _ = self.run_main([str(self.deb)])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL: checksum mismatch", out)
        self.assertIn("FAIL: version mismatch", out)
        self.assertNotIn("PASS:", out)

    def test_package_and_architecture_mismatches_fail(self):
        self.manifest["artifacts"][0]["package"] = "other"
        self.manifest["artifacts"][0]["architecture"] = "arm64"
        self.write_manifest()
        rc, out, _ = self.run_main([str(self.deb)])
        self.assertEqual(rc, 1)
        self.assertIn("FAIL: package mismatch", out)
        self.assertIn("FAIL: architecture mismatch", out)

    def test_unlisted_deb_fails(self):
        other = self.root / "other_1.0_amd64.deb"
        other.write_bytes(b"other")
        rc, out, err = self.run_main([str(other)])
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("is not listed in the manifest", err)

    def test_malformed_manifest_sections_fail_cleanly(self):
        cases = (
            ({"cve_patches": ["CVE-2026-1"]}, "cve_patches"),
            ({"cve_patches": {"applied": "CVE-2026-1"}}, "cve_patches.applied"),
            ({"cve_patches": {"official": "bad"}}, "cve_patches.official"),
            ({"cve_patches": {"official": [{"cve": "CVE-2026-1", "patches": "a.patch"}]}},
             "patches"),
            ({"build_flags": ["-O3"]}, "build_flags"),
        )
        for overrides, expected in cases:
            with self.subTest(expected=expected):
                manifest = json.loads(json.dumps(self.manifest))
                manifest.update(overrides)
                self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
                rc, out, err = self.run_main([str(self.deb)])
                self.assertEqual(rc, 1)
                self.assertEqual(out, "")
                self.assertIn("FAIL:", err)
                self.assertIn(expected, err)
                self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
