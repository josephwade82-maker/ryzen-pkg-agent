"""Fetch and apply official security patches for open CVEs of Debian/Ubuntu packages.

Sources, tried in order:
  1. Packaging patches (debian/patches/*) from the Debian fixed version, read
     from the .debian.tar.xz in the Debian archive.
  2. Packaging patches from a newer Ubuntu version in the security/updates
     pocket for this series (Launchpad API and files).
  3. Upstream commit links on the Debian security tracker CVE page (cgit,
     git.kernel.org, GitHub, GitLab).

A patch path must stay inside the source tree, and a patch must pass
`patch -p1 --dry-run` (or -p0) before it is applied. A patch that does not
apply is reported, not forced. CVE data comes from the Debian security tracker
JSON file, cached for a few hours.
"""

from __future__ import annotations

import html
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from functools import cmp_to_key
from pathlib import Path, PurePosixPath

TRACKER_JSON = "https://security-tracker.debian.org/tracker/data/json"
TRACKER_CVE = "https://security-tracker.debian.org/tracker/{cve}"
DEBIAN_POOL = "https://deb.debian.org/debian/pool/main/{prefix}/{pkg}/{file}"
DEBIAN_SEC_POOL = "https://security.debian.org/debian-security/pool/updates/main/{prefix}/{pkg}/{file}"
LAUNCHPAD = "https://api.launchpad.net/1.0/ubuntu/+archive/primary"
LAUNCHPAD_FILES = "https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/{pkg}/{version}/{file}"
CACHE_NAME = "debian-security-tracker.json"
MAX_CVE_PER_RUN = 10
MAX_PATCHES_PER_SOURCE = 15

# Hosts whose commit pages can become upstream patch links.
KNOWN_UPSTREAM_HOSTS = frozenset({
    "github.com", "gitlab.com", "gitlab.freedesktop.org", "gitlab.gnome.org",
    "gitlab.kernel.org", "gitlab.xfce.org", "git.kernel.org",
    "cgit.freedesktop.org", "git.savannah.gnu.org", "git.savannah.nongnu.org",
    "sourceware.org",
})

# Known-host links on CVE pages that are not patch sources.
SKIP_LINK_PARTS = ("github.com/advisories", "github.com/search")


def _ip_is_public(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global


def _public_addresses(host: str, port: int | None) -> list[tuple]:
    """Resolve host and return addresses only when all of them are public."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"could not resolve {host}")
    addresses = []
    for family, socktype, proto, _, sockaddr in infos:
        address = sockaddr[0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise OSError(f"bad address for {host}: {address}") from exc
        if not _ip_is_public(ip):
            raise OSError(f"blocked local or private address for {host}: {address}")
        addresses.append((family, socktype, proto, sockaddr))
    return addresses


def url_is_public(url: str) -> bool:
    """Return True when url is http(s) and all resolved addresses are public."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        parts.port
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        return False
    host = host.lower().rstrip(".")
    if not host:
        return False
    try:
        _public_addresses(host, None)
    except (OSError, UnicodeError):
        return False
    return True


def _connect_public(host: str, port: int, timeout, source_address=None):
    """Connect to a checked address so DNS cannot change it after the check."""
    last_error = None
    for family, socktype, proto, sockaddr in _public_addresses(host, port):
        sock = socket.socket(family, socktype, proto)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
    raise last_error or OSError(f"could not connect to {host}")


class _SafeHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = _connect_public(
            self.host, self.port, self.timeout, getattr(self, "source_address", None)
        )
        if self._tunnel_host:
            self._tunnel()


class _SafeHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        _SafeHTTPConnection.connect(self)
        server_hostname = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


class _SafeHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_SafeHTTPConnection, req)


class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_SafeHTTPSConnection, req, context=self._context)


class _PublicRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, check=None):
        self.check = check or url_is_public

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.check(newurl):
            raise urllib.error.URLError("blocked redirect to an unsafe address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_get(url: str, timeout: int = 60, limit: int | None = None, check=None) -> bytes | None:
    check = check or url_is_public
    if not check(url):
        return None
    req = urllib.request.Request(url, headers={"User-Agent": "ryzen-pkg-agent/1.0"})
    opener = urllib.request.build_opener(
        _SafeHTTPHandler, _SafeHTTPSHandler, _PublicRedirectHandler(check)
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.read() if limit is None else resp.read(limit)
    except (urllib.error.URLError, OSError, ValueError):
        return None


SECRET_ENV_NAMES = ("LLM_API_KEY",)


def clean_host_env() -> dict[str, str]:
    """Return a copy of the host environment without secret variables."""
    env = os.environ.copy()
    for name in SECRET_ENV_NAMES:
        env.pop(name, None)
    return env


_host_env = clean_host_env


def dpkg_compare(a: str, op: str, b: str) -> bool:
    proc = subprocess.run(
        ["dpkg", "--compare-versions", a, op, b],
        capture_output=True, text=True, env=_host_env(),
    )
    return proc.returncode == 0


def sort_versions(versions) -> list[str]:
    def cmp(a: str, b: str) -> int:
        if dpkg_compare(a, "lt", b):
            return -1
        return 1 if dpkg_compare(b, "lt", a) else 0
    return sorted(set(versions), key=cmp_to_key(cmp))


# --- CVE data ----------------------------------------------------------------
def load_tracker(cache_dir: Path, max_age: float = 6 * 3600) -> dict:
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / CACHE_NAME
    cached = None
    fresh = False
    if path.is_file():
        try:
            cached_data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(cached_data, dict):
                cached = cached_data
                fresh = time.time() - path.stat().st_mtime < max_age
        except (OSError, ValueError):
            cached = None
    if cached is not None and fresh:
        return cached
    data = http_get(TRACKER_JSON, timeout=180)
    if data is not None:
        try:
            tracker = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            tracker = None
        if isinstance(tracker, dict):
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{path.name}.", suffix=".tmp", dir=cache_dir
            )
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.replace(tmp_name, path)
            finally:
                Path(tmp_name).unlink(missing_ok=True)
            return tracker
    if cached is not None:
        return cached
    if data is None:
        raise OSError("could not download the Debian security tracker data")
    raise OSError("could not parse the Debian security tracker data")


def debian_release() -> str | None:
    """Return the Debian release codename this host is based on, when known.

    Ubuntu `/etc/debian_version` often looks like `trixie/sid`. The first
    part is the Debian testing release and is the best match for the tracker.
    """
    try:
        raw = Path("/etc/debian_version").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    name = raw.split("/", 1)[0].strip().lower()
    return name if re.fullmatch(r"[a-z]+", name) else None


def open_cves(pkg: str, version: str, tracker: dict, release: str | None = None) -> list[dict]:
    """CVEs that are not fixed in `version`, with the lowest newer fixed version.

    Use the tracker entry for `release` (detected from `/etc/debian_version`
    when not given) if the CVE has one. This stops an old Debian release with
    a lower fixed version from hiding the CVE for the current release. If the
    tracker has no entry for that release, use all releases.
    """
    if not isinstance(tracker, dict):
        return []
    if release is None:
        release = debian_release()
    wanted = release.lower() if release else None
    out = []
    entries = tracker.get(pkg)
    if not isinstance(entries, dict):
        return []
    for cve in sorted(entries, reverse=True):
        info = entries.get(cve)
        if not isinstance(info, dict):
            continue
        releases = info.get("releases")
        if not isinstance(releases, dict):
            releases = {}
        selected = [releases[wanted]] if wanted and wanted in releases else list(releases.values())
        fixed = []
        unresolved = False
        for rel in selected:
            if not isinstance(rel, dict):
                unresolved = True
                continue
            fv = rel.get("fixed_version")
            if rel.get("status") == "resolved" and fv not in (None, "", "0"):
                fixed.append(fv)
            else:
                unresolved = True
        if (selected and not unresolved
                and all(dpkg_compare(version, "ge", fv) for fv in fixed)):
            continue
        newer = sort_versions([fv for fv in fixed if dpkg_compare(fv, "gt", version)])
        description = info.get("description")
        if not isinstance(description, str):
            description = ""
        out.append({
            "cve": cve,
            "description": description[:200],
            "fixed_version": newer[0] if newer else None,
        })
    return out


# --- packaging patches from Debian and Ubuntu --------------------------------
def pool_prefix(pkg: str) -> str:
    return pkg[:4] if pkg.startswith("lib") else pkg[0]


def debian_debian_tar(pkg: str, version: str) -> bytes | None:
    fname = f"{pkg}_{version.split(':', 1)[-1]}.debian.tar.xz"
    for base in (DEBIAN_POOL, DEBIAN_SEC_POOL):
        url = base.format(prefix=pool_prefix(pkg), pkg=pkg, file=fname)
        data = http_get(url, timeout=60, limit=50_000_000)
        if data is not None:
            return data
    return None


def ubuntu_fixed_version(pkg: str, version: str, series: str) -> str | None:
    query = urllib.parse.urlencode({
        "ws.op": "getPublishedSources", "source_name": pkg,
        "exact_match": "true", "status": "Published",
    })
    raw = http_get(f"{LAUNCHPAD}?{query}", timeout=30)
    if raw is None:
        return None
    try:
        entries = json.loads(raw).get("entries", [])
    except ValueError:
        return None
    newer = []
    for entry in entries:
        if not str(entry.get("distro_series_link", "")).endswith("/ubuntu/" + series):
            continue
        if entry.get("pocket") not in ("Security", "Updates"):
            continue
        candidate = entry.get("source_package_version") or ""
        if candidate and dpkg_compare(candidate, "gt", version):
            newer.append(candidate)
    return sort_versions(newer)[0] if newer else None


def ubuntu_debian_tar(pkg: str, version: str) -> bytes | None:
    fname = f"{pkg}_{version.split(':', 1)[-1]}.debian.tar.xz"
    url = LAUNCHPAD_FILES.format(pkg=pkg, version=urllib.parse.quote(version, safe=""), file=fname)
    return http_get(url, timeout=60, limit=50_000_000)


def patches_from_debian_tar(data: bytes, changelog_limit: int = 12000) -> tuple[list[tuple[str, str]], str]:
    """Return (patches, top of changelog) from a .debian.tar.xz."""
    found = []
    changelog = ""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                if member.name.endswith("/debian/changelog"):
                    changelog = fh.read(changelog_limit).decode("utf-8", "replace")
                elif "/patches/" in member.name and not member.name.endswith("/series"):
                    if member.size > 2_000_000:
                        continue
                    text = fh.read().decode("utf-8", "replace")
                    if "--- " in text and "+++ " in text:
                        found.append((member.name.split("/patches/", 1)[1], text))
    except (tarfile.TarError, OSError, EOFError):
        return [], ""
    return found, changelog


def tree_patch_names(pkg_dir: Path) -> set[str]:
    patches = pkg_dir / "debian" / "patches"
    if not patches.is_dir():
        return set()
    return {p.name for p in patches.iterdir() if p.is_file() and p.name != "series"}


def pick_patches(patches: list[tuple[str, str]], cve: str, known: set[str], changelog: str = "") -> list[tuple[str, str]]:
    """Patches that mention the CVE; else new patches when the changelog names the CVE."""
    chosen = [(name, text) for name, text in patches if cve in name or cve in text]
    if not chosen and cve in changelog:
        chosen = [(name, text) for name, text in patches if name not in known]
    return chosen[:MAX_PATCHES_PER_SOURCE]


# --- upstream commit links ---------------------------------------------------
def upstream_host_allowed(url: str) -> bool:
    """Return True for an HTTPS URL on a known upstream patch host."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return False
    if parts.scheme != "https" or parts.username or parts.password:
        return False
    if port not in (None, 443):
        return False
    return host in KNOWN_UPSTREAM_HOSTS


def upstream_fetch_allowed(url: str) -> bool:
    """Return True when an upstream patch URL is on a known host with a public address."""
    return upstream_host_allowed(url) and url_is_public(url)


def to_patch_url(url: str) -> str | None:
    """Turn a commit page URL into a patch URL, for the hosts we know."""
    url = url.split("#")[0]
    if not upstream_host_allowed(url):
        return None
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    commit = re.search(r"/commit/(?:\?id=)?[0-9a-f]{7,40}(?:[&#][A-Za-z_]+=[^&#]*)*$", url)
    if commit:
        base = url.split("?")[0].rstrip("/")
        if host == "github.com":
            return base + ".patch"
        if host.startswith("gitlab."):
            return base + ".diff"
        if "/cgit/" in parts.path or host.startswith("cgit.") or host == "git.kernel.org":
            return url.replace("/commit/", "/patch/", 1)
    if re.search(r"/commitdiff_plain/[0-9a-f]{7,40}", url):
        return url
    return None


def upstream_patch_urls(cve: str, timeout: int = 30) -> list[str]:
    raw = http_get(TRACKER_CVE.format(cve=cve), timeout=timeout)
    if raw is None:
        return []
    page = html.unescape(raw.decode("utf-8", "replace"))
    urls: list[str] = []
    for link in re.findall(r'href="(https?://[^"]+)"', page):
        if any(skip in link for skip in SKIP_LINK_PARTS):
            continue
        patch_url = to_patch_url(link)
        if patch_url and patch_url not in urls:
            urls.append(patch_url)
    return urls


# --- applying patches --------------------------------------------------------
def uses_quilt(pkg_dir: Path) -> bool:
    fmt = pkg_dir / "debian" / "source" / "format"
    if (pkg_dir / "debian" / "patches").is_dir():
        return True
    return fmt.is_file() and "quilt" in fmt.read_text(encoding="utf-8", errors="replace").lower()


def unique_patch_name(pkg_dir: Path, name: str) -> str:
    """Return a safe base patch name that does not exist in debian/patches yet."""
    name = Path(name).name
    if not name.endswith((".patch", ".diff")):
        name += ".patch"
    if not (pkg_dir / "debian" / "patches" / name).exists():
        return name
    stem, suffix = Path(name).stem, Path(name).suffix
    counter = 2
    while (pkg_dir / "debian" / "patches" / f"{stem}-{counter}{suffix}").exists():
        counter += 1
    return f"{stem}-{counter}{suffix}"


def register_quilt_patch_text(pkg_dir: Path, name: str, text: str) -> None:
    """Write a patch to debian/patches and add it to debian/patches/series."""
    patches = pkg_dir / "debian" / "patches"
    patches.mkdir(parents=True, exist_ok=True)
    (patches / name).write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    series = patches / "series"
    lines = series.read_text(encoding="utf-8").splitlines() if series.exists() else []
    if name not in (line.strip() for line in lines):
        lines.append(name)
        series.write_text("\n".join(lines) + "\n", encoding="utf-8")


def register_quilt_patch(pkg_dir: Path, patch_path: Path, name: str) -> None:
    register_quilt_patch_text(pkg_dir, name, patch_path.read_text(encoding="utf-8", errors="replace"))


def mark_quilt_applied(pkg_dir: Path, name: str) -> None:
    """Record a manually applied patch in quilt state.

    Without this, dpkg-source --before-build sees no .pc state, applies the
    series patch again on the next build, and can undo an LLM repair.
    """
    applied = pkg_dir / ".pc" / "applied-patches"
    applied.parent.mkdir(exist_ok=True)
    lines = applied.read_text(encoding="utf-8").splitlines() if applied.exists() else []
    if name not in lines:
        lines.append(name)
        applied.write_text("\n".join(lines) + "\n", encoding="utf-8")


def diff_path_problem(path: str, pkg_dir: Path | None = None) -> str | None:
    """Check one path from a diff header. Return an error text, or None.

    When `pkg_dir` is given, also reject a path that follows a symlink out of
    the source tree. `patch` follows symlinks, so a symlink in the tree can
    otherwise point a write at a writable path outside it (for example /tmp).
    """
    if path == "/dev/null":
        return None
    if path.startswith(("a/", "b/")):
        path = path[2:]
    if path.startswith("/"):
        return f"unsafe path in diff: {path}"
    # PurePosixPath folds "//" and "." parts, so "a/./debian/changelog"
    # maps to "debian/changelog" and cannot bypass the protected check.
    parts = PurePosixPath(path).parts
    if not parts or ".." in parts:
        return f"unsafe path in diff: {path}"
    rel = str(PurePosixPath(path))
    if rel == "debian/changelog" or ".git" in parts:
        return f"diff touches a protected file: {path}"
    if pkg_dir is not None:
        root = Path(pkg_dir).resolve()
        try:
            target = (root / rel).resolve()
        except (OSError, RuntimeError):
            return f"unsafe path in diff: {path}"
        if not target.is_relative_to(root):
            return f"unsafe path in diff: {path} escapes the source tree through a symlink"
    return None


def valid_diff(diff: str, pkg_dir: Path | None = None) -> str | None:
    """Return an error text when the diff is not safe to apply."""
    header = False
    old_left = new_left = 0
    for line in diff.splitlines():
        if old_left or new_left:
            # Inside a hunk, lines are content, not headers.
            if line.startswith("\\"):
                continue
            if line.startswith(" "):
                old_left -= 1
                new_left -= 1
            elif line.startswith("-"):
                old_left -= 1
            elif line.startswith("+"):
                new_left -= 1
            else:
                return f"bad hunk line: {line[:80]}"
            if old_left < 0 or new_left < 0:
                return f"bad hunk line counts: {line[:80]}"
            continue
        if line.startswith("@@"):
            match = re.match(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", line)
            if not match:
                return f"bad hunk header: {line[:80]}"
            old_left = int(match.group(1)) if match.group(1) is not None else 1
            new_left = int(match.group(2)) if match.group(2) is not None else 1
        elif line.startswith(("--- ", "+++ ")):
            header = True
            path = line[4:].split("\t")[0].strip()
            problem = diff_path_problem(path, pkg_dir)
            if problem:
                return problem
        elif line.startswith("diff --git "):
            tokens = line[len("diff --git "):].split(" ")
            if len(tokens) != 2 or not tokens[0].startswith("a/") or not tokens[1].startswith("b/"):
                return f"unsupported diff --git header: {line[:80]}"
            for path in tokens:
                problem = diff_path_problem(path, pkg_dir)
                if problem:
                    return problem
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ", "similarity index ")):
            return f"unsupported diff header: {line[:80]}"
        elif line.startswith(("new file mode 120000", "new mode 120000")):
            return "diff creates a symlink"
    if old_left or new_left:
        return "truncated hunk"
    if not header:
        return "no unified diff headers found"
    return None


def _run_patch(cmd: list[str], pkg_dir: Path, text: str, runner):
    if runner is not None:
        return runner(cmd, text)
    proc = subprocess.run(
        cmd, cwd=str(pkg_dir), input=text, text=True, capture_output=True, env=_host_env()
    )
    return proc.returncode, proc.stdout, proc.stderr


def apply_text(pkg_dir: Path, text: str, name: str, register: bool, runner=None) -> tuple[bool, str]:
    """Check paths, dry-run a patch, apply it when clean, and register it when asked.

    `runner(cmd, text)` runs patch in a sandbox when given; it returns (rc, out, err).
    """
    problem = valid_diff(text, pkg_dir)
    if problem:
        return False, f"rejected: {problem}"
    for level in ("-p1", "-p0"):
        cmd = ["patch", level, "--forward", "--batch", "--dry-run"]
        rc, out, err = _run_patch(cmd, pkg_dir, text, runner)
        if rc == 0:
            break
        if "previously applied" in (out + err).lower():
            return True, "already applied"
    else:
        detail = " ".join((err or out).split())[:200]
        return False, f"does not apply cleanly: {detail}"
    cmd = ["patch", level, "--forward", "--batch"]
    rc, out, err = _run_patch(cmd, pkg_dir, text, runner)
    if rc != 0:
        return False, "apply failed: " + " ".join((err or out).split())[:200]
    if register:
        patch_name = unique_patch_name(pkg_dir, name)
        register_quilt_patch_text(pkg_dir, patch_name, text)
        mark_quilt_applied(pkg_dir, patch_name)
        return True, f"applied ({level}) and registered as debian/patches/{patch_name}"
    return True, f"applied ({level})"


def apply_patch_dir(pkg_dir: Path, patch_dir: Path, runner=None) -> list[tuple[str, bool, str]]:
    """Apply local CVE-*.patch / CVE-*.diff files from patch_dir to pkg_dir."""
    results: list[tuple[str, bool, str]] = []
    if not patch_dir.is_dir():
        return [(str(patch_dir), False, "patch directory not found")]
    files = sorted(
        p for p in patch_dir.iterdir()
        if p.is_file() and re.match(r"^CVE-\d{4}-\d+", p.name) and p.suffix in (".patch", ".diff")
    )
    if not files:
        return [(patch_dir.name, False, "no CVE-*.patch or CVE-*.diff files found")]
    for patch in files:
        name = patch.stem + ".patch" if patch.suffix == ".diff" else patch.name
        text = patch.read_text(encoding="utf-8", errors="replace")
        ok, msg = apply_text(pkg_dir, text, name, register=uses_quilt(pkg_dir), runner=runner)
        results.append((patch.name, ok, msg))
    return results


# --- main entry point --------------------------------------------------------
def auto_patch(pkg_dir: Path, pkg: str, version: str, series: str, cache_dir: Path, say=print,
               runner=None, release: str | None = None) -> list[dict]:
    """Fetch, check and apply official patches for each CVE that affects `version`."""
    tracker = load_tracker(cache_dir)
    cves = open_cves(pkg, version, tracker, release)
    say(f"{len(cves)} open CVE(s) for {pkg} {version}.")
    results: list[dict] = []
    known = tree_patch_names(pkg_dir)
    quilt = uses_quilt(pkg_dir)
    # One Launchpad lookup and one Ubuntu source download per package.
    ubuntu_tree = None
    if series and cves:
        uver = ubuntu_fixed_version(pkg, version, series)
        if uver:
            data = ubuntu_debian_tar(pkg, uver)
            if data:
                ubuntu_tree = (uver, *patches_from_debian_tar(data))
    for item in cves[:MAX_CVE_PER_RUN]:
        cve = item["cve"]
        groups: dict[str, list[tuple[str, str]]] = {}
        if item["fixed_version"]:
            data = debian_debian_tar(pkg, item["fixed_version"])
            if data is None:
                say(f"{cve}: Debian {item['fixed_version']} source is not in the archive.")
            else:
                patches, changelog = patches_from_debian_tar(data)
                chosen = pick_patches(patches, cve, known, changelog)
                if chosen:
                    groups[f"Debian {item['fixed_version']} packaging"] = chosen
        if ubuntu_tree:
            uver, patches, changelog = ubuntu_tree
            chosen = pick_patches(patches, cve, known, changelog)
            if chosen:
                groups[f"Ubuntu {uver} packaging"] = chosen
        for url in upstream_patch_urls(cve):
            raw = http_get(url, timeout=45, limit=2_000_000, check=upstream_fetch_allowed)
            if raw is None:
                continue
            text = raw.decode("utf-8", "replace")
            if "--- " in text and "+++ " in text:
                groups[f"upstream {url}"] = [(f"{cve}-upstream.patch", text)]
                break

        result = {
            "cve": cve, "status": "no-patch", "source": "", "patches": [],
            "notes": [], "fixed_version": item["fixed_version"],
        }
        for source, patches in groups.items():
            applied, already, failed, notes = [], 0, 0, []
            for name, text in patches:
                ok, msg = apply_text(pkg_dir, text, name, register=quilt, runner=runner)
                if not ok:
                    failed += 1
                    notes.append(f"{name}: {msg}")
                elif msg == "already applied":
                    already += 1
                else:
                    applied.append(msg)
            succeeded = len(applied) + already
            if failed == 0 and succeeded:
                if applied:
                    result.update(status="applied", source=source, patches=applied, notes=notes)
                else:
                    result.update(status="already-applied", source=source, patches=[], notes=notes)
                break
            if succeeded and failed:
                result.update(status="partial", source=source, patches=applied, notes=notes)
                break
            result["notes"] = notes
        if result["status"] == "no-patch" and groups:
            result["status"] = "conflict"
        results.append(result)
        known = tree_patch_names(pkg_dir)
    return results
