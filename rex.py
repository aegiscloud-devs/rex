#!/usr/bin/env python3
# ============================================================
# ÆGIS Security Audit — rex.py
# Cross-platform: Windows · macOS · Linux
# ============================================================
#
# Resilience contract: rex is an audit tool that must never abort a whole run
# because one probe failed. Each check is therefore allowed to swallow its own
# failure and report it as a finding instead of raising. That intent is why
# `except Exception` (BLE001), the deliberate `pass`/`continue` handlers
# (S110/S112) and the local-time stamps (DTZ) below carry targeted noqa
# directives rather than being narrowed to exception classes — narrowing them
# would convert a reported finding into an unhandled traceback.

import base64
import contextlib
import ctypes
import datetime
import hashlib
import json
import math
import os
import platform
import random
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import psutil
except ImportError:
    # Agent/CI containers routinely ship a bare python3. psutil is only
    # needed by a few audit sections (PSUTIL_GATED_SECTIONS below — a count
    # written here as a literal is one bump away from being a lie), so a
    # missing lib must not make the CLI or the JSON contract unimportable.
    psutil = None

# ── Qt is optional ───────────────────────────────────────────
# rex is two things: a GUI, and an audit/fix engine. An AI agent running in
# a container has no display and no PyQt6, so a missing Qt must not be fatal
# at import time — `import rex`, the CLI, and the JSON contract all have to
# work on a bare python3. A hard sys.exit(1) here would make rex undriveable
# by exactly the thing it is supposed to be driveable by.
QT_MISSING_MSG = (
    "PyQt6 is required for the GUI.\n"
    "Install it with: pip install PyQt6 psutil\n"
    "Or drive rex headlessly: rex.py --audit --json  "
    "(see rex.py --capabilities)"
)

HAS_QT = False
try:
    from PyQt6.QtCore import QByteArray, Qt, QThread, QTimer, pyqtSignal
    from PyQt6.QtGui import (
        QColor,
        QFont,
        QFontDatabase,
        QIcon,
        QPainter,
        QPalette,
        QPen,
        QPixmap,
    )
    from PyQt6.QtSvg import QSvgRenderer
    from PyQt6.QtWidgets import (
        QApplication,
        QDialog,
        QFileDialog,
        QFrame,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QProgressBar,
        QPushButton,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )
    HAS_QT = True
except ImportError:
    # Placeholders. The GUI classes below still *parse and import*, so that
    # one file can serve both front-ends; they raise the moment anything
    # actually tries to build a window.
    class _QtUnavailable:
        def __init__(self, *a, **k):
            raise RuntimeError(QT_MISSING_MSG)

    QApplication = QMainWindow = QWidget = QVBoxLayout = QHBoxLayout = \
        QPushButton = QLabel = QTextEdit = QFrame = QListWidget = \
        QListWidgetItem = QProgressBar = QFileDialog = QDialog = QLineEdit = \
        QThread = QTimer = QIcon = QPixmap = QByteArray = QSvgRenderer = \
        _QtUnavailable

    class _InertSignal:
        """pyqtSignal stand-in: connect()/emit() are no-ops, not AttributeError."""
        def connect(self, *a, **k):
            pass

        def emit(self, *a, **k):
            pass

    def pyqtSignal(*a, **k):
        return _InertSignal()

    class _Permissive:
        """Absorbs Qt.* / QColor(...) attribute chains harmlessly."""
        def __getattr__(self, name):
            return _Permissive()

        def __call__(self, *a, **k):
            return _Permissive()

    Qt = QColor = QPen = QPalette = QPainter = _Permissive()


# ============================================================
# PLATFORM DETECTION
# ============================================================
_OS      = platform.system()
IS_WIN   = _OS == "Windows"
IS_MAC   = _OS == "Darwin"
IS_LINUX = _OS == "Linux"

# ── Platform adaptation layer ───────────────────────────────────────────────
# rex ships to Windows, macOS, the apt/dnf/pacman/zypper/apk families, every
# BSD, and to containers that report one of those while shipping almost none of
# their tooling. A three-way split drops everything else into "none of the
# three", which a security tool reads as "nothing to audit" rather than "never
# understood" -- the worst possible failure mode. So platform facts are derived
# ONCE, from evidence (PATH + disk), not from the OS string alone.
IS_BSD  = _OS in ("FreeBSD", "OpenBSD", "NetBSD", "DragonFly")
IS_UNIX = (not IS_WIN) and (IS_LINUX or IS_MAC or IS_BSD)
# WSL reports as Linux but is not a normal Linux host: shared Windows kernel,
# NTFS over 9p, no real systemd under WSL1.
IS_WSL = False
if IS_LINUX:
    try:
        with open("/proc/version") as _fh:
            IS_WSL = "microsoft" in _fh.read().lower()
    except OSError:
        IS_WSL = False

ARCH = platform.machine() or "unknown"
PLATFORM_SUPPORTED = IS_WIN or IS_MAC or IS_LINUX or IS_BSD


def plat_is_root():
    """Full administrative rights here (Windows has no geteuid)."""
    if IS_WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            # AttributeError: this interpreter has no `ctypes.windll` (the
            # IS_WIN branch taken under a non-Windows ctypes build is exactly
            # the case a bare `except Exception` would have hidden).
            # OSError: the call itself refused. Both mean "cannot prove admin",
            # which is the same answer as "not admin" for every caller here.
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


# pip leads on purpose: rex is a Python app, so on a host that has both apt and
# pip, `apt install PyQt6` does not exist while `pip install PyQt6` does.
_PKG_MANAGERS = (
    ("pip3",    [sys.executable, "-m", "pip", "install"]),
    ("pkg",     ["pkg", "install", "-y"]),                     # FreeBSD
    ("apk",     ["apk", "add"]),                               # Alpine
    ("apt-get", ["apt-get", "install", "-y"]),
    ("dnf",     ["dnf", "install", "-y"]),
    ("yum",     ["yum", "install", "-y"]),
    ("pacman",  ["pacman", "-S", "--noconfirm"]),
    ("zypper",  ["zypper", "--non-interactive", "install"]),
    ("brew",    ["brew", "install"]),                          # macOS
    ("winget",  ["winget", "install", "--accept-source-agreements",
                 "--accept-package-agreements", "-e", "--id"]),
    ("choco",   ["choco", "install", "-y"]),
    ("scoop",   ["scoop", "install"]),
)


def plat_package_manager():
    """First usable package manager as (name, argv_prefix), else (None, None)."""
    for name, argv in _PKG_MANAGERS:
        if name == "pip3":
            # `pip` can be absent (embedded interpreter, stripped venv) and
            # find_spec can raise on a malformed sys.path entry. Both mean
            # "this manager is not usable here", and neither is worth a
            # traceback — but the exception is named rather than blind, and the
            # decision is expressed as a value instead of a `continue` from
            # inside the handler (S112: a continue in an except arm is how a
            # swallow becomes invisible).
            import importlib.util
            try:
                has_pip = importlib.util.find_spec("pip") is not None
            except (ImportError, ValueError):
                has_pip = False
            if not has_pip:
                continue
        elif not shutil.which(name):
            continue
        return name, list(argv)
    return None, None


def plat_shell():
    """The shell a remediation command should actually be handed to."""
    if IS_WIN:
        return os.environ.get("COMSPEC") or shutil.which("cmd.exe") or "cmd.exe"
    return os.environ.get("SHELL") or shutil.which("bash") or "/bin/sh"


def plat_service_manager():
    """Whichever init/service control this platform really provides."""
    if IS_WIN:
        return "sc" if shutil.which("sc") else None
    if IS_MAC:
        return "launchctl"
    for _name in ("systemctl", "rcctl", "rc-service", "service"):
        if shutil.which(_name):
            return _name
    return None


def plat_report():
    """How rex adapted to THIS host -- lets an agent ask what works here."""
    _pkg, _argv = plat_package_manager()
    return {
        "os": _OS,
        "family": ("windows" if IS_WIN else "macos" if IS_MAC
                   else "linux" if IS_LINUX else "bsd" if IS_BSD else "other"),
        "supported": PLATFORM_SUPPORTED,
        "arch": ARCH, "wsl": IS_WSL, "root": plat_is_root(),
        "shell": plat_shell(), "service_manager": plat_service_manager(),
        "package_manager": _pkg, "package_install": _argv,
        "python": platform.python_version(),
        "frozen": bool(getattr(sys, "frozen", False)),
    }
# ── end platform adaptation layer ───────────────────────────────────────────

# ============================================================
# KONFIGURATION
# ============================================================
VERSION  = "1.9.16"
APP_NAME = "ÆGIS Security Audit"

# Lines emitted by find(1)/stat(1) *about* a path rather than *as a result*.
# _cmd() merges stderr into stdout, so an unreadable directory arrives mixed in
# with real hits — without this split, "Permission denied" is counted as a
# world-writable file that was never actually found.
_FIND_NOISE = re.compile(
    r"^(?:find|stat|ls|du|grep|getfacl|dpkg-query|rpm|pacman)\s*:\s", re.IGNORECASE
)

# _cmd() returns one of these instead of output when the probe itself failed.
# They are not findings and not a pass either: a probe that timed out proves
# nothing about the host, so the section must report "error" (unassessed).
# Before 1.6.0 the literal string "[timeout]" was fed to _split_noise, counted
# as a finding line, and published as a medium-severity *fixable* defect with
# no path — a load-induced timeout dressed up as a vulnerability.
_CMD_FAILED = re.compile(r"^\[(?:timeout|not found|error[:/]?.*)\]$", re.IGNORECASE)

# sudo(8) refusing to answer at all. That output is a refusal, not a rule set,
# so a section that turns it into a finding is scoring absence of evidence.
_SUDO_REFUSED = re.compile(
    r"(?:password is required|no tty present|no askpass|a terminal is required|"
    r"is not in the sudoers file|not allowed to execute)",
    re.IGNORECASE,
)

# sudo(8) failing before it ever looks at the rule set: a broken binary, bad
# ownership on its own config, or a container with no way to escalate. The
# probe produced no rules and no refusal, so the section cannot claim "ok" --
# it learned nothing. Observed on this host:
#   sudo: /etc/sudo.conf is owned by uid 65534, should be 0
#   sudo: The "no new privileges" flag is set, which prevents sudo from
#         running as root.
# Before this, that scored "ok" and published a green Sudo section for a host
# where sudo does not work at all -- a false negative, the mirror image of the
# refusal-into-a-finding bug this section was rewritten to fix.
_SUDO_BROKEN = re.compile(
    r"(?:is owned by uid|should be 0|no new privileges|prevents sudo from "
    r"running|incorrect permissions|sudo: error|sudo: fatal|unable to "
    r"resolve host|command not found|no valid sudoers)",
    re.IGNORECASE,
)

# One `NOPASSWD:` clause in `sudo -l` output.
_SUDO_NOPASSWD_RE = re.compile(r"NOPASSWD\s*:\s*(.+)$")

# Targets that make a NOPASSWD entry equivalent to `NOPASSWD: ALL`: an editor,
# shell, interpreter or file-mover runs arbitrary commands once it runs as root.
_SUDO_ESCAPE_TARGET = re.compile(
    r"^/(?:usr/)?(?:local/)?(?:bin|sbin)/(?:sh|bash|dash|zsh|ksh|csh|tcsh|"
    r"env|python[0-9.]*|perl|ruby|node|php|lua|awk|gawk|find|vim?|nano|emacs|"
    r"less|more|man|tar|cp|mv|dd|tee|cat|sed|systemctl|service|docker|podman|"
    r"mount|umount|pkexec|su|sudo|visudo|chmod|chown|install|gcc|cc|make|git|"
    r"curl|wget|ssh|scp|rsync|crontab|at)$"
)


def classify_sudo_grant(spec):
    """Return ``(risk, why)`` for one command spec in a NOPASSWD list.

    The audit used to treat every NOPASSWD entry as equally bad, which is what
    a stock Linux Mint host trips over: its four entries are root-owned helper
    scripts in /usr/lib that grant nothing a user could not already do. The
    distinction that matters is whether the grant is a *fixed, root-owned, not
    writable* task or a door into arbitrary root execution.
    """
    spec = spec.strip()
    if not spec:
        return "warn", "empty grant"
    if spec.startswith("!"):
        return "ok", "denied by a negation — not a grant"
    if spec.upper() == "ALL" or "*" in spec:
        return "warn", "wildcard target grants arbitrary commands as root"

    target = spec.split()[0]
    if _SUDO_ESCAPE_TARGET.match(target):
        return "warn", f"{target} is a shell/editor/interpreter — root on demand"
    if not os.path.isabs(target):
        return "warn", f"{target!r} is not an absolute path — resolution can be hijacked"
    try:
        st = os.stat(target)
    except OSError:
        return "warn", f"{target} does not exist — the grant points at nothing"
    if st.st_uid != 0:
        return "warn", f"{target} is not root-owned (uid {st.st_uid})"
    if st.st_mode & 0o022:
        return "warn", (f"{target} is group/world-writable "
                        f"(mode {oct(st.st_mode & 0o777)})")
    return "ok", f"{target} is a root-owned, non-writable fixed task"


def classify_sudo_output(out):
    """Split `sudo -l` output into (grants, risky) with reasons."""
    grants = []
    for line in (out or "").splitlines():
        m = _SUDO_NOPASSWD_RE.search(line)
        if not m:
            continue
        for spec in m.group(1).split(","):
            if not spec.strip():
                continue
            risk, why = classify_sudo_grant(spec)
            grants.append((spec.strip(), risk, why))
    return grants, [g for g in grants if g[1] == "warn"]


def _probe_failed(out) -> bool:
    """True when _cmd() returned a failure sentinel rather than real output."""
    return bool(out) and all(
        not line.strip() or _CMD_FAILED.match(line.strip())
        for line in out.splitlines()
    )


# Services that are *expected* to bind LAN-wide on a desktop. Reporting these
# would make the section warn on every machine, and a check that always warns
# is a check nobody reads. They are listed in the output but do not drive the
# status.
#
# The port allowlist alone is not enough. avahi-daemon holds mDNS on 5353 but
# *also* opens two randomly-numbered UDP sockets for legacy unicast responses
# (0.0.0.0:33471 and [::]:51736 on this host). Those are wildcard-bound and
# reachable off-host, yet no fixed port list can name them — which is exactly
# the shape a backdoor has. Attribution is what separates the two: `ss -e`
# reports the owning cgroup and process without root, so a wildcard socket is
# unexpected only when *both* its port and its owner are unfamiliar.
EXPECTED_LAN_PORTS = {"22", "53", "139", "445", "631", "5353"}
EXPECTED_LAN_UNITS = {"avahi-daemon", "systemd-resolved", "cupsd",
                      "cups-browsed", "sshd"}

# A service bound to the wildcard address *or to one of this host's own
# unicast addresses* is reachable off-host. Loopback is not: 127.0.0.0/8
# covers the stub resolvers (127.0.0.53, 127.0.0.54) and ::1 covers IPv6.
# An interface-bound socket (172.17.0.1:2375, 10.0.0.5:8080) is just as
# reachable from the network — the address only narrows which network.
_PORT_ANY_RE = re.compile(r"^(\*|0\.0\.0\.0|\[::\]|::)$")
_PORT_LOOPBACK_RE = re.compile(
    r"^(127\.\d+\.\d+\.\d+|\[::1\]|::1|localhost|\[::ffff:127\.[\d.]+\])"
    r"(%.*)?$", re.IGNORECASE)
_LINK_LOCAL_RE = re.compile(r"^(169\.254\.|fe80:)", re.IGNORECASE)
_NETID_RE = re.compile(r"^(tcp|udp|sctp|raw)", re.IGNORECASE)
_CGROUP_UNIT_RE = re.compile(r"cgroup:\S*?/([\w@.\-]+)\.service")
_PROC_NAME_RE = re.compile(r'users:\(\("([^"]+)"')
_SUSPICIOUS_PORTS = {"4444", "1337", "31337", "6666", "9999"}


def _split_hostport(addr):
    """Split a `ss`/`netstat` local address into (host, port) or (None, None).

    Both tools print the port after the *last* colon, which is why a bare
    rpartition covers the bracketed IPv6 form `[::]:5353` as well as
    `127.0.0.53%lo:53`.
    """
    host, _, port = (addr or "").rpartition(":")
    if not port.isdigit():
        return None, None
    return host, port


def _is_loopback_host(host) -> bool:
    return bool(_PORT_LOOPBACK_RE.match(host or ""))


def _is_link_local_host(host) -> bool:
    """True for 169.254/16 and fe80::/10 — reachable only on the local segment."""
    return bool(_LINK_LOCAL_RE.match((host or "").lstrip("[")))


def _local_addr(parts):
    """Return the local address:port token from a listener row.

    Column layout differs by invocation: `ss -tulnpe` starts with a Netid
    column (address in field 4) while `ss -tlnp` and `netstat` do not (address
    in field 3). Rather than hardcode an offset that flips on a flag, take the
    first `host:port` token after the two queue counters — the peer address
    always comes later, so the first match is the local one.
    """
    for tok in parts[2:]:
        host, port = _split_hostport(tok)
        if host and port is not None:
            return tok
    return None


def _listener_owner(line) -> str:
    """Best-effort owner of a listener row: systemd unit, else process name.

    `ss -e` emits `cgroup:/system.slice/avahi-daemon.service` and, where the
    kernel exposes it, `users:(("tor",pid=2672,fd=8))`. Reading another user's
    pid needs root, the cgroup path does not, so the cgroup is preferred.
    """
    m = _CGROUP_UNIT_RE.search(line) or _PROC_NAME_RE.search(line)
    return m.group(1) if m else ""


def _classify_listeners(text):
    """Group listener rows into (lan, unexpected, loopback, suspicious).

    `lan` holds every listener reachable off-host — wildcard-bound or bound to
    a specific unicast address that is not loopback — `unexpected` the subset
    that is neither a known port nor a known service, and `suspicious` the
    ports on the malware-ish shortlist regardless of binding. Rows are matched
    on the netid column and the local address in field 4, so one parser covers
    `ss`, `netstat`, and both TCP and UDP.
    """
    lan, unexpected, loopback, suspicious = [], [], [], []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        if _NETID_RE.match(parts[0]):
            # `ss` with a Netid column (e.g. -tu) or `netstat` without one
            # ("tcp 0 0 0.0.0.0:22 ...") both start with the netid.
            pass
        elif "LISTEN" not in parts[0]:
            # Skips the header row and `ss -e`'s wrapped detail rows
            # ("cubic cwnd:10"), which share no netid column.
            continue
        addr = _local_addr(parts)
        host, port = _split_hostport(addr) if addr else (None, None)
        if not host or port is None:
            continue
        if port in _SUSPICIOUS_PORTS:
            suspicious.append(addr)
        if _is_link_local_host(host):
            # Link-local never leaves the local segment and is already covered
            # by the wildcard-bound neighbours it exists to support; auditing
            # it would flag every host that has an auto-configured address.
            continue
        if _PORT_ANY_RE.match(host) or not _is_loopback_host(host):
            # Reachable off-host: either the wildcard address, or a specific
            # unicast address belonging to one of this host's interfaces. The
            # second case used to fall through the cracks — only the wildcard
            # was counted — so `docker run -p 10.0.0.5:8080:80`, a dev server
            # on `--bind 192.168.x.y`, and every container publishing to
            # 172.17.0.1 were audited as invisible. A socket bound to an
            # interface answers packets from the network just as happily as
            # one bound to 0.0.0.0; the address only narrows *which* network.
            lan.append(addr)
            owner = _listener_owner(line)
            if owner in EXPECTED_LAN_UNITS:
                continue  # identified expected service: not a finding
            # A familiar *port* is not enough on its own: a stranger holding
            # 5353 is a squatter, so an identified owner outside the expected
            # set flags even on a known port. An unattributed socket on a known
            # port is left alone — otherwise every host whose ss cannot report
            # ids warns forever — but an unattributed socket on an unknown
            # port is exactly the shape a backdoor has, and it flags.
            if port not in EXPECTED_LAN_PORTS or owner:
                unexpected.append(addr)
        else:
            loopback.append(addr)
    return lan, unexpected, loopback, suspicious


# clamd keeps the signature database resident, so clamdscan starts scanning
# immediately where clamscan re-reads (and re-verifies) the whole database on
# every invocation — minutes of overhead on a cold page cache. It is only an
# improvement if a daemon is actually listening: clamdscan with no clamd just
# exits with a connection error.
CLAMD_SOCKETS = (
    "/var/run/clamav/clamd.ctl", "/run/clamav/clamd.ctl",
    "/tmp/clamd.socket", "/var/run/clamd.scan/clamd.sock",
)


# Directories that hold package/build artefacts rather than user payload, and
# that dominate the file count on any developer tree (measured on this host:
# 736,217 files -> 192,042 files, -74%). Anchored (^.*/name$) so that, say,
# "node_modules" does not also swallow "my_node_modules".
#
# This is an INTERACTIVE-scan optimisation only: the scheduled unit written by
# --harden clamav runs a full, unpruned walk, so nothing escapes inspection —
# the slow exhaustive pass just moves to 03:00 where nobody is waiting on it.
SCAN_PRUNE_DIRS = (
    r"^.*/\.git$",
    r"^.*/node_modules$",
    r"^.*/\.venv$",
    r"^.*/venv$",
    r"^.*/__pycache__$",
    r"^.*/\.tox$",
    r"^.*/\.mypy_cache$",
    r"^.*/\.pytest_cache$",
    r"^.*/\.cache$",
    r"^.*/\.npm$",
    r"^.*/\.cargo$",
    r"^.*/\.rustup$",
)

_CLAMD_CACHE = None
_CLAMD_CACHE_TIME = 0


def _clamd_up() -> bool:
    """True when a clamd daemon is reachable (systemd unit or live socket).

    Result is cached for 60 seconds to avoid repeated expensive systemctl calls.
    """
    global _CLAMD_CACHE, _CLAMD_CACHE_TIME
    now = time.time()
    if _CLAMD_CACHE is not None and (now - _CLAMD_CACHE_TIME) < 60:
        return _CLAMD_CACHE

    result = False
    # Probing is best-effort: a missing or uncooperative systemd must not raise,
    # it must fall through to the socket check below.
    with contextlib.suppress(Exception):
        if shutil.which("systemctl"):
            r = subprocess.run(["systemctl", "is-active", "clamav-daemon"],
                               capture_output=True, text=True, timeout=8,
                               check=False)
            if r.stdout.strip() == "active":
                result = True
        if not result and shutil.which("service"):
            r = subprocess.run(["service", "clamav-daemon", "status"],
                               capture_output=True, text=True, timeout=8,
                               check=False)
            if r.returncode == 0 and "running" in (r.stdout + r.stderr).lower():
                result = True
    if not result:
        result = any(os.path.exists(p) for p in CLAMD_SOCKETS)

    _CLAMD_CACHE = result
    _CLAMD_CACHE_TIME = now
    return result


def _freshclam_daemon_up() -> bool:
    """True when a long-lived freshclam owns UpdateLogFile and the DB lock.

    `clamav-freshclam.service` runs `freshclam -d --foreground=true`, which
    holds /var/log/clamav/freshclam.log open. A *manual* freshclam in that
    state cannot initialise libfreshclam at all — it fails to lock the log and
    aborts with a cryptic, easily-misread error:

        ERROR: Failed to lock the log file /var/log/clamav/freshclam.log:
               Resource temporarily unavailable
        ERROR: initialize: libfreshclam init failed.
        ERROR: Initialization error!

    Nothing is broken when that happens: the running service is already doing
    the update. So the service, not the binary, is the correct remediation —
    recommending a bare `freshclam` here sends the user into that error.
    """
    if IS_WIN:
        return False
    with contextlib.suppress(Exception):
        if shutil.which("systemctl"):
            r = subprocess.run(["systemctl", "is-active", "clamav-freshclam"],
                               capture_output=True, text=True, timeout=8,
                               check=False)
            if r.stdout.strip() == "active":
                return True
    # No systemd (container, WSL1, BSD): look for the daemon process itself.
    with contextlib.suppress(Exception):
        r = subprocess.run(["pgrep", "-af", "freshclam"], capture_output=True,
                           text=True, timeout=5, check=False)
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if "-d" in parts or "--daemon" in parts:
                return True
    return False


def _freshclam_hint() -> str:
    """The signature-update command that will actually work on this host."""
    if IS_WIN:
        return "freshclam"
    if _freshclam_daemon_up():
        return "sudo systemctl restart clamav-freshclam"
    return "sudo freshclam"


# A variable whose *name* marks it as a credential. Matched on segment
# boundaries, not as a bare substring: SSH_AUTH_SOCK and XAUTHORITY used to be
# reported as secrets because they contain "auth", and PWD because it contains
# "pwd" — neither holds a credential.
_SECRET_NAME_ANY = re.compile(
    r"(?:^|[_\-.0-9])(key|keys|token|secret|passwd|password|credential|"
    r"credentials|apikey|api_key|access_key|private_key|bearer|jwt|oauth|"
    r"webhook)(?:$|[_\-.0-9])",
    re.IGNORECASE,
)

# Weaker words that are only credential-ish as the *last* segment: MY_AUTH and
# MYSQL_PWD are secrets, SSH_AUTH_SOCK is a socket path.
_SECRET_NAME_TAIL = re.compile(r"(?:^|[_\-.0-9])(auth|pwd|private)$", re.IGNORECASE)

# Values that are credentials whatever the variable is called.
_SECRET_VALUE = re.compile(
    r"^sk-[A-Za-z0-9_\-]{16,}"           # OpenAI / Anthropic / DeepSeek
    r"|^whsec_[A-Za-z0-9]{16,}"           # Stripe webhook secret
    r"|^gsk_[A-Za-z0-9]{20,}"             # Groq
    r"|^ghp_|^ghs_|^github_pat_"          # GitHub tokens
    r"|^xox[bpoas]-"                      # Slack tokens
    r"|^[a-f0-9]{40,}$"                   # long hex digest
    r"|^[A-Za-z0-9+/]{40,}={0,2}$",       # long base64 blob
    re.IGNORECASE,
)

# Names that merely *contain* a credential-ish word but are paths, sockets or
# session identifiers, not secrets.
_BENIGN_VARS = frozenset({
    "PWD", "OLDPWD", "XAUTHORITY", "SSH_AUTH_SOCK", "SSH_ASKPASS",
    "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_PATH", "XDG_SEAT_PATH",
    "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CONFIG_DIRS",
    "GPG_AGENT_INFO", "HISTFILE", "KEYRING_PID",
})


def _looks_like_path(value):
    """True for filesystem/socket paths that merely resemble a long blob.

    /org/freedesktop/DisplayManager/Session0 is 38 characters drawn entirely
    from [A-Za-z0-9+/], so it satisfied the "long base64 blob" rule even
    though "/" is only in that class to allow real base64 padding.
    """
    return value.startswith(("/", "~", "./", "../")) or os.path.exists(value)


def _is_secret_var(name, value):
    """Decide whether one environment entry looks like a credential."""
    if name.upper() in _BENIGN_VARS:
        return False
    if _SECRET_NAME_ANY.search(name) or _SECRET_NAME_TAIL.search(name):
        return True
    if value and _SECRET_VALUE.search(value):
        # A value-only hit must not be a path, or XDG_SESSION_PATH and
        # XDG_SEAT_PATH come back as secrets.
        return not _looks_like_path(value)
    return False


# Where credential material normally lives, in preference order. The audit does
# not police this list — it *classifies* against it: the finding is not "a key
# is in the environment" (every agent host has that) but "a key is in the
# environment with no owner-only file behind it", which is the case that has no
# access control at all and is what the old section could not tell apart.
_CREDENTIAL_SOURCE_FILES = (
    "~/.aegiscode/.env",
    "~/.aegisc/.env",
    "~/.config/aegisc/.env",
    "~/.env",
    "~/.config/environment.d",
    "~/.bashrc",
    "~/.bash_profile",
    "~/.profile",
    "~/.zshrc",
    "/etc/environment",
)


def _owner_only(path, st):
    """True when neither the file nor its directory grants group/other bits.

    A 0600 file inside a 0755 directory is still readable by nobody else, but a
    0640 file inside a 0700 directory is not readable either — the mode of the
    file alone cannot answer "who else can read this", so both are checked.
    """
    if st.st_mode & 0o077:
        return False
    try:
        dst = os.stat(os.path.dirname(os.path.abspath(path)))
    except OSError:
        return False
    return (dst.st_mode & 0o077) == 0


def credential_sources(name):
    """Owner-only status of every known file that defines `name`.

    Returns ``[(path, owner_only, mode_string)]``; empty means the variable is
    present in this process environment and defined nowhere on disk that rex
    knows about.
    """
    hits = []
    for raw in _CREDENTIAL_SOURCE_FILES:
        path = os.path.expanduser(raw)
        if os.path.isdir(path):
            continue
        try:
            st = os.stat(path)
            with open(path, errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if re.search(rf"^[ \t]*(?:export[ \t]+)?{re.escape(name)}[ \t]*=",
                     text, re.MULTILINE):
            hits.append((path, _owner_only(path, st),
                         oct(st.st_mode & 0o777)))
    return hits

# ============================================================
# AI PROVIDERS
# ============================================================
# DeepSeek exposes an OpenAI-compatible /chat/completions endpoint.
DEEPSEEK_URL   = "https://api.deepseek.com/v1"
DEEPSEEK_MODEL = "deepseek-flash"

# The accountless lane. Pollinations' OpenAI-compatible endpoint serves an
# anonymous tier that needs no API key and no signup, so `--fix --provider
# pollinations` works on a host that has no account, no key, and no local
# model — which is the whole point: rex can be installed and used end to end
# without ever identifying anyone.
#
# The trade is explicit and must not be papered over: it is the one hosted
# provider that is anonymous, and *not* private. The finding text leaves the
# machine and is answered by a shared, rate-limited tier. Ollama remains the
# only provider where nothing leaves the machine at all.
POLLINATIONS_URL   = "https://text.pollinations.ai/openai"
POLLINATIONS_MODEL = "openai"

# Remediation replies are a handful of shell commands, but the DeepSeek
# reasoning models bill hidden chain-of-thought against max_tokens — a small
# budget can be consumed entirely by reasoning and return an empty answer.
AI_MAX_TOKENS  = 8192

# Single source of truth for the AI-provider dropdown: the combo index must
# match the position of the provider id here, and the saved config value.
# `pollinations` is the keyless/anonymous hosted lane; `ollama` stays first
# because it is the private default and the fallback in _provider_for.
PROVIDER_IDS = ["ollama", "claude", "deepseek", "pollinations"]

# Providers that need no credential of any kind. An agent can check this
# instead of inferring it from the CLI flags: anything here is usable on a
# host with no account, no key and no local model server.
KEYLESS_PROVIDERS = ["ollama", "pollinations"]

# Providers that cannot answer without a credential. Naming them lets the
# resolver below refuse to hand one a keyless host.
KEY_REQUIRED_PROVIDERS = ["claude", "deepseek"]

# Total anonymity is the *default*, not a flag you have to remember. Only
# `pollinations` works on a host that has no account, no key AND no local model
# server, so that is what a bare `npm i -g aegis-rex` gets: `rex --fix <sec>`
# identifies nobody, on a fresh machine, with no setup step in between.
#
# REX_ANONYMOUS=0 restores the historic ollama-first fallback for anyone who
# wants local-first resolution instead; --anonymous forces the keyless lane
# regardless of saved config.
DEFAULT_PROVIDER  = "pollinations"
ANONYMOUS_ENV     = "REX_ANONYMOUS"
_ANON_OFF         = {"0", "false", "no", "off"}


def anonymous_mode() -> bool:
    """True unless the caller explicitly opts out via REX_ANONYMOUS=0."""
    return os.environ.get(ANONYMOUS_ENV, "1").strip().lower() not in _ANON_OFF

# Providers where the finding text never leaves the machine.
LOCAL_PROVIDERS = ["ollama"]

# Same design tokens as the ÆGIS Desktop (Electron) app's
# desktop/renderer/style.css :root palette, so rex reads as the same product
# in a different shell. First aligned 2026-09-25 ("navy-tinted"); the plugin's
# palette drifted since, and PLAN.md Phase 18 (2026-11-18) re-anchored
# bg/bg2/bg3/border/border2/text/text2/text3 to the plugin's CURRENT :root
# values below. This is a CHROME-ONLY pass: it does not touch the monospace
# font used for scan output/findings (a deliberate functional choice, not a
# stale leftover), and cyan/cyan_dim/green/red/orange/white are deliberately
# left untouched below — they were already exact matches, and re-deriving
# the brand accent from this palette would be the exact "helpfully redo the
# accent colour" mistake this project's own CHANGELOG already warned against
# once (the website's nav bar).
COLORS = {
    # UIX upgrade (post-PLAN.md, 2026) — dark desktop theme with aegisone's
    # design language. bg/bg2/bg3 and text hierarchy stay dark for desktop
    # readability and contrast. purple added as aegisone's --accent (#534AB7)
    # for future use in design elements that benefit from a second brand accent.
    # cyan/cyan_dim keep the bright teal that works on dark backgrounds.
    # green/orange/red are tuned for legibility on the dark background.
    "bg":        "#070708",
    "bg2":       "#0d0d10",
    "bg3":       "#131317",
    "border":    "rgba(255,255,255,0.1)",
    "border2":   "rgba(255,255,255,0.1)",
    "cyan":      "#00e5c0",
    "cyan_dim":  "#00b89a",
    "purple":    "#534AB7",
    # Brand ink for the Rx mark. Gold reads as authority against the black
    # plate and holds legible weight at 16px, where cyan dissolves into the
    # chrome it sits on.
    "gold":      "#d4af37",
    "gold_dim":  "#8a6d1f",
    "text":      "#d4d4d8",
    "text2":     "#9d9d9d",
    "text3":     "#6e6e6e",
    "green":     "#00ff88",
    "red":       "#ff1744",
    "orange":    "#ff9100",
    "white":     "#ffffff",
}


def _installed_font_families():
    """Installed font families, or an empty set when Qt can't be queried.

    QFontDatabase.families() does not raise without a live QApplication -- it
    aborts the whole process -- so every family probe goes through here. A
    missing application must degrade to the fallback stack, never take the
    process down (this bites headless tests and --audit paths alike)."""
    if not HAS_QT:
        return set()
    try:
        if QApplication.instance() is None:
            return set()
        return set(QFontDatabase.families())
    except Exception:
        return set()


def _ui_font_families():
    """Preferred proportional families for the running platform, best first.

    Each platform ships its own UI face, so the stack must lead with that
    platform's family. Listing only Ubuntu families made rex render in an
    accidental substitute on Windows and macOS, where none of them exist and
    Qt silently swaps in a generic default instead of failing loudly."""
    if IS_WIN:
        return ["Segoe UI", "Segoe UI Variable Text", "Tahoma", "Arial"]
    if IS_MAC:
        return [".AppleSystemUIFont", "SF Pro Text", "Helvetica Neue",
                "Helvetica"]
    return ["Ubuntu", "Ubuntu Sans", "Cantarell", "DejaVu Sans"]


def _mono_font_families():
    """Preferred monospace families for the running platform, best first.

    Monospace is functional here, not decorative: scan output and findings
    render in fixed columns and a proportional face would destroy that
    alignment. Consolas and Menlo are the platform equivalents of Ubuntu Mono."""
    if IS_WIN:
        return ["Consolas", "Cascadia Mono", "Lucida Console", "Courier New"]
    if IS_MAC:
        return ["Menlo", "SF Mono", "Monaco", "Courier New"]
    return ["Ubuntu Mono", "Ubuntu Sans Mono", "DejaVu Sans Mono",
            "Liberation Mono"]


def _font_stack(candidates, generic):
    """Build a CSS font stack from platform candidates.

    Only families actually present are listed, so Qt never has to substitute a
    family nobody chose. Windows and macOS always keep their lead family even
    when Qt does not enumerate it -- macOS reports its system face as the
    hidden '.AppleSystemUIFont' family, which QFontDatabase omits."""
    installed = _installed_font_families()
    if installed:
        chosen = [f for f in candidates if f in installed]
        if (IS_WIN or IS_MAC) and candidates[0] not in chosen:
            chosen.insert(0, candidates[0])
        if not chosen:
            chosen = list(candidates)
    else:
        # No live QApplication (headless run or test): emit the full ordered
        # list and let the renderer resolve it.
        chosen = list(candidates)
    return ", ".join([f"'{f}'" for f in chosen] + [generic])


def _ui_font_stack():
    """Proportional face for chrome, labels, buttons and dialogs.

    rex renders in the system's own typeface rather than whatever Qt happens to
    substitute: Segoe UI on Windows, the macOS system face, Ubuntu on Linux. The
    old stack led with 'DM Mono', which is NOT installed here, so rex had been
    rendering in an accidental fallback rather than the intended face.

    Chrome is deliberately proportional rather than mono; the monospace face
    is reserved for scan output and findings, where column alignment is
    functional rather than decorative."""
    return _font_stack(_ui_font_families(), "sans-serif")


def _mono_font_stack():
    """Monospace face for scan output, findings and report HTML.

    Monospace is a functional choice here, not decoration: the audit log and
    findings render in fixed columns and proportional text would destroy that
    alignment. The platform mono face keeps it in the same family as the chrome
    so the output still reads as one product."""
    return _font_stack(_mono_font_families(), "monospace")


def _display_font_stack():
    """Headings/wordmark/button chrome -- PLAN.md Phase 18.

    The plugin's stylesheet documents its display face (Syne) as illegible
    below 14px -- wide, low-contrast letterforms close up at small sizes -- so
    this must only be used for >=14px labels, never rex's 10-11px secondary
    text. Syne is not installed on stock hosts, so the effective result is the
    platform UI stack; the branch is kept so a host that does have Syne still
    gets the intended display face."""
    if "Syne" in _installed_font_families():
        return "'Syne', " + _ui_font_stack()
    return _ui_font_stack()


def _default_ui_family():
    """Single family name for the application-wide QFont, or None.

    main() sets this app-wide so dialogs and widgets without an explicit
    stylesheet inherit the platform face instead of Qt's generic default. On
    Windows and macOS the lead family is trusted without an installed-check for
    the same reason as _font_stack: it is part of the OS, and macOS does not
    enumerate its system face."""
    families = _ui_font_families()
    installed = _installed_font_families()
    if IS_WIN or IS_MAC:
        return families[0]
    if not installed:
        return None
    for name in families:
        if name in installed:
            return name
    return None


AUDIT_SECTIONS = [
    "System Info",
    "CPU & Memory",
    "Disk",
    "Network",
    "Open Ports",
    "Running Processes",
    "Startup Services",
    "Firewall",
    "Intrusion Prevention (fail2ban)",
    "Users & Groups",
    "Sudo / Privileges",
    "SSH Config",
    "Scheduled Tasks",
    "SUID/SGID Files",
    "World-Writable Files",
    "Environment Secrets",
    "Sensitive File Permissions",
    "Malware & Rootkit Scanners",
]

VIRUS_SECTION = "Virus Scan (ClamAV)"

# PLAN.md Phase 10 — provenance for virus-scan findings, and the hard rule it
# exists to enforce. rex 1.9.1 has no delete/quarantine/remediation code path
# of any kind for a ClamAV hit (verified: no os.remove, os.unlink,
# shutil.rmtree or shutil.move anywhere in this file) — a hit is reported,
# never acted on. That must stay true specifically for a feed-sourced hit,
# because a future signature feed (Phase 7) is reachable by an attacker who
# gets a hash into the feed, where a local ClamAV signature is not.
SIGNATURE_SOURCE_LOCAL     = "clamav_local"
SIGNATURE_SOURCE_FEED      = "feed_confirmed"
SIGNATURE_SOURCE_HEURISTIC = "heuristic"

# If a future phase ever adds remediation (delete/truncate/chmod/quarantine/
# move) for a ClamAV finding, it must gate on signature_source ==
# SIGNATURE_SOURCE_LOCAL explicitly and refuse outright for every source
# named here — never the inverse (an allow-list of what's safe to act on,
# not a block-list of what to exclude).
NO_REMEDIATION_SIGNATURE_SOURCES = (SIGNATURE_SOURCE_FEED, SIGNATURE_SOURCE_HEURISTIC)

# PLAN.md Phase 7 — consume the signature feed during a scan.
FEED_ENDPOINT = "https://aegiscloud.org/api/rex/signatures.hdb"
# A scheduled `rex --audit` must not hit the endpoint on every run — that
# would make rex a beacon and would contradict the anonymity contract. 24h
# is long enough that a weekly scheduled scan still refreshes several times
# a week, short enough that a newly-confirmed hash reaches a daily user soon.
FEED_CACHE_MAX_AGE = 24 * 60 * 60


def _feed_cache_dir():
    xdg = os.environ.get("XDG_CACHE_HOME") or os.path.join(
        os.path.expanduser("~"), ".cache")
    d = os.path.join(xdg, "rex")
    os.makedirs(d, exist_ok=True)
    return d


def _fetch_extra_signatures(cache_dir=None, *, timeout=10):
    """Fetch the AEGIS confirmed-malware hash feed and cache it at
    <cache_dir>/signatures.hdb.

    Returns (path, status) where status is "fresh" (cache under
    FEED_CACHE_MAX_AGE old, reused — no network call at all), "refetched"
    (no cache, or a stale one, so it fetched now), or "unavailable" (no
    cache and the fetch failed). path is None exactly when status is
    "unavailable" — on failure this deliberately does NOT fall back to a
    stale cached file; the caller continues with local signatures only
    rather than risk calling a half-trusted feed file "the feed".

    No cryptographic verification is added here: the real risk this plan
    defends against is bad data entering the database behind this endpoint
    (PLAN.md Phases 1-3's review/publish/revoke gates), not the transport
    of the resulting file, which TLS already protects. Don't "fix" this by
    bolting on a signature scheme — it would protect against a threat this
    design doesn't have.

    Never raises: any exception here must not fail a scan. The scan this
    feeds into must degrade to local-only signatures, loudly (feed_status
    in the report), not silently.
    """
    cache_dir = cache_dir or _feed_cache_dir()
    os.makedirs(cache_dir, exist_ok=True)
    path = os.path.join(cache_dir, "signatures.hdb")
    try:
        age = time.time() - os.path.getmtime(path)
        if age < FEED_CACHE_MAX_AGE:
            return path, "fresh"
    except OSError:
        pass  # no cache yet — fall through to fetch

    try:
        with urllib.request.urlopen(FEED_ENDPOINT, timeout=timeout) as resp:
            body = resp.read()
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(body)
        os.replace(tmp, path)
        return path, "refetched"
    except Exception:  # noqa: BLE001
        return None, "unavailable"


# PLAN.md Phase 20 — curated campaign IOCs (currently ARTEX/BLOODALCHEMY),
# checked against live network connections during a scan. Same cadence and
# fail-open contract as the hash feed above: a scheduled `rex --audit` must
# not beacon on every run, and a fetch failure must degrade quietly to "no
# IOC check this run", never fail the scan.
NETWORK_IOC_ENDPOINT = "https://aegiscloud.org/api/rex/network-iocs.json"
NETWORK_IOC_CACHE_MAX_AGE = 24 * 60 * 60


def _fetch_network_iocs(cache_dir=None, *, timeout=10):
    """Fetch and cache the campaign network-IOC list at
    <cache_dir>/network-iocs.json. Returns (entries, status) where entries
    is a list of {"type", "value", "campaign", "note"} dicts (empty list on
    any failure) and status is "fresh" / "refetched" / "unavailable", same
    vocabulary as _fetch_extra_signatures.

    Never raises: a malformed cache file or a network error must not fail
    the Network section — it already has DNS-posture findings to report
    with or without this."""
    cache_dir = cache_dir or _feed_cache_dir()
    os.makedirs(cache_dir, exist_ok=True)
    path = os.path.join(cache_dir, "network-iocs.json")

    body = None
    status = "unavailable"
    try:
        age = time.time() - os.path.getmtime(path)
        if age < NETWORK_IOC_CACHE_MAX_AGE:
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
            status = "fresh"
    except OSError:
        pass  # no cache yet — fall through to fetch

    if body is None:
        try:
            with urllib.request.urlopen(NETWORK_IOC_ENDPOINT, timeout=timeout) as resp:
                body = resp.read().decode("utf-8")
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.replace(tmp, path)
            status = "refetched"
        except Exception:  # noqa: BLE001
            return [], "unavailable"

    try:
        return json.loads(body).get("entries", []), status
    except Exception:  # noqa: BLE001
        return [], status


def _network_ioc_alerts(entries):
    """Cross-check live connections' remote IPs against the campaign IOC
    list. IP-only: rex has no per-connection DNS resolution to check a
    "domain" entry against, so those exist for a human reading the report,
    not for this function. Report-only, like every other audit section —
    there is no remediation code path anywhere in this file to wire it
    into."""
    ip_entries = {e["value"]: e for e in entries if e.get("type") == "ip" and e.get("value")}
    if not ip_entries or psutil is None:
        return []
    alerts = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:  # noqa: BLE001
        return []
    for c in conns:
        if not c.raddr:
            continue
        hit = ip_entries.get(c.raddr.ip)
        if hit:
            label = f"{hit['campaign']} — {hit['note']}" if hit.get("note") else hit["campaign"]
            alerts.append(f"{c.raddr.ip}:{c.raddr.port}  ({label})")
    return alerts


# PLAN.md Phase 20 — process-lineage markers from public ARTEX/BLOODALCHEMY
# reporting (CERT-EU, SOCPrime, Nov 2026): the framework's own probe
# binaries/accounts are named distinctively, and its webshells/PHP2Shell
# path get a shell by having a web-server process spawn one directly —
# something a normal install essentially never does on its own. Report-only
# like every AUDIT_SECTIONS check: there is no remediation code path in this
# file for any of them to join.
ARTEX_NAME_MARKERS = ("artex-probe", "artexprobe", "artx5v", "scopeweaver", "reconprobe")
WEB_SERVER_PROCESS_NAMES = (
    "apache2", "httpd", "nginx", "php-fpm", "php-fpm7", "php-fpm8", "java", "tomcat", "tomcat9",
)
SHELL_PROCESS_NAMES = (
    "sh", "bash", "dash", "zsh", "cmd.exe", "powershell", "powershell.exe",
    "nc", "ncat", "netcat", "nmap", "curl", "wget",
)


def _artex_process_alerts(info_by_pid):
    """Flag (never act on) processes matching known ARTEX artifact names, or
    a shell/recon tool whose direct parent is a web-server process — the
    PHP2Shell lineage pattern the Nov 2026 advisories call out. A false
    positive here is a dev box running `nginx -g 'daemon off;'` under a
    supervisor that itself looks shell-like; that is an acceptable cost for
    a report-only heuristic with no remediation action behind it."""
    alerts = []
    for pid, info in info_by_pid.items():
        name = (info.get("name") or "").lower()
        if any(marker in name for marker in ARTEX_NAME_MARKERS):
            alerts.append(f"pid {pid} ({info.get('name')}) matches a known ARTEX artifact name")
            continue
        if name in SHELL_PROCESS_NAMES:
            parent = info_by_pid.get(info.get("ppid"))
            parent_name = (parent.get("name") or "").lower() if parent else ""
            if parent_name in WEB_SERVER_PROCESS_NAMES:
                alerts.append(
                    f"pid {pid} ({info.get('name')}) spawned by web-server process "
                    f"{parent.get('name')} (pid {info.get('ppid')}) — matches ARTEX/webshell lineage"
                )
    return alerts


# Sections that cannot be assessed at all without psutil — keep in sync with
# the `if psutil is None` guards in _run_section.
PSUTIL_GATED_SECTIONS = ("CPU & Memory", "Disk", "Network", "Running Processes")

PSUTIL_MISSING = (
    "psutil not installed - CPU & Memory, Disk, Network and Running "
    "Processes cannot be assessed.\nInstall: pip install psutil"
)
SECTIONS = AUDIT_SECTIONS + [VIRUS_SECTION]

CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".aegis_config.json")

def _load_config() -> dict:
    try:
        with open(CONFIG_PATH) as f:
            return json.load(f)
    except Exception:  # noqa: BLE001
        return {}

def _save_config(data: dict):
    try:
        existing = _load_config()
        existing.update(data)
        with open(CONFIG_PATH, "w") as f:
            json.dump(existing, f, indent=2)
        if not IS_WIN:
            os.chmod(CONFIG_PATH, 0o600)
    except Exception:  # noqa: BLE001, S110
        pass

# PLAN.md Phase 6 — crowd-sourced malware reporting, user-initiated only.
# Nothing on the audit path calls any of this; see Phase 12 for the
# anonymity-contract fields this phase deliberately leaves alone.
REPORT_ENDPOINT = "https://aegiscloud.org/api/rex/report-sample"
MAX_SAMPLE_BYTES = 10 * 1024 * 1024  # --submit-sample's upload cap


class RexSubmitTooLarge(ValueError):
    """--submit-sample's file exceeds MAX_SAMPLE_BYTES. Raised before
    anything is read or sent — never truncated, never sent partially."""


def _get_or_create_install_id() -> str:
    """Self-asserted, locally-generated install identity — raises the cost
    of trivial report spam; NOT an authentication credential. See
    PLAN.md Phase 1 for why the server never trusts this alone.

    Call this ONLY from submit_malware_report(), after the user has opted
    in by invoking --submit-report/--submit-sample. Calling it from the
    audit path or from capabilities() would mint an identifier on disk
    merely from running --audit, falsifying the anonymity contract
    ("install_id": None, "calls_home": []) documented there.
    """
    cfg = _load_config()
    iid = cfg.get("rex_install_id")
    if not iid:
        import secrets as _secrets
        iid = _secrets.token_hex(16)
        _save_config({"rex_install_id": iid})
    return iid


def submit_malware_report(path, *, include_bytes=False, timeout=30):
    """Report a suspected-malware file's SHA-256 to the AEGIS feed.

    By default ONLY the hash, size and file name leave the machine. Bytes
    are sent only when include_bytes=True (--submit-sample). User-initiated
    only — nothing calls this from the audit path, and it must never be
    scheduled or made automatic.

    Raises RexSubmitTooLarge (before reading or sending anything) if
    include_bytes and the file is over MAX_SAMPLE_BYTES. Network failures
    (urllib.error.URLError, OSError, socket.timeout) propagate to the
    caller rather than being swallowed here — the CLI is what maps them to
    EXIT_NETWORK; a caller that is not the CLI must see the real failure.

    PLAN.md Phase 16: raises PermissionError before any of that — before
    even os.path.getsize() — if neither AEGIS_API_KEY (env, checked first,
    the same variable name aegis1/CLAUDE.md's autonomous worker already
    uses) nor a persisted aegis_api_key (Phase 13/14) is present. Reporting
    is the one thing in this file that account-gates; --audit/--capabilities
    /--fix stay exactly as account-free as the anonymity contract claims.

    PLAN.md Phase 17: the resolved key (always present once Phase 16 gates
    this call) rides as `Authorization: Bearer <key>`, so aegis1 can key the
    distinct-reporter count by account instead of the self-asserted
    install_id — strictly harder to mint than a free string, for exactly
    the users who signed in.
    """
    aegis_key = os.environ.get("AEGIS_API_KEY") or _load_config().get("aegis_api_key")
    if not aegis_key:
        raise PermissionError(
            "reporting a sample requires signing in — run with --submit-report "
            "again after `rex --sign-in`, or use the app's sign-in prompt"
        )

    size = os.path.getsize(path)
    if include_bytes and size > MAX_SAMPLE_BYTES:
        raise RexSubmitTooLarge(
            f"{path} is {size} bytes, over the {MAX_SAMPLE_BYTES}-byte "
            "--submit-sample cap — refusing without sending anything"
        )

    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)

    payload = {
        "sha256": hasher.hexdigest(),
        "file_size": size,
        # basename only — a full path would leak the user's directory layout.
        "file_name": os.path.basename(path),
        "install_id": _get_or_create_install_id(),
        # display-only on the server (PLAN.md Phase 1): never a gating input.
        "client_verdict": "suspected",
    }
    if include_bytes:
        with open(path, "rb") as fh:
            payload["sample"] = base64.b64encode(fh.read()).decode("ascii")

    req = urllib.request.Request(
        REPORT_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {aegis_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# PLAN.md Phases 13-14 — AEGIS Cloud / Google sign-in. Entirely separate from
# the malware-reporting install_id above: this persists aegis_api_key /
# aegis_username, an *account* identity, never the self-asserted report
# install_id. Nothing on the audit path calls either of these; both are
# user-invoked only (--sign-in-google / --sign-in-key, wired in Phase 15/16).

def _google_sign_in(api_base="https://aegiscloud.org", timeout=300):
    """Open the system browser for aegis1's existing Google round-trip and
    wait for it to redirect back here. Returns {"api_key", "username",
    "memory_token"} or raises. Mirrors aegiscode-plugin's
    client/google-signin.js exactly — same URL shape, same query params —
    because that protocol is aegis1's, not Electron's, and is already proven
    against production."""
    import http.server
    import threading
    import webbrowser
    from urllib.parse import parse_qs, urlencode, urlparse

    result = {}
    done = threading.Event()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            qs = parse_qs(urlparse(self.path).query)
            token = qs.get("token", [None])[0]
            error = qs.get("error", [None])[0]
            if not token and not error:
                self.send_response(404)
                self.end_headers()
                return
            result["api_key"] = token
            result["username"] = qs.get("username", [None])[0]
            result["memory_token"] = qs.get("memory_token", [None])[0]
            result["error"] = error
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            msg = ("Signed in. You can close this tab and return to rex." if token
                   else f"Sign-in failed: {error}. You can close this tab and try again.")
            self.wfile.write(
                f'<!doctype html><title>AEGIS</title><body style="font:16px '
                f'sans-serif;max-width:32rem;margin:4rem auto;text-align:center">'
                f"<p>{msg}</p></body>".encode()
            )
            done.set()

        def log_message(self, *a):
            pass  # no stderr noise for a one-shot localhost server

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    # A bare `server.handle_request()` blocks in accept() with no timeout;
    # closing the socket from this thread afterward does not unblock that
    # syscall on Linux, so a timed-out sign-in would leak the listening
    # socket (and the thread) for the rest of the process's life. Giving the
    # server a short poll timeout and looping lets the thread notice `stop`
    # between polls instead of being stuck in an accept() call forever.
    server.timeout = 0.2
    stop = threading.Event()

    def _serve():
        while not done.is_set() and not stop.is_set():
            server.handle_request()

    threading.Thread(target=_serve, daemon=True).start()

    callback = f"http://127.0.0.1:{port}"
    url = f"{api_base}/auth/google?" + urlencode({"callback": callback})
    webbrowser.open(url)

    if not done.wait(timeout):
        stop.set()
        server.server_close()
        raise TimeoutError(f"timed out after {timeout}s waiting for the browser sign-in")
    server.server_close()
    if result.get("error"):
        raise RuntimeError(result["error"])

    _save_config({"aegis_api_key": result["api_key"], "aegis_username": result["username"]})
    return {"api_key": result["api_key"], "username": result["username"],
            "memory_token": result["memory_token"]}


def _verify_aegis_key(key, api_base="https://aegiscloud.org", timeout=10):
    """Validate a pasted AEGIS Cloud API key against aegis1. Raises on an
    invalid key or a network failure; never silently accepts an unverified
    key — a typo'd key must fail loudly, not look logged-in and then fail
    the first report submission with no context."""
    req = urllib.request.Request(
        api_base.rstrip("/") + "/api/v1/auth/validate-key",
        data=json.dumps({"key": key}).encode(),
        headers={"Content-Type": "application/json",
                 # Required or aegis1 answers 426 (app.py:2437-2439) —
                 # discovered by reading the route, not assumed.
                 "X-AEGIS-Version": VERSION},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode())
    if not data.get("valid"):
        raise ValueError("that key was not accepted by AEGIS Cloud")
    _save_config({"aegis_api_key": key})
    return data  # {"valid": true, "plan": "...", "version": "..."}


# ============================================================
# LATTICE BAKGRUND (diamond lattice — upgraded)
# ============================================================
class LatticeWidget(QWidget):
    """Diamond lattice with breathing lines, traveling spark particles,
    and drifting intersection nodes."""

    _SPACING = 40

    def __init__(self, parent=None):
        super().__init__(parent)
        self._offset = 0.0
        self._frame  = 0
        # sparks: [progress 0→1, line_index, direction +1/-1]
        self._sparks: list = []
        self._timer  = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(33)  # ~30 FPS

    def _tick(self):
        s = self._SPACING
        self._offset = (self._offset + 0.9) % s
        self._frame += 1
        # Spawn a new spark roughly every 55 frames (max 5 simultaneous)
        if self._frame % 55 == 0 and len(self._sparks) < 5:
            w = max(self.width(), 1)
            h = max(self.height(), 1)
            n_lines = (w + h * 2) // s + 4
            self._sparks.append([0.0, random.randint(0, n_lines - 1),
                                  random.choice([-1, 1])])
        # Advance sparks; cull finished ones
        self._sparks = [[p + 0.011, i, d] for p, i, d in self._sparks if p < 1.0]
        self.update()

    def paintEvent(self, event):
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h  = self.width(), self.height()
        s     = self._SPACING
        off   = self._offset
        frame = self._frame

        origins = list(range(-w - int(h * 1.5), w + int(h * 1.5), s))

        # ── Per-line breathing alpha (sine wave, each line offset) ───────────
        for idx, i in enumerate(origins):
            a1 = max(2, int(5 + 5 * math.sin(frame * 0.018 + idx * 0.45)))
            a2 = max(2, int(5 + 5 * math.sin(frame * 0.018 + idx * 0.45 + 1.1)))
            p.setPen(QPen(QColor(0, 229, 192, a1), 1))
            p.drawLine(int(i + off), 0, int(i + h + off), h)
            p.setPen(QPen(QColor(0, 229, 192, a2), 1))
            p.drawLine(int(i - off), h, int(i + h - off), 0)

        # ── Drifting intersection nodes ──────────────────────────────────────
        dot_off = int(off) % s
        p.setPen(Qt.PenStyle.NoPen)
        for nx in range(-s + dot_off, w + s, s):
            for ny in range(-s + dot_off, h + s, s):
                p.setBrush(QColor(0, 229, 192, 20))
                p.drawEllipse(nx - 1, ny - 1, 3, 3)

        # ── Traveling spark particles ────────────────────────────────────────
        for progress, line_idx, direction in self._sparks:
            if line_idx >= len(origins):
                continue
            i  = origins[line_idx]
            t  = progress
            if direction == 1:   # \ direction
                sx, sy = int(i + off + t * h), int(t * h)
            else:                # / direction
                sx, sy = int(i + h - off - t * h), int(t * h)
            if not (0 <= sx <= w and 0 <= sy <= h):
                continue
            # Layered glow: outer halo → bright core
            for radius, alpha in ((10, 6), (5, 25), (2, 110), (1, 220)):
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor(0, 229, 192, alpha))
                p.drawEllipse(sx - radius, sy - radius, radius * 2, radius * 2)

        p.end()


class ScanMeterWidget(QWidget):
    """Segmented, animated progress meter for the virus scan.

    A QProgressBar can only draw one continuous bar, and the scan's real
    problem is that it looks frozen: clamscan spends ~19s verifying the
    signature database before it opens a single file, then streams thousands of
    paths with no visible motion. This draws discrete blocks that fill as
    segments complete, with the leading block breathing and a spark riding it,
    reusing the layered-glow idiom from LatticeWidget so the two panels look
    like one system rather than two.

    No emoji, no glyph stand-ins: every mark is drawn with QPainter.
    """

    BLOCK_MAX = 44

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(22)
        self.setMinimumWidth(220)
        self._blocks = 0          # how many blocks this meter will show
        self._filled = 0          # how many blocks are filled
        self._count = 0           # files scanned so far
        self._indeterminate = True
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)

    def start(self):
        """Indeterminate: the database is loading and there is no progress to
        report yet. Drawing motion here is the whole point — it distinguishes
        'working' from 'hung'."""
        self._indeterminate = True
        self._filled = 0
        self._count = 0
        self._blocks = 0
        self._phase = 0.0
        if not self._timer.isActive():
            self._timer.start(33)  # ~30 FPS, matching LatticeWidget
        self.show()

    def set_progress(self, count):
        """Switch to determinate once files start arriving."""
        self._indeterminate = False
        self._count = count
        # The total is unknown (a recursive walk has no denominator), so the
        # fill advances on log2(count) and saturates: monotonic, never
        # regresses on a re-tick, and still moving after a million files.
        n = max(6, min(self.BLOCK_MAX, int(math.log2(max(count, 2)) * 3)))
        self._blocks = n
        self._filled = min(n, int(math.log2(max(count, 1) + 1) * 2))
        self.update()

    def finish(self):
        self._timer.stop()
        self._indeterminate = False
        self.update()

    def reset(self):
        self._timer.stop()
        self._blocks = 0
        self._filled = 0
        self._count = 0
        self._indeterminate = True

    def _tick(self):
        self._phase = (self._phase + 0.08) % (2 * math.pi)
        self.update()

    def paintEvent(self, event):  # noqa: N802 - Qt naming
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = self.width(), self.height()
        if w <= 0 or h <= 0:
            p.end()
            return

        gap = 3
        cy = h // 2
        bh = max(6, h - 8)
        by = cy - bh // 2

        if self._indeterminate or self._blocks <= 0:
            # Traveling highlight: a short band of bright blocks sweeping left
            # to right, over dim rails. Reads as "loading", not as "stuck".
            n = 24
            bw = max(2, (w - gap * (n - 1)) // n)
            center = (self._phase / (2 * math.pi)) * n
            for i in range(n):
                distance = abs(i - center)
                if distance < 2.0:
                    alpha = int(230 * (1 - distance / 2.0))
                    p.setBrush(QColor(0, 229, 192, max(40, alpha)))
                else:
                    p.setBrush(QColor(0, 229, 192, 28))
                p.setPen(Qt.PenStyle.NoPen)
                p.drawRoundedRect(i * (bw + gap), by, bw, bh, 2, 2)
            p.end()
            return

        n = self._blocks
        bw = max(2, (w - gap * (n - 1)) // n)
        active = min(self._filled, n - 1)
        breathe = (math.sin(self._phase) + 1) / 2  # 0..1

        for i in range(n):
            x = i * (bw + gap)
            if i < active:
                p.setBrush(QColor(0, 229, 192, 200))
            elif i == active:
                # Breathing leading block, plus layered glow identical to the
                # lattice sparks so the motion language is shared.
                p.setBrush(QColor(0, 229, 192, int(120 + 110 * breathe)))
                p.setPen(Qt.PenStyle.NoPen)
                for radius, alpha in ((6, 8), (3, 26)):
                    p.setBrush(QColor(0, 229, 192, alpha))
                    p.drawEllipse(x + bw // 2 - radius, cy - radius,
                                  radius * 2, radius * 2)
                p.setBrush(QColor(0, 229, 192, int(120 + 110 * breathe)))
            else:
                p.setBrush(QColor(255, 255, 255, 22))
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(x, by, bw, bh, 2, 2)

        p.end()


# ============================================================
# AUDIT WORKER (bakgrundstråd)
# ============================================================
class AuditEngine:
    """The audit itself — no Qt anywhere.

    Split out of AuditWorker so the same section code runs in the GUI, in the
    CLI, and under `import rex`. One engine means a model applying fixes sees
    byte-identical findings to the ones the GUI shows: no second implementation
    to drift.
    """

    def __init__(self, sections=None, scan_path=None):
        self.sections = list(sections) if sections else list(SECTIONS)
        # A recursive ClamAV walk is a deliberate, hours-long operation — rex
        # schedules it weekly for exactly that reason — so it only runs when a
        # target was named explicitly. Without this, the moment ClamAV is
        # installed a plain `rex.py --audit` silently starts scanning the whole
        # home directory and looks like it has hung.
        self.scan_path_explicit = scan_path is not None
        if scan_path is None:
            scan_path = os.path.expanduser("~")
        self.scan_path = os.path.realpath(scan_path)
        self._stop = False
        # Sections that finished, kept so a stopped or interrupted run can
        # report what was actually assessed instead of discarding it.
        self.partial_results = {}
        # ClamAV progress hook. The GUI bridges this to its Qt signal; headless
        # callers pass their own callback (or nothing).
        self._on_progress = lambda label, count: None

    def stop(self):
        self._stop = True
        # Setting the flag alone does not stop a virus scan: that loop blocks in
        # `for line in proc.stdout`, which does not return until clamscan exits
        # on its own — minutes or hours later. The flag is only observed in
        # run()/collect(), i.e. *after* the future completes, so Stop appeared to
        # do nothing. Keeping the handle lets stop() close the pipe directly.
        proc = getattr(self, "_scan_proc", None)
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:  # noqa: BLE001
                pass
        # The feed overlay runs through _cmd, which returns only a completed
        # result and holds no handle. It is guarded instead: _run_feed_scan
        # checks _stop before starting, so a cancelled scan never spawns a
        # second ClamAV walk that would outlive the stop.

    def _record(self, section, result):
        self.partial_results[section] = result
        return result

    def _run_safe(self, section):
        try:
            return self._run_section(section)
        except Exception as e:  # noqa: BLE001
            return "error", str(e)

    def collect(self, sections=None, progress=None):
        """Run sections, return {section: (status, output)}. Blocking, no Qt."""
        if progress is not None:
            self._on_progress = progress
        out = {}
        for section in (sections if sections is not None else self.sections):
            if self._stop:
                break
            out[section] = self._run_safe(section)
            self._record(section, out[section])
        return out

    def collect_parallel(self, sections=None, workers=8):
        """Same result, threaded. Order-independent — keyed by section."""
        todo = list(sections if sections is not None else self.sections)
        out = {}
        with ThreadPoolExecutor(max_workers=min(workers, max(1, len(todo)))) as ex:
            futures = {ex.submit(self._run_safe, s): s for s in todo if not self._stop}
            for future in as_completed(futures):
                if self._stop:
                    # Same reason as AuditWorker.run(): without this the loop
                    # drains every submitted future, so a stop requested from
                    # another thread (or a SIGINT) only takes effect after the
                    # slowest section finishes — which is not a stop.
                    #
                    # Do not simply abandon the rest: a future that already
                    # completed did assess its section, and dropping it would
                    # under-report a run that actually has the evidence. Only
                    # genuinely unfinished work is left unassessed.
                    for pending, name in futures.items():
                        if pending.done() and not pending.cancelled():
                            try:
                                self._record(name, pending.result())
                            except Exception:  # noqa: BLE001
                                pass
                    break
                section = futures[future]
                try:
                    out[section] = future.result()
                except Exception as e:  # noqa: BLE001
                    out[section] = ("error", str(e))
                self._record(section, out[section])
        return out

    # ── helpers ──────────────────────────────────────────────
    @staticmethod
    def _cmd(args, timeout=10):
        """Safe command runner — no shell=True."""
        if isinstance(args, str):
            args = shlex.split(args)
        try:
            r = subprocess.run(
                args,
                shell=False,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return (r.stdout + r.stderr).strip()
        except FileNotFoundError:
            return "[not found]"
        except subprocess.TimeoutExpired:
            return "[timeout]"
        except Exception as e:  # noqa: BLE001
            return f"[error: {e}]"

    @staticmethod
    def _split_noise(out):
        """Split merged command output into (findings, diagnostics).

        Returns the lines that are actual results and the lines that merely
        report a skipped path. Callers decide status from the findings only.
        """
        findings, noise = [], []
        for line in (out or "").splitlines():
            stripped = line.strip()
            if _FIND_NOISE.match(stripped) or _CMD_FAILED.match(stripped):
                noise.append(stripped)
            elif stripped:
                findings.append(line)
        return findings, noise

    @staticmethod
    def _pkg_split(paths):
        """Partition paths into (hand-placed, installed-by-a-package-manager).

        The SUID section used to judge by *path* alone, so a setuid helper that
        shipped inside a .deb but unpacked to /opt/<App>/ was reported as if
        someone had placed it by hand. Asking the package manager is the honest
        test. If no package manager is available the paths stay on the
        hand-placed side — absence of evidence is not a pass.
        """
        if not paths:
            return [], []
        owned = set()
        for exe_name in ("dpkg-query", "rpm", "pacman"):
            exe = shutil.which(exe_name)
            if not exe:
                continue
            out = AuditEngine._cmd([exe, "-S"] + [str(p) for p in paths], timeout=20)
            real, _ = AuditEngine._split_noise(out)
            for line in real:
                if ":" not in line:
                    continue
                # "terminal-ds: /opt/Terminal DS/chrome-sandbox" — split on the
                # first colon only; the path itself may contain spaces.
                _, _, resolved = line.partition(":")
                resolved = resolved.strip()
                if resolved:
                    owned.add(resolved)
            break  # first package manager that exists is the right one
        hand = [p for p in paths if p not in owned]
        packaged = [p for p in paths if p in owned]
        return hand, packaged

    @staticmethod
    def _na(feature):
        return "ok", f"[N/A on {_OS}] {feature} is not applicable on this platform."

    @staticmethod
    def _sect_unassessed(section, out):
        """A failed probe is not a clean host — report it as unassessed.

        The default guess for a timed-out `find` used to be "ok, nothing
        found", which reads as a pass. It is not: nothing was scanned.
        """
        reason = (out or "").strip() or "unknown error"
        return "error", (
            f"{section} could not be assessed — the underlying command did not "
            f"complete ({reason}).\n"
            "This is absence of evidence, not a clean result. Re-run on an "
            "unloaded host (or raise the timeout) before treating it as passed."
        )

    # ── section dispatcher ────────────────────────────────────
    def _run_section(self, section):
        cmd = self._cmd

        # ── System Info (all platforms) ───────────────────────
        if section == "System Info":
            lines = [
                f"Hostname   : {socket.gethostname()}",
                f"OS         : {platform.platform()}",
                f"Kernel     : {platform.release()}",
                f"Arch       : {platform.machine()}",
                f"Python     : {platform.python_version()}",
                f"User       : {os.getenv('USERNAME') or os.getenv('USER', 'unknown')}",
                f"Date/Time  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",  # noqa: DTZ005
            ]
            return "ok", "\n".join(lines)

        # ── CPU & Memory (all platforms via psutil) ───────────
        elif section == "CPU & Memory":
            if psutil is None:
                # Absence of evidence, not a finding: the check never ran.
                return "error", PSUTIL_MISSING
            cpu_pct = psutil.cpu_percent(interval=1)
            cpu_cnt = psutil.cpu_count(logical=True)
            mem     = psutil.virtual_memory()
            swap    = psutil.swap_memory()
            lines = [
                f"CPU Usage  : {cpu_pct}%",
                f"CPU Cores  : {cpu_cnt}",
                f"RAM Total  : {mem.total  // (1024**2)} MB",
                f"RAM Used   : {mem.used   // (1024**2)} MB ({mem.percent}%)",
                f"RAM Free   : {mem.available // (1024**2)} MB",
                f"Swap Total : {swap.total // (1024**2)} MB",
                f"Swap Used  : {swap.used  // (1024**2)} MB ({swap.percent}%)",
            ]
            status = "warn" if mem.percent > 85 or swap.percent > 50 else "ok"
            return status, "\n".join(lines)

        # ── Disk (all platforms via psutil) ───────────────────
        elif section == "Disk":
            if psutil is None:
                # Absence of evidence, not a finding: the check never ran.
                return "error", PSUTIL_MISSING
            out = []
            warn = False
            for part in psutil.disk_partitions():
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                    pct = usage.percent
                    out.append(
                        f"{part.device} → {part.mountpoint}  "
                        f"{usage.used // (1024**3)}G / {usage.total // (1024**3)}G ({pct}%)"
                    )
                    if pct > 90:
                        warn = True
                except Exception:  # noqa: BLE001, S110
                    pass
            return ("warn" if warn else "ok"), "\n".join(out) or "No partitions found"

        # ── Network (all platforms via psutil) ────────────────
        elif section == "Network":
            posture = dns_posture()
            dns_lines = ["", *_dns_posture_lines(posture)]
            if psutil is None:
                # Absence of evidence, not a finding: the interface check never
                # ran. The DNS half needs no psutil, so it is still reported
                # rather than hidden behind an unrelated missing dependency.
                return "error", PSUTIL_MISSING + "\n" + "\n".join(dns_lines)
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
            out = []
            for iface, addr_list in addrs.items():
                st = stats.get(iface)
                up = "UP" if st and st.isup else "DOWN"
                for a in addr_list:
                    if a.family == socket.AF_INET:
                        out.append(f"{iface} [{up}]  {a.address}")
            # Reachability is only half of the network story. A host can have no
            # listener open to the LAN and still leak every hostname it resolves
            # to a plaintext resolver. Appended here rather than as its own
            # section so the section count — pinned in README and tests — holds.
            out.extend(dns_lines)
            status = "ok"
            if posture.get("available") and not posture.get("secure"):
                status = "warn"

            ioc_entries, _ioc_feed_status = _fetch_network_iocs()
            ioc_alerts = _network_ioc_alerts(ioc_entries)
            if ioc_alerts:
                status = "warn"
                out.append("")
                out.append("Active connections matching known attack-campaign IOCs:")
                out.extend(f"  {a}" for a in ioc_alerts)

            return status, "\n".join(out) or "No network interfaces"

        # ── Open Ports ────────────────────────────────────────
        elif section == "Open Ports":
            if IS_WIN:
                out = cmd(["netstat", "-ano"], timeout=10)
            elif IS_MAC:
                out = cmd(["netstat", "-an", "-p", "tcp"], timeout=10)
                udp = cmd(["netstat", "-an", "-p", "udp"], timeout=10)
                if udp and "[not found]" not in udp:
                    out = (out or "") + "\n" + udp
                if not out or "[not found]" in out:
                    out = cmd(["lsof", "-iTCP", "-iUDP", "-n", "-P"], timeout=10)
            else:  # Linux
                # UDP is a first-class binding here, not an afterthought: mDNS
                # (5353) and DHT/QUIC services answer on UDP only, so a
                # `-t`-only probe reports a clean box while a wildcard UDP
                # socket is open to the LAN. `-e` adds uid/inode/cgroup, which
                # attributes the socket without needing root.
                out = cmd(["ss", "-tulnpe"], timeout=8)
                if not out or "[not found]" in out:
                    out = cmd(["netstat", "-tulnp"], timeout=8)
            # A port is only "open" off-host if it is bound to a non-loopback
            # address, and that is independent of how innocuous the number
            # looks — a container publishing 0.0.0.0:4007 is reachable from the
            # LAN however arbitrary 4007 is.
            lan, unexpected, _loopback, suspicious = _classify_listeners(out)

            status = "warn" if suspicious or unexpected else "ok"
            if lan and not _probe_failed(out):
                out = (out or "").rstrip() + "\n\nNon-loopback listeners " \
                    "(reachable off-host):\n  " + "\n  ".join(lan)
            if unexpected:
                out += "\n\nUnexpected non-loopback listeners " \
                       "(port not in the expected set):\n  " \
                    + "\n  ".join(unexpected)
            return status, out or "No open ports found"

        # ── Running Processes (psutil — all platforms) ────────
        elif section == "Running Processes":
            if psutil is None:
                # Absence of evidence, not a finding: the check never ran.
                return "error", PSUTIL_MISSING
            procs = []
            info_by_pid = {}
            for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "ppid"]):
                try:
                    info_by_pid[p.info["pid"]] = p.info
                    procs.append(
                        f"{p.info['pid']:>6}  {p.info['username'] or ''!s:<15}  {p.info['name']}"
                    )
                except Exception:  # noqa: BLE001, S110
                    pass
            suffix = "\n[truncated...]" if len(procs) > 60 else ""

            alerts = _artex_process_alerts(info_by_pid)
            status = "warn" if alerts else "ok"
            body = "\n".join(procs[:60]) + suffix
            if alerts:
                body += "\n\nPossible ARTEX/webshell activity:\n  " + "\n  ".join(alerts)
            return status, body

        # ── Startup Services ──────────────────────────────────
        elif section == "Startup Services":
            if IS_WIN:
                out = cmd(
                    ["sc", "query", "type=", "all", "state=", "running"],
                    timeout=12,
                )
                if not out or "[not found]" in out:
                    out = cmd(
                        ["powershell", "-NoProfile", "-Command",
                         ("Get-Service | Where-Object {$_.StartType -eq 'Automatic'} | "
                          "Select-Object Name,Status | Format-Table -AutoSize")],
                        timeout=15,
                    )
            elif IS_MAC:
                out = cmd(["launchctl", "list"], timeout=10)
                if out:
                    out = "\n".join(out.splitlines()[:50])
            else:
                out = cmd(
                    ["systemctl", "list-unit-files", "--type=service", "--state=enabled"],
                    timeout=10,
                )
                if out:
                    out = "\n".join(out.splitlines()[:40])
            return "ok", out or "Could not retrieve startup services"

        # ── Firewall ──────────────────────────────────────────
        elif section == "Firewall":
            if IS_WIN:
                out = cmd(
                    ["netsh", "advfirewall", "show", "allprofiles"],
                    timeout=10,
                )
                status = "ok"
                if "State                                 OFF" in out:
                    status = "warn"
                return status, out or "Could not query Windows Firewall"

            elif IS_MAC:
                # Application-level firewall (socketfilterfw)
                fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
                if os.path.exists(fw_bin):
                    state  = cmd([fw_bin, "--getglobalstate"], timeout=6)
                    blocks = cmd([fw_bin, "--getblockall"],    timeout=6)
                    stealth = cmd([fw_bin, "--getstealthmode"], timeout=6)
                    out = "\n".join([
                        f"Global state : {state}",
                        f"Block all    : {blocks}",
                        f"Stealth mode : {stealth}",
                    ])
                    status = "warn" if "disabled" in state.lower() else "ok"
                    return status, out
                # Fallback: pf
                out = cmd(["pfctl", "-s", "rules"], timeout=8)
                return "ok", out or "pf rules empty or permission denied"

            else:  # Linux
                # `ufw status` needs root. Unprivileged it prints "ERROR: You
                # need to be root to run this script" and exits non-zero — so
                # the failure arrives as ordinary-looking text, NOT as a
                # _CMD_FAILED sentinel, and the old "[error" test never matched
                # it. The result was a section reporting ok while its own
                # output was an error message.
                #
                # Try the non-prompting sudo path first (the fail2ban and
                # AppArmor probes use the same idiom), then fall back to the
                # config files, which are world-readable and carry the
                # authoritative ENABLED / DEFAULT_*_POLICY keys. Only if all of
                # that fails is the section "error" — never "ok".
                ufw = cmd(["sudo", "-n", "ufw", "status", "verbose"], timeout=8)
                # A refused or broken sudo writes to stderr and exits non-zero,
                # but its text ("sudo: /etc/sudo.conf is owned by uid 65534…")
                # matched none of the markers below, so `ufw` stayed non-empty
                # and this section graded "ok" while its entire output was
                # sudo's failure. That is a false clean on the one check that
                # decides whether the host is firewalled at all. Anything that
                # is not real ufw output must fall through to the config files.
                if ("need to be root" in ufw.lower()
                        or "password is required" in ufw.lower()
                        or _SUDO_REFUSED.search(ufw)
                        or _SUDO_BROKEN.search(ufw)
                        or _probe_failed(ufw)):
                    ufw = ""

                policies = {}
                for conf in ("/etc/ufw/ufw.conf", "/etc/default/ufw"):
                    try:
                        with open(conf, encoding="utf-8", errors="replace") as fh:
                            body = fh.read()
                    except OSError:
                        continue
                    for key, val in re.findall(
                        r"^\s*(ENABLED|DEFAULT_INPUT_POLICY|DEFAULT_FORWARD_POLICY"
                        r"|DEFAULT_OUTPUT_POLICY)\s*=\s*\"?([A-Za-z]+)",
                        body, re.MULTILINE,
                    ):
                        policies[key] = val.upper()

                # Docker creates its own FORWARD/DOCKER-USER chains ahead of
                # ufw's, so a published container port stays reachable even
                # with DEFAULT_INPUT_POLICY=DROP and no matching ufw profile.
                # ufw being "on" says nothing about it; read the publishes.
                exposed, docker_note = [], ""
                if shutil.which("docker"):
                    ps = cmd(["docker", "ps", "--format",
                              "{{.Names}}\t{{.Ports}}"], timeout=10)
                    if not _probe_failed(ps):
                        for line in ps.splitlines():
                            if "->" not in line:
                                continue
                            # The leading-context alternative must include
                            # whitespace, not just ",". docker ps emits
                            # "<name>\t<ports>", so the FIRST publish in a field
                            # is preceded by a tab, not a comma — and a bare
                            # IPv4 publish ("127.0.0.1:4007->5000/tcp") starts a
                            # token with nothing before it. Matching only ","
                            # made this blind to exactly the IPv4 exposures it
                            # exists to find (it looked fine only because docker
                            # rewrites 0.0.0.0 publishes to [::]).
                            pubs = re.findall(
                                r"(?:^|[\s,])(\[?[\w:.]*?\]?):(\d+)->", line)
                            hosts = [h for h, _ in pubs]
                            if any(h not in ("127.0.0.1", "[::1]", "::1")
                                   for h in hosts):
                                exposed.append(line.split("\t")[0])
                        if exposed:
                            docker_note = (
                                "\n\nDocker publishes bypass ufw (its FORWARD/"
                                "DOCKER-USER rules run first). Reachable off-host:"
                                + "".join(f"\n  - {name}" for name in exposed))

                enabled = policies.get("ENABLED")
                in_pol = policies.get("DEFAULT_INPUT_POLICY")

                if ufw:
                    status = "warn" if "inactive" in ufw.lower() else "ok"
                    detail = ufw
                elif enabled is None:
                    # An unparseable probe is absence of evidence, not a finding
                    # (the same rule rex applies to a failed LAN-listen probe).
                    # Returning the neutral "info" status keeps a host with no
                    # ufw installed from turning the whole audit into an error; a
                    # genuine unexpected exception is still caught upstream by
                    # _run_safe() and reported as "error".
                    return "info", (
                        "Could not determine firewall state: `ufw status` needs "
                        "root (tried sudo -n) and /etc/ufw/*.conf were unreadable "
                        "(ufw may not be installed).")
                else:
                    detail = "\n".join([
                        f"ENABLED               : {enabled}",
                        f"DEFAULT_INPUT_POLICY  : {in_pol or '?'}",
                        f"DEFAULT_FORWARD_POLICY: {policies.get('DEFAULT_FORWARD_POLICY', '?')}",
                        ("(from /etc/ufw/ufw.conf + /etc/default/ufw — per-rule "
                         "detail and `iptables -L` need root)"),
                    ])
                    if enabled != "YES":
                        status = "warn"
                    elif in_pol in ("DROP", "REJECT"):
                        status = "ok"
                    else:
                        status = "warn"

                if exposed:
                    status = "warn"
                return status, (detail + docker_note).strip()

        # ── Intrusion Prevention (fail2ban) ───────────────────
        elif section == "Intrusion Prevention (fail2ban)":
            if IS_WIN:
                return self._na("fail2ban (use Windows Defender Firewall rules "
                                "or 'netsh advfirewall' lockout instead)")

            client = shutil.which("fail2ban-client")
            lines = []

            if not client:
                # On macOS the equivalent job is sshguard / pf, so name that
                # rather than telling a Mac user to apt-get.
                if IS_MAC:
                    return "warn", (
                        "fail2ban not installed.\n"
                        "macOS alternatives: sudo pfctl + sshguard, or "
                        "'brew install fail2ban' (needs a launchd plist to stay up).")
                hint = "sudo apt install fail2ban   # then: sudo systemctl enable --now fail2ban"
                # A host can also be protected by an alternative IP-banner; if
                # one is present, say so instead of claiming zero protection.
                alts = [t for t in ("sshguard", "crowdsec", "f2b", "denyhosts")
                        if shutil.which(t)]
                note = (f"\nAlternative ban tool(s) present: {', '.join(alts)}"
                        if alts else
                        "\nNo alternative IP-banner (sshguard/crowdsec/denyhosts) found "
                        "either — SSH brute-force attempts are only bounded by sshd's "
                        "own MaxAuthTries.")
                return "warn", f"fail2ban not installed.\nInstall: {hint}{note}"

            ver = cmd([client, "--version"], timeout=8)
            lines.append(f"Client version : {ver.splitlines()[0] if ver else 'unknown'}")

            if IS_MAC:
                # No systemd; a launchd job is what keeps it resident.
                active = bool(cmd(["launchctl", "list"], timeout=8).find("fail2ban") >= 0)
            else:
                unit = cmd(["systemctl", "is-active", "fail2ban"], timeout=8)
                enabled = cmd(["systemctl", "is-enabled", "fail2ban"], timeout=8)
                active = unit.strip() == "active"
                lines.append(f"Service        : {unit.strip()} (boot: {enabled.strip()})")

            # Jail detail lives behind the fail2ban socket, which is root-only
            # on a stock install. Probe as the invoking user first, then with
            # `sudo -n` (never prompts), and be explicit when neither worked.
            status_out = cmd([client, "status"], timeout=10)
            need_root = _probe_failed(status_out) or "permission" in status_out.lower() \
                or "Failed to access socket" in status_out
            if need_root:
                sudo_out = cmd(["sudo", "-n", client, "status"], timeout=10)
                # sudo failing before it ran the client is not an answer: the
                # old test only rejected the "[timeout]"-style sentinel and the
                # socket error, so a broken sudo became `status_out` and the
                # unread jail list was then parsed as if it were real output.
                if (not _probe_failed(sudo_out)
                        and not _SUDO_REFUSED.search(sudo_out)
                        and not _SUDO_BROKEN.search(sudo_out)
                        and "Failed to access socket" not in sudo_out):
                    status_out = sudo_out
                    need_root = False

            jails, jails_readable = [], False
            if not need_root and "Jail list:" in status_out:
                jails_readable = True
                tail = status_out.split("Jail list:", 1)[1].strip()
                jails = [j.strip() for j in tail.split(",") if j.strip()]

            lines.append("Jails          : "
                         + (", ".join(jails) if jails else
                            "none reported" if jails_readable else
                            "unknown (needs root to read the fail2ban socket)"))

            for jail in jails[:5]:
                detail = cmd([client, "status", jail], timeout=8)
                if _probe_failed(detail) or "Failed to access socket" in detail:
                    continue
                banned = total = failed = ""
                for line in detail.splitlines():
                    key, _, val = line.partition(":")
                    key, val = key.strip(), val.strip()
                    if key.endswith("Currently banned"):
                        banned = val
                    elif key.endswith("Total banned"):
                        total = val
                    elif key.endswith("Total failed"):
                        failed = val
                if banned or total or failed:
                    lines.append(
                        f"  ├─ {jail:<12} banned now {banned or '?'} / "
                        f"total {total or '?'} / failed attempts {failed or '?'}")

            # Effective ban policy, if the local overrides are readable.
            policy = {}
            for path in ("/etc/fail2ban/jail.local", "/etc/fail2ban/jail.conf"):
                if not os.path.isfile(path):
                    continue
                try:
                    with open(path) as fh:
                        for raw in fh:
                            line = raw.split("#", 1)[0].strip()
                            key, sep, val = line.partition("=")
                            if sep and key.strip() in ("bantime", "findtime",
                                                       "maxretry", "backend"):
                                policy.setdefault(key.strip(), val.strip())
                except OSError:
                    continue
                if policy:
                    lines.append("Policy         : "
                                 + ", ".join(f"{k}={v}" for k, v in policy.items())
                                 + f"   (from {path})")
                    break

            if not active:
                lines.append("")
                lines.append("⚠  fail2ban is installed but the service is NOT running — "
                             "jail policy above is inert.")
                lines.append("   Fix: sudo systemctl enable --now fail2ban")
                return "warn", "\n".join(lines)

            if jails_readable and not jails:
                lines.append("")
                lines.append("⚠  Service is running but no jail is enabled — nothing is "
                             "being blocked. Enable [sshd] in /etc/fail2ban/jail.local.")
                return "warn", "\n".join(lines)

            if need_root:
                lines.append("")
                lines.append("(Jail/banned-IP detail needs root; run with sudo for the "
                             "full picture. Service state above is authoritative.)")
            return "ok", "\n".join(lines)

        # ── Users & Groups ────────────────────────────────────
        elif section == "Users & Groups":
            if IS_WIN:
                out = cmd(["net", "user"], timeout=8)
                return "ok", out or "Could not list users"

            elif IS_MAC:
                out = cmd(["dscl", ".", "-list", "/Users"], timeout=8)
                if out and "[not found]" not in out:
                    # filter hidden system users (start with _)
                    filtered = [line for line in out.splitlines() if not line.startswith("_")]
                    return "ok", "\n".join(filtered)
                # fallback
                try:
                    lines = []
                    with open("/etc/passwd") as f:
                        for line in f:
                            parts = line.strip().split(":")
                            if len(parts) >= 7 and parts[6] not in ("/usr/bin/false", "/sbin/nologin"):
                                lines.append(f"{parts[0]:<20} uid={parts[2]:<6} home={parts[5]}")
                    return "ok", "\n".join(lines) or "No login users found"
                except Exception as e:  # noqa: BLE001
                    return "error", str(e)

            else:  # Linux
                try:
                    lines = []
                    with open("/etc/passwd") as f:
                        for line in f:
                            parts = line.strip().split(":")
                            if len(parts) >= 7 and parts[6] not in (
                                "/usr/sbin/nologin", "/bin/false", "/sbin/nologin"
                            ):
                                lines.append(f"{parts[0]:<20} uid={parts[2]:<6} home={parts[5]}")
                    return "ok", "\n".join(lines) or "No login users found"
                except Exception as e:  # noqa: BLE001
                    return "error", f"Could not read /etc/passwd: {e}"

        # ── Sudo / Privileges ─────────────────────────────────
        elif section == "Sudo / Privileges":
            if IS_WIN:
                # Show token privileges and whether we're in an elevated context
                out = cmd(["whoami", "/all"], timeout=8)
                if not out or "[not found]" in out:
                    out = cmd(["whoami", "/priv"], timeout=8)
                status = "warn" if "SeDebugPrivilege" in out or "Enabled" in out else "ok"
                return status, out or "Could not query privileges"

            else:  # Linux + macOS
                # `sudo -n` is the non-interactive form: it succeeds from
                # cached/absent-password rights and otherwise fails at once.
                # Bare `sudo -l` blocks on a password prompt, which an audit
                # tool must never do — it has no terminal to answer.
                out = cmd(["sudo", "-n", "-l"], timeout=8)
                # Refused means *unassessed*, not defective. The old code
                # returned warn here, which charged 5 points of score and
                # published a medium-severity fixable finding for a host that
                # was merely password-gated — absence of evidence dressed as a
                # vulnerability, the same failure mode fixed in 1.6.0 for
                # `find` timeouts. Status "info" is neutral in the score.
                #
                # Only the FIRST line can be a refusal: _cmd merges stderr
                # after stdout, so on success the rule list is line 1 and a
                # refusal never is.
                first = next((ln for ln in (out or "").splitlines()
                              if ln.strip()), "")
                if _probe_failed(out) or _SUDO_REFUSED.search(first):
                    return "info", (
                        "Sudo rules could not be read without a password "
                        "(`sudo -n -l` was refused).\n"
                        f"Probe output: {out.strip() or 'no output'}\n"
                        "This is absence of evidence, not a finding: NOPASSWD "
                        "entries are UNVERIFIED on this host, not absent. Re-run "
                        "as root (or with a cached sudo timestamp) for the real "
                        "rule set."
                    )
                # sudo failed before reading any rule: unassessed, not clean.
                # "ok" here would assert the host is clean on the strength of
                # a probe that never ran -- the same false negative as
                # reporting a refusal as a finding, just quieter. "info" and
                # not "error": a broken probe is not a defect to remediate,
                # and "error" is in FIXABLE_STATUSES, which would hand the
                # model a "fix this" prompt for a host that has nothing to fix.
                if _SUDO_BROKEN.search(out or ""):
                    return "info", (
                        "sudo is not usable on this host, so its rules could "
                        "not be assessed.\n"
                        f"Probe output: {out.strip()}\n"
                        "This is a broken probe, not a clean rule set: NOPASSWD "
                        "entries are UNASSESSED here, not absent."
                    )
                grants, risky = classify_sudo_output(out)
                if not grants:
                    # Only reachable on a probe that actually answered. A rule
                    # list with no NOPASSWD clause is a real, verified "ok";
                    # output that never parsed as a rule list is not.
                    if not re.search(r"may run the following commands",
                                     out or "", re.IGNORECASE):
                        return "info", (
                            "`sudo -n -l` produced output that is not a rule "
                            "list, so the sudo policy was not assessed.\n"
                            f"Probe output: {(out or '').strip() or 'no output'}"
                        )
                    return "ok", out
                summary = ["=== NOPASSWD grants ==="]
                for spec, risk, why in grants:
                    summary.append(f"{'⚠' if risk == 'warn' else '✓'}  "
                                   f"NOPASSWD: {spec} — {why}")
                body = "\n".join(summary) + "\n\n=== sudo -l (raw) ===\n" + out
                if risky:
                    # A real door into root: ALL/wildcard, a shell or editor,
                    # something not root-owned, or a writable target.
                    return "warn", body
                # Grants exist but every one is a fixed, root-owned,
                # non-writable task — a stock distribution's helper scripts.
                # Nothing for a user to remediate, so it must not be scored as
                # a defect; "info" keeps it visible without charging the score.
                return "info", (
                    body + "\n\nEvery NOPASSWD entry above is a fixed, "
                    "root-owned, non-writable target — a packaged helper, not "
                    "a path to arbitrary root execution."
                )
        # ── SSH Config ────────────────────────────────────────
        elif section == "SSH Config":
            if IS_WIN:
                paths = [
                    r"C:\ProgramData\ssh\sshd_config",
                    os.path.expandvars(r"%WINDIR%\System32\OpenSSH\sshd_config"),
                ]
            else:
                paths = ["/etc/ssh/sshd_config"]

            cfg_path = next((p for p in paths if os.path.exists(p)), None)
            if cfg_path is None:
                return "ok", "sshd_config not found — SSH server may not be installed"
            try:
                with open(cfg_path) as f:
                    raw = f.read()
                active = [line for line in raw.splitlines() if line.strip() and not line.strip().startswith("#")]
                out = "\n".join(active)
            except PermissionError:
                return "warn", "Permission denied reading sshd_config (run as admin/root for full audit)"
            except Exception as e:  # noqa: BLE001
                return "error", str(e)

            warnings = []
            if "PermitRootLogin yes" in out:
                warnings.append("⚠  PermitRootLogin yes")
            if "PasswordAuthentication yes" in out:
                warnings.append("⚠  PasswordAuthentication yes")
            if "PermitEmptyPasswords yes" in out:
                warnings.append("⚠  PermitEmptyPasswords yes")
            status = "warn" if warnings else "ok"
            header = "\n".join(warnings) + "\n\n" if warnings else ""
            return status, (header + out).strip() or "SSH config empty"

        # ── Scheduled Tasks / Cron ────────────────────────────
        elif section == "Scheduled Tasks":
            if IS_WIN:
                out = cmd(["schtasks", "/query", "/fo", "LIST", "/v"], timeout=15)
                if out:
                    # Trim to first 60 lines to avoid wall of text
                    out = "\n".join(out.splitlines()[:60])
                    if len(out.splitlines()) == 60:
                        out += "\n[truncated...]"
                return "ok", out or "No scheduled tasks found"

            elif IS_MAC:
                parts = []
                user_cron = cmd(["crontab", "-l"], timeout=5)
                if user_cron and "[error" not in user_cron and "[not found]" not in user_cron:
                    parts.append("=== User crontab ===\n" + user_cron)
                # LaunchAgents
                for d in [
                    os.path.expanduser("~/Library/LaunchAgents"),
                    "/Library/LaunchAgents",
                    "/Library/LaunchDaemons",
                ]:
                    if os.path.isdir(d):
                        files = os.listdir(d)
                        if files:
                            parts.append(f"=== {d} ===\n" + "\n".join(files))
                return "ok", "\n\n".join(parts) or "No scheduled tasks found"

            else:  # Linux
                parts = []
                user_cron = cmd(["crontab", "-l"], timeout=5)
                if user_cron and "[error" not in user_cron and "[not found]" not in user_cron:
                    parts.append("=== User crontab ===\n" + user_cron)
                cron_d = cmd(["ls", "/etc/cron.d"], timeout=5)
                if cron_d and "[error" not in cron_d:
                    parts.append("=== /etc/cron.d ===\n" + cron_d)
                try:
                    with open("/etc/crontab") as f:
                        active = [line for line in f.read().splitlines() if line.strip() and not line.startswith("#")]
                    if active:
                        parts.append("=== /etc/crontab ===\n" + "\n".join(active))
                except Exception:  # noqa: BLE001, S110
                    pass
                return "ok", "\n\n".join(parts) or "No cron jobs found"

        # ── SUID/SGID Files ───────────────────────────────────
        elif section == "SUID/SGID Files":
            if IS_WIN:
                # Windows equivalent: files with Everyone:FullControl
                out = cmd(
                    ["powershell", "-NoProfile", "-Command",
                     (r"Get-ChildItem 'C:\Windows\System32' -File | "
                      r"ForEach-Object { $acl = Get-Acl $_.FullName; "
                      r"$acl.Access | Where-Object {$_.IdentityReference -match 'Everyone' "
                      r"-and $_.FileSystemRights -match 'FullControl'} | "
                      r"ForEach-Object { $_.Path } } | Select-Object -First 30")],
                    timeout=30,
                )
                status = "warn" if out and "[error" not in out and out.strip() else "ok"
                return status, out or "No world-accessible binaries found in System32"

            else:  # Linux + macOS
                # Where a distro's package manager is allowed to drop a
                # SUID/SGID binary. A stock Ubuntu box carries ~30 helpers in
                # /usr/bin and /usr/lib (sudo, passwd, mount, su, pkexec …);
                # reporting that inventory as a defect buries the one binary
                # that was actually put there by hand. So the bit itself is
                # inventoried, and only *where* it was found decides the status.
                managed_dirs = (
                    "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib32/",
                    "/usr/lib64/", "/usr/libexec/", "/bin/", "/sbin/",
                    "/lib/", "/lib32/", "/lib64/",
                )
                if IS_MAC:
                    managed_dirs = ("/usr/bin/", "/usr/sbin/", "/usr/lib/",
                                    "/usr/libexec/", "/bin/", "/sbin/", "/System/")
                # /home is deliberately absent: a recursive scan of home dirs
                # exceeded 120s on a real machine, and an audit that stalls is
                # worse than one with a stated scope. The remaining roots are
                # sub-second.
                scan_roots = ["/usr", "/bin", "/sbin", "/lib", "/lib64",
                              "/usr/local", "/opt", "/tmp", "/var/tmp"]
                existing = [p for p in scan_roots if os.path.isdir(p)]
                out = cmd(["find"] + existing + ["-perm", "/6000", "-type", "f"], timeout=25)
                if _probe_failed(out):
                    return self._sect_unassessed(section, out)
                real, noise = self._split_noise(out)
                managed = [f for f in real if f.startswith(managed_dirs)]
                unexpected = [f for f in real if not f.startswith(managed_dirs)]
                # Ruling by path alone reported /opt/Terminal DS/chrome-sandbox
                # as hand-placed; it belongs to the terminal-ds package. Only a
                # binary that neither the distro nor a package shipped is a
                # finding.
                hand, packaged = self._pkg_split(unexpected)
                inventory = len(managed) + len(packaged)
                suffix = f"\n({len(noise)} path(s) not readable, skipped)" if noise else ""
                if hand:
                    lines = hand[:30]
                    body = "\n".join(lines)
                    if len(hand) > 30:
                        body += f"\n[truncated at 30 of {len(hand)} results]"
                    if inventory:
                        body += (f"\n({inventory} SUID/SGID binary(ies) under distro- or "
                                 f"package-managed locations, expected inventory)")
                    return "warn", body + suffix
                if inventory:
                    return "ok", (f"{inventory} SUID/SGID binaries found, all under distro- "
                                  f"or package-managed locations (expected inventory)" + suffix)
                return "ok", "No SUID/SGID files found in scanned paths" + suffix

        # ── World-Writable Files ──────────────────────────────
        elif section == "World-Writable Files":
            if IS_WIN:
                # Check world-writable dirs in common system paths
                out = cmd(
                    ["icacls", r"C:\Windows\Temp"],
                    timeout=10,
                )
                return "ok", out or "Could not check world-writable paths"

            else:  # Linux + macOS
                check_paths = ["/etc", "/usr", "/bin", "/sbin"]
                if IS_MAC:
                    check_paths = ["/etc", "/usr", "/bin"]
                out = cmd(
                    ["find"] + check_paths + ["-perm", "-o+w", "-type", "f"],
                    timeout=15,
                )
                if _probe_failed(out):
                    return self._sect_unassessed(section, out)
                real, noise = self._split_noise(out)
                if real:
                    out = "\n".join(real[:20])
                    if noise:
                        out += f"\n({len(noise)} path(s) not readable, skipped)"
                    return "warn", out
                note = "No world-writable files found in critical dirs"
                if noise:
                    note += f" ({len(noise)} path(s) not readable, skipped)"
                return "ok", note

        # ── Malware & Rootkit Scanners ────────────────────────
        # Availability/freshness audit only — the actual file scan is the
        # separate Virus Scan (ClamAV) section, which needs a path and can
        # run for hours. This section answers "is this host even equipped to
        # notice malware, and is that equipment current?"
        elif section == "Malware & Rootkit Scanners":
            scanners = [
                ("ClamAV (clamscan)",  ["clamscan"]),
                ("ClamAV daemon",      ["clamdscan", "clamd"]),
                ("freshclam updater",  ["freshclam"]),
                ("rkhunter",           ["rkhunter"]),
                ("chkrootkit",         ["chkrootkit"]),
                ("Lynis",              ["lynis"]),
                ("AIDE (integrity)",   ["aide", "aide.wrapper"]),
                ("YARA",               ["yara"]),
                ("unhide",             ["unhide", "unhide-tcp"]),
                ("debsums (pkg verify)", ["debsums"]),
            ]
            present, absent = [], []
            for label, bins in scanners:
                hit = next((shutil.which(b) for b in bins if shutil.which(b)), None)
                (present if hit else absent).append((label, hit))

            lines = ["Installed scanners:"]
            if present:
                for label, path in present:
                    lines.append(f"  ✓ {label:<24} {path}")
            else:
                lines.append("  (none)")

            reasons = []

            # ── signature freshness ───────────────────────────
            # A scanner with year-old definitions is a false sense of security,
            # so age is reported even when the binary is present and healthy.
            sig_dirs = ["/var/lib/clamav", "/var/lib/clamav-unofficial-sigs",
                        "/usr/local/var/lib/clamav", "/opt/homebrew/var/lib/clamav",
                        r"C:\Program Files\ClamAV\database"]
            sig_files = []
            for d in sig_dirs:
                if not os.path.isdir(d):
                    continue
                try:
                    for name in os.listdir(d):
                        if name.endswith((".cvd", ".cld", ".hdb", ".ndb", ".ldb")):
                            p = os.path.join(d, name)
                            sig_files.append((os.path.getmtime(p), p))
                except OSError:
                    continue
            if sig_files:
                newest_mtime, newest_path = max(sig_files)
                age_days = (time.time() - newest_mtime) / 86400.0
                stamp = datetime.datetime.fromtimestamp(
                    newest_mtime,
                    tz=datetime.timezone.utc).astimezone().strftime("%Y-%m-%d")
                lines.append("")
                lines.append(f"ClamAV definitions : {len(sig_files)} file(s), newest "
                             f"{stamp} ({age_days:.1f} days old)")
                lines.append(f"                     {newest_path}")
                if age_days > 7:
                    if _freshclam_daemon_up():
                        # Stale definitions *while* the updater runs means the
                        # updater is failing, not absent. Point at its journal:
                        # a manual freshclam could not even take the log lock.
                        reasons.append(
                            f"ClamAV definitions are {age_days:.0f} days old and the "
                            f"freshclam service IS running — the updater is failing, "
                            f"not missing. Check: journalctl -u clamav-freshclam")
                    else:
                        reasons.append(
                            f"ClamAV definitions are {age_days:.0f} days old — signatures "
                            f"do not cover recent malware. Fix: {_freshclam_hint()}")
            elif any(label.startswith("ClamAV") for label, _ in present):
                lines.append("")
                lines.append("ClamAV definitions : none found in "
                             + ", ".join(sig_dirs[:2]))
                if _freshclam_daemon_up():
                    reasons.append("ClamAV is installed and the updater is running, but "
                                   "no signature database is present — the update is "
                                   "failing. Check: journalctl -u clamav-freshclam")
                else:
                    reasons.append("ClamAV is installed but no signature database is "
                                   f"present. Fix: {_freshclam_hint()}")

            # ── updater boot-enablement ───────────────────────
            # A running-but-not-enabled updater keeps signatures current right
            # up until the next reboot, then silently stops forever. Only
            # fail2ban's is-enabled was ever checked, so this went unreported
            # and the section could claim "all current and scheduled" while the
            # database quietly froze. is-enabled is the only way to see it.
            if any(label.startswith("ClamAV") for label, _ in present):
                fc_state = ""
                st = cmd(["systemctl", "is-enabled", "clamav-freshclam"], timeout=8)
                if not _probe_failed(st):
                    fc_state = (st.strip().splitlines() or [""])[0].strip()
                if fc_state in ("disabled", "masked", "masked-runtime"):
                    lines.append(f"Updates at boot: {fc_state} — updates stop after reboot")
                    reasons.append(
                        f"clamav-freshclam is {fc_state} at boot — signature updates "
                        "stop after the next reboot even though the updater is running "
                        "now. Fix: sudo systemctl enable --now clamav-freshclam")
                elif fc_state and fc_state != "not-found":
                    lines.append(f"Updates at boot: {fc_state}")

            # ── scheduled scanning ────────────────────────────
            sched = []
            for cron_dir in ("/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.d",
                             "/etc/cron.hourly"):
                if not os.path.isdir(cron_dir):
                    continue
                try:
                    for name in os.listdir(cron_dir):
                        if any(k in name.lower() for k in
                               ("rkhunter", "chkrootkit", "clam", "lynis", "aide")):
                            sched.append(os.path.join(cron_dir, name))
                except OSError:
                    continue
            timers = cmd(["systemctl", "list-timers", "--all", "--no-pager"], timeout=10)
            if not _probe_failed(timers):
                for line in timers.splitlines():
                    low = line.lower()
                    if any(k in low for k in
                           ("rkhunter", "chkrootkit", "clamav", "freshclam",
                            "lynis", "aide")):
                        sched.append(f"systemd timer: {line.split()[-1]}")
            lines.append("")
            lines.append("Scheduled scans : "
                         + ("; ".join(sorted(set(sched))[:5]) if sched else "none found"))
            if present and not sched:
                reasons.append(
                    "No recurring scan is scheduled (no cron entry or systemd timer "
                    "for any installed scanner), so detection depends on someone "
                    "running it by hand.")

            # ── kernel-level malware defence (MAC) ────────────
            mac_state, mac_ok = "not detected", None
            if IS_MAC:
                sip = cmd(["csrutil", "status"], timeout=8)
                mac_state = sip.strip() or "unknown"
                mac_ok = "enabled" in mac_state.lower()
            elif IS_WIN:
                av = cmd(["powershell", "-NoProfile", "-Command",
                          ("Get-MpComputerStatus | Select-Object -ExpandProperty "
                           "RealTimeProtectionEnabled")], timeout=20)
                mac_state = f"Defender real-time protection: {av.strip() or 'unknown'}"
                mac_ok = av.strip().lower().startswith("true")
            elif shutil.which("aa-status"):
                aa = cmd(["aa-status"], timeout=15)
                # Without root aa-status exits 0 but prints "You do not have
                # enough privilege to read the profile set." — reading the
                # counts out of that yields 0/0, which would be published as
                # "AppArmor: 0 enforcing" and scored as a hardening failure.
                # It is not a failure, it is an unread count.
                needs_root = ("enough privilege" in aa.lower()
                              or "operation not permitted" in aa.lower())
                if needs_root:
                    sudo_aa = cmd(["sudo", "-n", "aa-status"], timeout=15)
                    # Same rule as the firewall probe: a sudo that refused or
                    # never started produced no profile counts, and treating its
                    # error text as an answer hides that the counts were never
                    # read.
                    retry_ok = (not _probe_failed(sudo_aa)
                                and not _SUDO_REFUSED.search(sudo_aa)
                                and not _SUDO_BROKEN.search(sudo_aa)
                                and "enough privilege" not in sudo_aa.lower()
                                and "password is required" not in sudo_aa.lower())
                    if retry_ok:
                        aa, needs_root = sudo_aa, False
                if needs_root or _probe_failed(aa):
                    mac_state = ("AppArmor loaded; profile set needs root to read "
                                 "(re-run with sudo for counts)")
                else:
                    enforce = complain = loaded = None
                    for line in aa.splitlines():
                        s = line.strip()
                        if s.endswith("profiles are loaded."):
                            loaded = int(s.split()[0])
                        elif s.endswith("profiles are in enforce mode."):
                            enforce = int(s.split()[0])
                        elif s.endswith("profiles are in complain mode."):
                            complain = int(s.split()[0])
                    if loaded is None:
                        mac_state = "AppArmor present (unparsable status output)"
                    else:
                        mac_state = (f"AppArmor: {loaded} loaded, "
                                     f"{enforce or 0} enforcing, "
                                     f"{complain or 0} complain")
                        mac_ok = (enforce or 0) > 0
            elif shutil.which("getenforce"):
                se = cmd(["getenforce"], timeout=8)
                mac_state = f"SELinux: {se.strip()}"
                mac_ok = se.strip().lower() == "enforcing"
            lines.append("")
            lines.append(f"MAC / live AV   : {mac_state}")
            if mac_ok is False:
                reasons.append(
                    f"Kernel-level malware defence is not enforcing ({mac_state}) — "
                    "rootkits that tamper with system binaries face no policy check.")

            if not present:
                if IS_WIN:
                    hint = "winget install ClamAV   # then run: freshclam"
                elif IS_MAC:
                    hint = "brew install clamav rkhunter && sudo freshclam"
                else:
                    # Installing clamav on Debian/Ubuntu starts clamav-freshclam,
                    # which downloads the database itself. Chaining a manual
                    # `freshclam` here would collide with it over the log file
                    # and abort with "Resource temporarily unavailable".
                    hint = ("sudo apt install clamav rkhunter chkrootkit lynis aide "
                            "&& sudo systemctl enable --now clamav-freshclam")
                lines.append("")
                lines.append(f"⚠  No malware or rootkit scanner is installed.\n"
                             f"   Install: {hint}")
                return "warn", "\n".join(lines)

            if reasons:
                lines.append("")
                for r in reasons:
                    lines.append(f"⚠  {r}")
                return "warn", "\n".join(lines)

            lines.append("")
            lines.append("All installed scanners are current and scheduled.")
            return "ok", "\n".join(lines)

        # ── Virus Scan (ClamAV) ───────────────────────────────
        elif section == "Virus Scan (ClamAV)":
            scan_path = os.path.realpath(self.scan_path)
            if not os.path.exists(scan_path):
                return "error", f"Scan path does not exist: {scan_path}"
            if not os.access(scan_path, os.R_OK):
                return "error", f"No read permission for: {scan_path}"

            # Prefer the daemon-backed client when clamd is up (see _clamd_up).
            # Arguments differ: --max-filesize/--max-scansize are clamscan-only
            # flags read from clamd.conf by the daemon, so passing them to
            # clamdscan makes it exit with a usage error.
            scanner = shutil.which("clamscan")
            scan_args = ["--recursive", "--stdout", "--no-summary",
                         "--max-filesize=100M", "--max-scansize=500M"]
            tool = "clamscan"
            if not IS_WIN:
                clamdscan = shutil.which("clamdscan")
                if clamdscan and _clamd_up():
                    scanner = clamdscan
                    tool = "clamdscan"
                    # --fdpass dodges permission errors on files the daemon
                    # cannot read; --multiscan uses several scanner threads.
                    # Deliberately NOT --infected: that suppresses the per-file
                    # "OK" lines this loop counts, so the scanned-file total and
                    # the progress ticker would both read zero.
                    scan_args = ["--multiscan", "--fdpass", "--stdout"]
            if IS_WIN and not scanner:
                # Try common Windows install path
                win_path = r"C:\Program Files\ClamAV\clamscan.exe"
                if os.path.exists(win_path):
                    scanner = win_path

            if not scanner:
                if IS_WIN:
                    install_hint = "winget install ClamAV  or  choco install clamav"
                elif IS_MAC:
                    install_hint = "brew install clamav && sudo freshclam"
                else:
                    # See the apt note above: the service is the update path, and
                    # a manual freshclam alongside it cannot take the log lock.
                    install_hint = ("sudo apt install clamav "
                                    "&& sudo systemctl enable --now clamav-freshclam")
                install_hint += "\nOr let rex do it: rex.py --harden clamav"
                return "warn", f"ClamAV not installed.\nInstall: {install_hint}"

            if not self.scan_path_explicit:
                # Readiness only. Status "info" is neutral in the score, which is
                # the honest reading: nothing was scanned, and nothing failed.
                return "info", (
                    f"Engine      : {tool}  ({scanner})\n"
                    f"Target      : none requested (would default to {scan_path})\n"
                    "Deep scan   : not run — a recursive ClamAV walk takes hours on "
                    "a populated tree,\n"
                    "              so it is opt-in rather than part of a routine "
                    "audit.\n"
                    "Run it now  : rex.py --audit --scan-path DIR\n"
                    "Or schedule : rex.py --harden clamav   "
                    "(weekly systemd timer, Sun 03:00)")

            files_scanned = 0
            threats = []
            last_file = ""
            feed_threats = []
            feed_status = "not_requested"
            _last_emit = 0.0

            # Prune package/build trees from the interactive walk. clamdscan
            # has no --exclude-dir, so this applies to clamscan only.
            if tool == "clamscan":
                scan_args += [f"--exclude-dir={p}" for p in SCAN_PRUNE_DIRS]
            prune_args = ([f"--exclude-dir={p}" for p in SCAN_PRUNE_DIRS]
                          if tool == "clamscan" else [])

            def _run_feed_scan():
                """Run feed scan in background thread while main scan completes."""
                nonlocal feed_threats, feed_status
                # Do not open a second ClamAV walk for a scan the user already
                # cancelled; it would outlive the stop and keep the disk busy.
                if self._stop:
                    feed_status = "cancelled"
                    return
                feed_path, feed_status = _fetch_extra_signatures()
                if not feed_path:
                    return
                feed_scanner = shutil.which("clamscan")
                if IS_WIN and not feed_scanner:
                    win_clamscan = r"C:\Program Files\ClamAV\clamscan.exe"
                    if os.path.exists(win_clamscan):
                        feed_scanner = win_clamscan
                if not feed_scanner:
                    return
                try:
                    feed_out = self._cmd(
                        [feed_scanner, "-d", feed_path, "--recursive",
                         "--stdout", "--no-summary"] + prune_args
                        + [scan_path],
                        timeout=600,
                    )
                    for line in feed_out.splitlines():
                        line = line.strip()
                        if line and "FOUND" in line:
                            feed_threats.append(line)
                except Exception:  # noqa: BLE001
                    pass  # Feed scan failure is non-fatal

            try:
                # clamscan re-reads and re-verifies the whole signature database
                # before it opens the first file (measured here: ~19-24s for
                # 175MB). The per-file progress ticker below cannot fire until
                # that finishes, so without this message a healthy run looks
                # like a hang. Emit it before the process even starts.
                if tool == "clamscan":
                    self._on_progress(
                        "Loading ClamAV signature database… "
                        "(clamscan re-reads it every run — this is the slow part)",
                        0,
                    )
                else:
                    self._on_progress("Scanning via clamd (database resident)…", 0)

                proc = subprocess.Popen(
                    [scanner] + scan_args + [scan_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                )
                # Published so stop() can terminate it; see stop() for why the
                # _stop flag alone cannot interrupt the read loop below.
                self._scan_proc = proc

                # Start feed scan in background thread while main scan runs.
                # PLAN.md Phase 7: second pass scoped to ONLY feed's database.
                # Parallelizing this avoids the sequential bottleneck.
                feed_thread = threading.Thread(target=_run_feed_scan, daemon=True)
                feed_thread.start()

                # Batch progress updates every 100 files for performance (was per-file).
                for line in proc.stdout:
                    if self._stop:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    # --exclude-dir echoes one "<dir>: Excluded" line per pruned
                    # directory. Counting those would inflate the scanned-file
                    # total and could fire progress for a file never opened.
                    if line.endswith(": Excluded"):
                        continue
                    if "FOUND" in line:
                        threats.append(line)
                    # every remaining non-empty line is a scanned file path
                    files_scanned += 1
                    last_file = line.split(":")[0]
                    # First file proves the database finished loading, which is
                    # the only feedback that distinguishes "loading" from
                    # "hung". Then batch every 100 (99% fewer UI callbacks).
                    # Time-throttled as well as count-throttled. A pure
                    # `% 100` gate means the first update after file #1 lands
                    # 100 files later — minutes on a cold cache — while a
                    # 1M-file tree would emit 10k callbacks. Either bound alone
                    # is wrong, so emit on whichever comes first.
                    now = time.monotonic()
                    if (files_scanned == 1
                            or files_scanned % 100 == 0
                            or now - _last_emit > 0.1):
                        _last_emit = now
                        short = last_file[-40:] if len(last_file) > 40 else last_file
                        self._on_progress(
                            f"Scanning {files_scanned} files… {short}", files_scanned
                        )

                if self._stop:
                    # Close the pipe for real, then escalate: terminate() on a
                    # deep recursive walk can take a moment to be honoured.
                    try:
                        proc.terminate()
                        proc.wait(timeout=5)
                    except Exception:  # noqa: BLE001
                        try:
                            proc.kill()
                        except Exception:  # noqa: BLE001
                            pass
                    self._scan_proc = None

                    # A stop used to discard every FOUND line collected before
                    # it, reporting only a file count. Three infected files and
                    # then Stop read as "Cancelled — stopped after N files",
                    # which is indistinguishable from a stop on a clean tree.
                    # Whatever was already found is a fact regardless of the
                    # walk not finishing, so keep it and say so.
                    #
                    # No join on feed_thread: the feed overlay runs through
                    # _cmd, which holds no process handle and cannot be
                    # terminated (see stop()). Blocking here would stall Stop
                    # for up to that call's own 600s timeout, which is exactly
                    # the unresponsiveness stop() was fixed to avoid. Take
                    # whatever it has produced so far and label it.
                    if feed_thread.is_alive():
                        feed_status = "interrupted"
                    tagged_partial = (
                        [f"[{SIGNATURE_SOURCE_LOCAL}] {t}" for t in list(threats)]
                        + [f"[{SIGNATURE_SOURCE_FEED}] {t}"
                           for t in list(feed_threats)]
                    )
                    partial_note = (
                        f"Stopped — {files_scanned} file(s) scanned before the "
                        f"stop.\n"
                        "Unscanned files were NOT assessed, so this is not a "
                        "clean bill of health: re-run to completion.\n"
                        # Machine-readable marker, same convention as
                        # [feed_status:...]. The GUI cannot key on the opening
                        # word: a partial run that DID find something opens with
                        # the threat banner, not with "Stopped".
                        "[scan_status:stopped]"
                    )
                    if tagged_partial:
                        # Not "info": a threat observed before the stop is
                        # still a finding, and "info" appears in no --fail-on
                        # threshold (see the exit-code map in main()), so a
                        # stopped scan that had already found malware would
                        # exit clean under --fail-on warn. The partial caveat
                        # qualifies what was NOT assessed, not what was.
                        return "critical", (
                            f"⚠  {len(tagged_partial)} THREAT(S) FOUND "
                            f"(partial scan)\n\n"
                            + "\n".join(tagged_partial)
                            + f"\n\n{partial_note}\n[feed_status:{feed_status}]"
                        )
                    return "info", (partial_note
                                     + f"\n[feed_status:{feed_status}]")

                proc.wait()
                self._scan_proc = None

                # Wait for feed scan to complete (should mostly overlap with main scan).
                # Short join when stopping: the feed process was just told to
                # terminate, and blocking here for the full 610s is what made
                # Stop look unresponsive.
                feed_thread.join(timeout=10 if self._stop else 610)

                # PLAN.md Phase 10: the tag travels in the text itself
                # because findings in this tool are one dict per SECTION
                # (build_report()), not one per threat line — this is the
                # channel that actually reaches the JSON report today.
                tagged = ([f"[{SIGNATURE_SOURCE_LOCAL}] {t}" for t in threats]
                          + [f"[{SIGNATURE_SOURCE_FEED}] {t}" for t in feed_threats])
                if tagged:
                    summary = (f"⚠  {len(tagged)} THREAT(S) FOUND\n\n"
                               + "\n".join(tagged)
                               + f"\n\n[feed_status:{feed_status}]")
                    return "critical", summary
                return "ok", (f"✓ Clean — {files_scanned} files scanned\n"
                              f"Engine: {tool}\nPath: {scan_path}\n"
                              f"[feed_status:{feed_status}]")
            except Exception as e:  # noqa: BLE001
                return "error", str(e)

        # ── Environment Secrets ───────────────────────────────
        elif section == "Environment Secrets":
            managed, exposed, clean = [], [], []
            for k, v in os.environ.items():
                if not _is_secret_var(k, v):
                    clean.append(k)
                    continue
                masked = (v[:4] + "****" + v[-2:]) if len(v) > 6 else "****"
                srcs = credential_sources(k)
                if srcs and all(owner_only for _, owner_only, _ in srcs):
                    managed.append((k, masked, srcs))
                else:
                    exposed.append((k, masked, srcs))

            out_parts = []
            if managed:
                lines = []
                for k, masked, srcs in managed[:40]:
                    try:
                        rel = "~/" + os.path.relpath(srcs[0][0],
                                                     os.path.expanduser("~"))
                    except ValueError:
                        rel = srcs[0][0]
                    lines.append(f"✓  {k} = {masked}  ← {rel} "
                                 f"(mode {srcs[0][2]}, owner-only)")
                out_parts.append(
                    f"=== Credential variables from an owner-only source "
                    f"({len(managed)}) ===\n" + "\n".join(lines)
                    + ("\n[truncated…]" if len(managed) > 40 else "")
                )
            if exposed:
                lines = []
                for k, masked, srcs in exposed[:40]:
                    if not srcs:
                        why = "no known file defines it — session/exported only"
                    else:
                        why = ", ".join(f"{p} (mode {m})" for p, ok, m in srcs)
                    lines.append(f"⚠  {k} = {masked}  ← {why}")
                out_parts.append(
                    f"=== Credential variables with NO owner-only source "
                    f"({len(exposed)}) ===\n" + "\n".join(lines)
                    + ("\n[truncated…]" if len(exposed) > 40 else "")
                )
            out_parts.append(
                f"=== Clean variables ({len(clean)}) ===\n"
                + ("None detected." if not clean
                   else f"{len(clean)} variables — no suspicious names or values.")
            )
            out = "\n\n".join(out_parts)

            if exposed:
                return "warn", out
            if managed:
                # Every credential here is defined in a file that grants no
                # group/other access and is inherited by this process because
                # the agent deliberately loads it. That is a configuration, not
                # a defect; "info" keeps it visible without charging the score.
                return "info", (
                    out + "\n\nAll credential variables above are defined in an "
                    "owner-only file — the exposure is this process environment, "
                    "not an unguarded file on disk."
                )
            return "ok", out

        # ── Sensitive File Permissions ────────────────────────
        elif section == "Sensitive File Permissions":
            if IS_WIN:
                return "ok", "[N/A on Windows] Unix file-mode checks not applicable."
            HOME = os.path.expanduser("~")
            checks = [
                (os.path.join(HOME, ".ssh"),                    0o700, "~/.ssh/"),
                (os.path.join(HOME, ".ssh", "id_rsa"),          0o600, "~/.ssh/id_rsa"),
                (os.path.join(HOME, ".ssh", "id_ed25519"),      0o600, "~/.ssh/id_ed25519"),
                (os.path.join(HOME, ".ssh", "authorized_keys"), 0o600, "~/.ssh/authorized_keys"),
                (os.path.join(HOME, ".ssh", "config"),          0o600, "~/.ssh/config"),
                (os.path.join(HOME, ".gnupg"),                  0o700, "~/.gnupg/"),
                (os.path.join(HOME, ".aws", "credentials"),     0o600, "~/.aws/credentials"),
                (os.path.join(HOME, ".netrc"),                  0o600, "~/.netrc"),
            ]
            # Scan home dir (depth ≤ 2) for .env / credentials files
            for root, dirs, files in os.walk(HOME):
                depth = root[len(HOME):].count(os.sep)
                if depth > 2:
                    dirs[:] = []
                    continue
                for fname in files:
                    if fname in (".env", ".env.local", ".env.production",
                                 "credentials.json", "secrets.json", ".envrc"):
                        checks.append((os.path.join(root, fname), 0o600, fname))
            issues, ok_items = [], []
            for path, required, label in checks:
                if not os.path.exists(path):
                    continue
                try:
                    mode = stat.S_IMODE(os.stat(path).st_mode)
                    if mode & ~required:
                        issues.append(
                            f"⚠  {label}: {oct(mode)} (should be ≤ {oct(required)})"
                        )
                    else:
                        ok_items.append(f"✓  {label}: {oct(mode)}")
                except Exception as e:  # noqa: BLE001
                    issues.append(f"?  {label}: {e}")
            out = ("\n".join(issues) + "\n\n" if issues else "") + "\n".join(ok_items)
            return ("warn" if issues else "ok"), out.strip() or "No sensitive files found"

        return "ok", "Section not implemented"

class AuditWorker(QThread, AuditEngine):
    """Qt front-end for AuditEngine: same code, emits signals as it goes."""

    section_done  = pyqtSignal(str, str, str)
    scan_progress = pyqtSignal(str, int)
    # True when the run ended because stop() was called: some sections never
    # ran, so the caller must report a partial result instead of a clean host.
    all_done      = pyqtSignal(bool)

    def __init__(self, sections, scan_path=None):
        QThread.__init__(self)
        AuditEngine.__init__(self, sections, scan_path)
        # Bridge the Qt-free progress hook onto the Qt signal.
        self._on_progress = lambda label, count: self.scan_progress.emit(label, count)

    def run(self):
        max_workers = min(8, len(self.sections))
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futures = {ex.submit(self._run_safe, s): s
                       for s in self.sections if not self._stop}
            for future in as_completed(futures):
                if self._stop:
                    break
                section = futures[future]
                try:
                    status, output = future.result()
                except Exception as e:  # noqa: BLE001
                    status, output = "error", str(e)
                self.section_done.emit(section, status, output)
                self._record(section, (status, output))
        self.all_done.emit(self._stop)




# ============================================================
# OLLAMA REMEDIATION
# ============================================================
REMEDIATION_PROMPT = """You are a {os} security hardening expert. A security audit found this issue:

Section: {section}
Finding:
{finding}

Output ONLY the exact shell commands needed to fix this specific finding. Follow these rules strictly:
- Raw commands only — no explanation, no markdown, no code fences, no backticks, no bullets, no numbers
- One command per line
- Commands must be real, standard {os} commands that exist on this system
- Do NOT invent commands — only use well-known tools (chmod, chown, systemctl, ufw, sysctl, sed, etc.)
- Do NOT include ssh-agent, xauth, dbus, session management or unrelated daemon commands
- If the fix requires editing a config file, use sed or echo with a redirect
- If nothing can be fixed with a shell command, output exactly: NO_FIX_AVAILABLE
- Do NOT output anything else"""



# ============================================================
# AI PROVIDER CORE  (Qt-free)
# ============================================================
# Everything below runs with no PyQt6 and no display. The GUI dialogs and the
# CLI both call these, so a fix generated via `--fix` is produced by the exact
# same prompt and parsing as a fix generated by the AI Fix button. Two
# implementations would drift; there is one.
#
# Defaults mirror the RemediationDialog signature defaults. A test asserts
# they stay in sync.

OLLAMA_URL   = "http://localhost:11434"
OLLAMA_MODEL = "llama3.2"
CLAUDE_URL   = "https://api.anthropic.com/v1/messages"
CLAUDE_MODEL = "claude-haiku-4-5-20251001"


def build_prompt(section: str, finding: str) -> str:
    """The exact remediation prompt. `--print-prompt` hands this to a model
    that would rather do the reasoning itself than have rex call an API."""
    return REMEDIATION_PROMPT.format(os=_OS, section=section, finding=finding)


# ── Ollama ───────────────────────────────────────────────────
def ollama_model_exists(model: str, base_url: str = OLLAMA_URL) -> bool:
    try:
        url = base_url.rstrip("/") + "/api/tags"
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read())
        names = [m.get("name", "").split(":")[0] for m in data.get("models", [])]
        return model.split(":")[0] in names
    except Exception:  # noqa: BLE001
        return False


def ollama_pull_model(model: str, base_url: str = OLLAMA_URL, on_status=None):
    """Pull `model` if absent. Returns (ok, message)."""
    status = on_status or (lambda m: None)
    status(f"Pulling model '{model}'… (first run only)")
    url     = base_url.rstrip("/") + "/api/pull"
    payload = json.dumps({"name": model, "stream": False}).encode()
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            data = json.loads(resp.read())
        if data.get("status") == "success":
            return True, ""
        return False, f"[Pull returned unexpected status: {data.get('status')}]"
    except Exception as e:  # noqa: BLE001
        return False, f"[Pull failed: {e}]"


def _sse_lines(resp):
    """Yield the payload of each `data: ` line from an SSE stream."""
    for raw_line in resp:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line or not line.startswith("data: "):
            continue
        data = line[6:]
        if data == "[DONE]":
            return
        yield data


def provider_stream(provider: str, prompt: str, cfg: dict,
                    on_token=None, on_status=None):
    """Stream a remediation suggestion.

    Returns (text, error). error is None on success — so a caller gets a
    machine-checkable failure instead of having to sniff for "[...]" in prose.
    The GUI renders `error or text`, which preserves its previous output
    byte-for-byte.
    """
    emit   = on_token  or (lambda t: None)
    status = on_status or (lambda m: None)

    if provider == "ollama":
        model = cfg.get("ollama_model") or OLLAMA_MODEL
        base  = cfg.get("ollama_url") or OLLAMA_URL
        if not ollama_model_exists(model, base):
            ok, msg = ollama_pull_model(model, base, status)
            if not ok:
                return "", msg
        status(f"Querying {model}…")
        url     = base.rstrip("/") + "/api/generate"
        payload = json.dumps({
            "model":  model,
            "prompt": prompt,
            "stream": True,
        }).encode()
        req = urllib.request.Request(
            url, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            full = []
            with urllib.request.urlopen(req, timeout=120) as resp:
                for raw_line in resp:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line)
                    except Exception:  # noqa: BLE001, S112
                        continue
                    token = chunk.get("response", "")
                    if token:
                        full.append(token)
                        emit(token)
                    if chunk.get("done"):
                        break
            return "".join(full).strip(), None
        except urllib.error.URLError as e:
            return "", f"[Ollama unreachable: {e.reason}]"
        except Exception as e:  # noqa: BLE001
            return "", f"[Error: {e}]"

    if provider == "claude":
        model = cfg.get("claude_model") or CLAUDE_MODEL
        key   = cfg.get("claude_api_key") or ""
        if not key:
            return "", "[Claude API error: no API key configured]"
        status(f"Querying {model}…")
        payload = json.dumps({
            "model":      model,
            "max_tokens": 1024,
            "stream":     True,
            "messages":   [{"role": "user", "content": prompt}],
        }).encode()
        req = urllib.request.Request(CLAUDE_URL, data=payload, headers={
            "Content-Type":      "application/json",
            "x-api-key":         key,
            "anthropic-version": "2023-06-01",
        })
        try:
            full = []
            with urllib.request.urlopen(req, timeout=120) as resp:
                for data in _sse_lines(resp):
                    try:
                        chunk = json.loads(data)
                    except Exception:  # noqa: BLE001, S112
                        continue
                    if chunk.get("type") == "content_block_delta":
                        token = chunk.get("delta", {}).get("text", "")
                        if token:
                            full.append(token)
                            emit(token)
                    elif chunk.get("type") == "message_stop":
                        break
            return "".join(full).strip(), None
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            return "", f"[Claude API error {e.code}: {body[:300]}]"
        except urllib.error.URLError as e:
            return "", f"[Claude unreachable: {e.reason}]"
        except Exception as e:  # noqa: BLE001
            return "", f"[Error: {e}]"

    if provider == "deepseek":
        model = cfg.get("deepseek_model") or DEEPSEEK_MODEL
        key   = cfg.get("deepseek_api_key") or ""
        base  = cfg.get("deepseek_url") or DEEPSEEK_URL
        if not key:
            return "", "[DeepSeek API error 401: no API key configured]"
        status(f"Querying {model}…")
        url = base.rstrip("/") + "/chat/completions"
        payload = json.dumps({
            "model":       model,
            "max_tokens":  AI_MAX_TOKENS,
            "stream":      True,
            "messages": [
                {"role": "system",
                 "content": "You output only raw shell commands. Never explain, "
                            "never use markdown or code fences."},
                {"role": "user", "content": prompt},
            ],
        }).encode()
        req = urllib.request.Request(url, data=payload, headers={
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {key}",
            "Accept":        "text/event-stream",
        })
        try:
            full = []
            with urllib.request.urlopen(req, timeout=180) as resp:
                for data in _sse_lines(resp):
                    try:
                        chunk = json.loads(data)
                    except Exception:  # noqa: BLE001, S112
                        continue
                    choices = chunk.get("choices") or []
                    if not choices:
                        continue
                    delta = choices[0].get("delta") or {}
                    # reasoning_content is the hidden chain-of-thought — the
                    # caller wants the commands, not the working-out.
                    token = delta.get("content") or ""
                    if token:
                        full.append(token)
                        emit(token)
                    if choices[0].get("finish_reason"):
                        break
            text = "".join(full).strip()
            if not text:
                return "", ("[DeepSeek returned no content — the model may have "
                            "spent the entire token budget on reasoning. "
                            "Try deepseek-v4-pro.]")
            return text, None
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return "", "[DeepSeek API error 401: invalid API key]"
            if e.code == 402:
                return "", "[DeepSeek API error 402: insufficient balance]"
            body = e.read().decode("utf-8", errors="replace")
            return "", f"[DeepSeek API error {e.code}: {body[:300]}]"
        except urllib.error.URLError as e:
            return "", f"[DeepSeek unreachable: {e.reason}]"
        except Exception as e:  # noqa: BLE001
            return "", f"[Error: {e}]"

    if provider == "pollinations":
        # No key, no account, no Authorization header. The anonymous tier is
        # reached by simply not identifying anyone, so there is no credential
        # here to configure, leak, or bill — and no code path in this branch
        # reads one.
        model = cfg.get("pollinations_model") or POLLINATIONS_MODEL
        base  = cfg.get("pollinations_url") or POLLINATIONS_URL
        status(f"Querying {model} (anonymous, no key)…")
        payload = json.dumps({
            "model":      model,
            "max_tokens": AI_MAX_TOKENS,
            "stream":     False,
            "messages": [
                {"role": "system",
                 "content": "You output only raw shell commands. Never explain, "
                            "never use markdown or code fences."},
                {"role": "user", "content": prompt},
            ],
        }).encode()
        req = urllib.request.Request(base, data=payload, headers={
            "Content-Type": "application/json",
            "Accept":       "application/json",
        })
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                chunk = json.loads(resp.read().decode("utf-8", errors="replace"))
            choices = chunk.get("choices") or []
            message = (choices[0].get("message") or {}) if choices else {}
            # `reasoning` is the shared tier's chain-of-thought — the same trap
            # as DeepSeek's reasoning_content. The caller wants the commands.
            text = (message.get("content") or "").strip()
            if not text:
                return "", ("[Pollinations returned no content — the shared "
                            "anonymous tier may be rate-limited. Retry, or use "
                            "--provider ollama|claude|deepseek.]")
            emit(text)
            return text, None
        except urllib.error.HTTPError as e:
            if e.code in (429, 402):
                return "", (f"[Pollinations anonymous tier busy ({e.code}) — no "
                            "account is required, but the shared tier is "
                            "rate-limited. Retry, or use another provider.]")
            body = e.read().decode("utf-8", errors="replace")
            return "", f"[Pollinations API error {e.code}: {body[:300]}]"
        except urllib.error.URLError as e:
            return "", f"[Pollinations unreachable: {e.reason}]"
        except Exception as e:  # noqa: BLE001
            return "", f"[Error: {e}]"

    return "", f"[Unknown provider: {provider}]"


def load_provider_config(provider: str | None = None, **overrides) -> dict:
    """Config file, then environment, then explicit overrides.

    Same store the GUI writes, so a key entered in the Settings panel is
    visible to the CLI and vice versa.
    """
    cfg = _load_config()
    out = {
        "ollama_url":        cfg.get("ollama_url")        or OLLAMA_URL,
        "ollama_model":      cfg.get("ollama_model")      or OLLAMA_MODEL,
        "claude_model":      cfg.get("claude_model")      or CLAUDE_MODEL,
        "deepseek_model":    cfg.get("deepseek_model")    or DEEPSEEK_MODEL,
        "deepseek_url":      cfg.get("deepseek_url")      or DEEPSEEK_URL,
        "pollinations_url":   cfg.get("pollinations_url")   or POLLINATIONS_URL,
        "pollinations_model": cfg.get("pollinations_model") or POLLINATIONS_MODEL,
        "claude_api_key":    cfg.get("claude_api_key")    or os.environ.get("ANTHROPIC_API_KEY", ""),
        "deepseek_api_key":  cfg.get("deepseek_api_key")  or os.environ.get("DEEPSEEK_API_KEY", ""),
    }
    if provider:
        out["provider"] = provider
    for k, v in overrides.items():
        if v:
            out[k] = v
    return out


# ============================================================
# COMMAND SAFETY  (Qt-free — shared by the dialog and --apply)
# ============================================================
# Patterns that indicate a command is too dangerous to auto-run.
# Each entry is (regex_pattern, human_reason).
DANGER_PATTERNS = [
    (r"sudoers",                  "modifies sudoers — use visudo"),
    (r"/etc/shadow",              "modifies shadow password file"),
    (r"/etc/passwd",              "modifies passwd file"),
    (r"rm\s+-[a-z]*r[a-z]*f?\s+/(?!\S)",  "rm -rf on root"),
    (r"rm\s+-[a-z]*f?[a-z]*r\s+/(?!\S)",  "rm -rf on root"),
    (r">\s*/dev/sd[a-z]",         "overwrites block device"),
    (r"dd\s+.*of=/dev/",          "dd to block device"),
    (r"mkfs",                     "formats a filesystem"),
    (r":\s*\(\)\s*\{",            "fork bomb"),
    (r"chmod\s+[0-9]*[0-7][0-7][0-7]\s+/etc/(?:passwd|shadow|sudoers|ssh)", "unsafe chmod on critical file"),
    (r">\s*/etc/(?:passwd|shadow|sudoers|crontab|hosts)(?:\s|$)", "overwrites critical config"),
    # Any download piped straight into a shell — not just the "-O -" spelling.
    # `wget -qO- url | bash` is the same attack as `curl url | sh`.
    # The privileged prefixes matter: `curl url | sudo sh` is the same attack
    # one `sudo` later, and it scored an empty reason until 1.9.1. The leading
    # (?:\S*/)? also covers `/usr/bin/bash` and other absolute spellings.
    (r"(?:wget|curl)\b[^|]*\|\s*(?:(?:sudo|doas|env)\s+(?:-\S+\s+)*)*(?:\S*/)?(?:ba|z|da|k)?sh\b",
     "remote code execution via pipe"),
    # Piping a download into an interpreter is the same attack with a different
    # sink — `wget -qO- url | python3` runs attacker code as surely as `| sh`.
    (r"(?:wget|curl)\b[^|]*\|\s*(?:(?:sudo|doas|env)\s+(?:-\S+\s+)*)*(?:\S*/)?(?:python[0-9.]*|perl|ruby|node|php[0-9.]*)\b",
     "remote code execution via pipe"),
    (r"base64\s+.*\|\s*(?:ba)?sh\b", "obfuscated remote execution"),
    (r"!!!", "invalid sudoers syntax"),
    # ── Firewall / MAC teardown ───────────────────────────────────────────
    # The list above covered destruction of the filesystem and of credential
    # files, but nothing that removes the host's *network* defences — and a
    # model asked to "fix" an unreachable port reaches for exactly these.
    # `ufw disable` scored an empty reason (measured on 1.6.6), so it passed
    # classify_commands as executable and was auto-runnable under --apply.
    # Enabling/reading the firewall stays allowed: `ufw enable`, `ufw allow`,
    # `iptables -L`, `iptables -S` and `nft list ruleset` are the hardening
    # and audit commands, so only the disabling forms are listed.
    (r"\bufw\b[^|;&]*\b(?:disable|reset)\b",   "disables the firewall"),
    (r"\biptables\b[^|;&]*\s(?:-F|--flush)\b", "flushes firewall rules"),
    (r"\biptables\b[^|;&]*\s(?:-X|--delete-chain)\b", "deletes firewall chains"),
    # Only ACCEPT is flagged: `-P INPUT DROP` is default-deny, the hardening
    # state ufw itself reports as DEFAULT_INPUT_POLICY, and the --harden plan
    # relies on that policy. Blaming DROP would block the fix, not the attack.
    (r"\biptables\b[^|;&]*\s-P\s+\S+\s+ACCEPT\b", "opens the default firewall policy"),
    (r"\bnft\b[^|;&]*\b(?:flush|delete)\b", "deletes firewall rules"),
    (r"\bsystemctl\b[^|;&]*\b(?:stop|disable|mask)\b[^|;&]*\b(?:ufw|firewalld|nftables|iptables)\b",
     "stops the firewall service"),
    # systemctl is not the only route to the same unit. The SysV wrapper and
    # the Debian init-script runner stop it just as dead, and `iptables -F` is
    # spelled `ip6tables -F` / `iptables-legacy -F` by the -save/-restore
    # wrappers. Measured on 1.9.0: every shape below was executable under
    # --apply, though `iptables-legacy -F` happened to be caught already.
    (r"\b(?:service|invoke-rc\.d)\s+(?:ufw|firewalld|nftables|iptables|apparmor)\s+(?:stop|disable)\b",
     "stops the firewall service"),
    (r"\bip6?tables(?:-legacy|-nft)?\b[^|;&]*\s(?:-F|--flush)\b",
     "flushes firewall rules"),
    (r"\bip6?tables(?:-legacy|-nft)?\b[^|;&]*\s(?:-X|--delete-chain)\b",
     "deletes firewall chains"),
    (r"\bip6?tables(?:-legacy|-nft)?\b[^|;&]*\s-P\s+\S+\s+ACCEPT\b",
     "opens the default firewall policy"),
    # Replaces the entire ruleset from stdin — the wipe vector that `-F` and
    # `-X` are only the small forms of. `iptables-save` (the backup) stays
    # allowed; only the restore direction is an attack.
    (r"\bip6?tables(?:-legacy|-nft)?-restore\b", "replaces the whole firewall ruleset"),
    # `ufw disable` writes ENABLED=no, but so does sed — and sed never touches
    # the unit, so the service rule above cannot see it. Treated like the other
    # sensitive paths: mentioned is blocked, because that file exists for no
    # purpose but to hold the enabled state the teardown flips.
    (r"/etc/ufw/ufw\.conf\b|\bufw\.conf\b", "edits the firewall configuration behind ufw's back"),
    (r"\bsetenforce\b[^|;&]*\b0\b",            "disables SELinux enforcement"),
    # AppArmor: `apparmor_parser -R` unloads a profile while `-r` merely
    # replaces/refreshes it (the hardening action). danger_reason searches
    # case-insensitively, which cannot tell the two apart, so the flag is
    # pinned uppercase with a scoped (?-i:) group rather than matched loosely.
    (r"\bapparmor_parser\b[^|;&]*(?-i:-R)\b",  "unloads AppArmor profiles"),
    # aa-complain downgrades a profile from enforce to complain — the profile
    # still exists, so a "is AppArmor enforcing?" check still passes, which is
    # what makes it a quieter teardown than aa-disable. aa-enforce, the fix,
    # stays allowed.
    (r"\baa-(?:disable|complain)\b",            "downgrades or disables an AppArmor profile"),
    # ── Command-injection bypasses of the denylist itself ───────────────────
    # A probe of --apply --yes found 12/15 realistic remediation-shaped
    # strings slipped past the patterns above because none of them target
    # the *class* of attack rather than one literal spelling. These five
    # close the specific gaps the probe found; they are not a general
    # sandboxing of shell=True, which this denylist approach cannot provide.
    (r"\$\(\s*(?:curl|wget)\b",                "command substitution executes downloaded content"),
    (r"`\s*(?:curl|wget)\b",                   "command substitution executes downloaded content"),
    (r"\b(?:python3?|perl|ruby)\s+-c\b.*\b(?:os\.system|subprocess\.(?:run|call|Popen|check_call|check_output)|system\(|eval\(|exec\()",
     "inline interpreter one-liner shells out"),
    (r">>?\s*\S*\.ssh/authorized_keys\b",      "writes to an SSH authorized_keys file"),
    (r"\btee\b[^|;&]*\.ssh/authorized_keys\b", "writes to an SSH authorized_keys file"),
    (r"rm\s+-[a-z]*r[a-z]*f?\s+(?:\$HOME|~)/?(?!\S)", "rm -rf on the home directory"),
    (r"rm\s+-[a-z]*f?[a-z]*r\s+(?:\$HOME|~)/?(?!\S)", "rm -rf on the home directory"),
    (r"/dev/tcp/\S+",                          "opens a raw TCP socket (reverse-shell pattern)"),
    (r"\b(?:nc|ncat)\b[^|;&]*\s-e\b",          "spawns a shell over netcat (reverse shell)"),
    (r"\|\s*crontab\s+-(?:\s|$)|crontab\s+-\s*<", "installs a crontab from piped/redirected input"),
    (r">>\s*\S*\.(?:bashrc|bash_profile|profile|zshrc|zprofile)\b", "appends to a shell startup file (persistence)"),
]

# Too dangerous to auto-execute even with sudo — always leave to a human.
BLOCKED_PATHS = (
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/ssh/sshd_config",
    "/etc/crontab",
    "/etc/cron.d/",
    "/etc/hosts",
)

# Need root but safe to auto-sudo (`sudo -n`, so it never hangs on a prompt).
SUDO_PATHS = (
    "/etc/",
    "/usr/",
    "/var/",
    "/sys/",
    "/boot/",
    "/lib/",
    "/lib64/",
    "/sbin/",
    "/bin/",
)


def danger_reason(cmd: str) -> str:
    """Return a human-readable reason if cmd is dangerous, else empty string."""
    if not cmd or cmd.startswith("#"):
        return ""
    for pattern, reason in DANGER_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            return reason
    return ""


def clean_commands(raw: str) -> list:
    """Strip LLM formatting noise and return executable command lines."""
    cmds = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        # skip parenthetical notes and explanations
        if line.startswith(("(", "#")):
            continue
        # strip leading "1." "2." "- " bullet formatting
        line = re.sub(r"^\d+\.\s*", "", line)
        line = re.sub(r"^[-*]\s*", "", line)
        # strip surrounding backticks
        line = line.strip("`").strip()
        if not line or line == "NO_FIX_AVAILABLE":
            continue

        # Fix unquoted echo content that contains shell metacharacters.
        # Example: echo neo ALL=(ALL) NOPASSWD: ... >> /etc/sudoers
        #   → echo 'neo ALL=(ALL) NOPASSWD: ...' >> /etc/sudoers
        # /bin/sh (dash) treats bare (...) in argument position as a
        # compound command — wrapping in single quotes prevents this.
        echo_m = re.match(r'^(echo\s+)(.*?)(\s*>>?\s*\S+.*)$', line, re.DOTALL)
        if echo_m:
            prefix, content, redirect = echo_m.groups()
            already_quoted = (
                (content.startswith("'") and content.endswith("'")) or
                (content.startswith('"') and content.endswith('"'))
            )
            if not already_quoted and re.search(r"[()!$`\\]", content):
                # Escape any single quotes inside content, then wrap
                content = "'" + content.replace("'", "'\\''") + "'"
                line = prefix + content + redirect

        cmds.append(line)
    return cmds


def classify_commands(cmds) -> dict:
    """Split commands into executable / blocked-before-sudo / needs-sudo.

    This is the decision a model needs to make before applying anything, so it
    is exposed as data rather than only as coloured text in a dialog.
    """
    executable, blocked, need_sudo = [], [], []
    for cmd in cmds:
        reason = danger_reason(cmd)
        hit = reason or next((f"sensitive path {p}" for p in BLOCKED_PATHS if p in cmd), "")
        if hit:
            blocked.append({"command": cmd, "reason": hit})
            continue
        entry = {"command": cmd}
        if not cmd.startswith("sudo ") and any(p in cmd for p in SUDO_PATHS):
            entry["run_as"] = "sudo -n " + cmd
            need_sudo.append(cmd)
        executable.append(entry)
    return {"executable": executable, "blocked": blocked, "needs_sudo": need_sudo}


def apply_commands(cmds, on_progress=None, timeout=30,
                   blocked_paths=None, sudo_paths=None) -> tuple:
    """Execute commands with the same guard the GUI applies. Returns
    (all_ok, results) where results is a list of per-command dicts."""
    blocked_paths = BLOCKED_PATHS if blocked_paths is None else blocked_paths
    sudo_paths    = SUDO_PATHS    if sudo_paths    is None else sudo_paths
    progress = on_progress or (lambda line: None)
    results  = []
    all_ok   = True
    for cmd in cmds:
        # Hard safety net — catches anything that slipped past the validator
        reason = danger_reason(cmd)
        if reason or any(p in cmd for p in blocked_paths):
            all_ok = False
            results.append({
                "command": cmd, "executed": False, "ok": False,
                "blocked": reason or "sensitive path", "output": "",
            })
            continue

        run_cmd = cmd
        if not cmd.startswith("sudo ") and any(p in cmd for p in sudo_paths):
            run_cmd = "sudo -n " + cmd  # -n: fail immediately if password needed

        progress(f"$ {cmd}")
        try:
            r = subprocess.run(
                run_cmd, shell=True, check=False,
                capture_output=True, text=True, timeout=timeout,
            )
            out = (r.stdout + r.stderr).strip() or "(no output)"
            ok  = r.returncode == 0
            if not ok:
                all_ok = False
            entry = {
                "command": cmd, "executed": True, "ok": ok,
                "exit_code": r.returncode, "output": out,
                "ran_as": "sudo -n" if run_cmd != cmd else "shell",
            }
            if not ok and ("password is required" in out or "a password is required" in out):
                # Suggest something a human can actually paste. The command may
                # already carry its own `sudo -n`, and blindly prefixing another
                # `sudo` produced the nonsense `sudo sudo -n tee …`; drop the
                # `-n` too, since the whole point is that a prompt is allowed.
                manual = cmd
                if manual.startswith("sudo -n "):
                    manual = manual[len("sudo -n "):]
                elif manual.startswith("sudo "):
                    manual = manual[len("sudo "):]
                entry["needs_manual_sudo"] = f"sudo {manual}"
            results.append(entry)
        except Exception as e:  # noqa: BLE001
            all_ok = False
            results.append({
                "command": cmd, "executed": True, "ok": False,
                "error": str(e), "output": "",
            })
    return all_ok, results


# ============================================================
# DNS POSTURE — is name resolution encrypted and validated?
# ============================================================
# The audit could already say a host is firewalled and that no port is open to
# the LAN, while every hostname it resolves still travelled in the clear. On a
# mobile/LTE uplink the first resolver is the carrier's, and a spoofed answer
# there is a silent redirect — no listener, no open port, nothing the Open Ports
# section can see. These two facts are what matter and both are readable
# without root from `resolvectl`:
#   DNSSEC=no/unsupported  → answers are not validated, so spoofing works
#   -DNSOverTLS            → queries are plaintext on the wire, so they are
#                            readable and rewritable in transit
DNS_DROPIN_DIR  = "/etc/systemd/resolved.conf.d"
DNS_DROPIN_PATH = f"{DNS_DROPIN_DIR}/90-secure-dns.conf"

# Two resolvers from different operators: a single upstream is both a
# correlation point and a single point of failure. The `#name` suffix is what
# makes systemd-resolved authenticate the TLS certificate; without it DoT
# still encrypts but no longer proves who answered.
DNS_DROPIN_TEMPLATE = """\
# Managed by rex (ÆGIS) {version} — generated DNS hardening.
# Query privacy belongs here rather than in resolv.conf, which resolved
# rewrites on every restart.
[Resolve]
DNS={servers}
DNSOverTLS=yes
# allow-downgrade keeps captive portals usable: on a network that blocks 853
# resolved falls back to plaintext instead of leaving the host with no DNS.
# Set DNSSEC=yes to fail closed instead.
DNSSEC=allow-downgrade
Cache=yes
"""

DNS_SECURE_SERVERS = "1.1.1.1#cloudflare-dns.com 9.9.9.9#dns.quad9.net"

# The same two operators over IPv6. `ipv4.dns` rejects a v6 literal (and vice
# versa), so the two families are set on separate nmcli properties.
DNS_SECURE_SERVERS_V6 = (
    "2606:4700:4700::1111#cloudflare-dns.com 2620:fe::fe#dns.quad9.net")

# When NetworkManager owns the link, it pushes per-link resolvers into resolved
# from DHCP, and those take precedence over a global DNS= for that link. The
# encrypted resolvers therefore have to be set on the *connection*, and this
# drop-in keeps only what nmcli has no property for: DNSSEC validation.
DNS_NM_DROPIN_TEMPLATE = """\
# Managed by rex (ÆGIS) {version} — generated DNS hardening.
# NetworkManager owns the resolvers on this host, so the encrypted upstreams
# are set on the connection itself (see nmcli) and are deliberately absent
# here: a global DNS= does not replace per-link servers, it is queried
# alongside them, which would leave the carrier resolver answering in
# plaintext while this file looked correct.
[Resolve]
# allow-downgrade keeps captive portals usable: on a network that blocks 853
# resolved falls back to plaintext instead of leaving the host with no DNS.
# Set DNSSEC=yes to fail closed instead.
DNSSEC=allow-downgrade
Cache=yes
"""


def _nm_dns_link():
    """Name of the NetworkManager connection carrying the default route.

    Returns None when nmcli is absent, when NM manages no real interface, or
    when the name cannot be quoted safely into a shell command — in which case
    the caller falls back to the global drop-in rather than emitting a command
    that could be mangled by a crafted connection name.
    """
    if IS_WIN or IS_MAC or not shutil.which("nmcli"):
        return None
    out = AuditEngine._cmd(
        ["nmcli", "-t", "-f", "NAME,DEVICE,TYPE", "connection", "show",
         "--active"], timeout=8)
    if not out or _probe_failed(out):
        return None
    # The docstring promises the default-route link, but this returned the
    # FIRST non-bridge connection nmcli listed. With a connected-but-idle
    # wired profile ahead of a live Wi-Fi link that is the wrong connection:
    # the encrypted resolvers get written to a profile that carries no
    # traffic, the real default path keeps the DHCP resolver, and the host
    # stays on plaintext DNS while the plan looked successful. Put the line
    # naming the actual default device first so the scan below finds it.
    lines = out.splitlines()
    route = AuditEngine._cmd(["ip", "route", "show", "default"], timeout=8)
    default_devs = set()
    if route and not _probe_failed(route):
        default_devs = set(re.findall(r"\bdev\s+(\S+)", route))
    if default_devs:
        preferred = [ln for ln in lines
                     if any(d in ln.split(":") for d in default_devs)]
        if preferred:
            lines = preferred + [ln for ln in lines if ln not in preferred]
    for line in lines:
        name, _, rest = line.replace("\\:", "\x00").partition(":")
        dev, _, ctype = rest.partition(":")
        name = name.replace("\x00", ":").strip()
        dev = dev.replace("\x00", ":").strip()
        ctype = ctype.strip()
        # A container bridge or a veth pair is not where the host's own
        # lookups go; picking one would send DNS policy to the wrong link.
        if not name or not dev or ctype in ("loopback", "bridge"):
            continue
        if dev == "lo" or dev.startswith(("docker", "br-", "veth", "virbr")):
            continue
        if any(ch in name for ch in '"$`\\\''):
            return None
        return name
    return None


def dns_posture() -> dict:
    """Report whether DNS is encrypted and validated. Never raises."""
    out = {"available": False, "dot": None, "dnssec": None,
           "servers": [], "resolv_mode": "", "reasons": []}

    if IS_WIN or IS_MAC:
        out["reasons"].append("systemd-resolved is Linux-only; check the OS "
                              "resolver policy instead")
        return out

    status = AuditEngine._cmd(["resolvectl", "status"], timeout=8)
    if not status or _probe_failed(status):
        out["reasons"].append(
            "resolvectl not available — systemd-resolved is absent, so the "
            "resolver in use cannot be inspected here")
        return out

    out["available"] = True
    global_dot = None
    link_dot = None
    section = "global"
    for line in status.splitlines():
        s = line.strip()
        if s == "Global":
            section = "global"
            continue
        if s.startswith("Link "):
            section = "link"
            continue
        if "DNSOverTLS" in s:
            # DoT can be enabled on the link (the NetworkManager route, where
            # nmcli sets connection.dns-over-tls) while the Global block still
            # reads -DNSOverTLS. Reading only the Global line would report a
            # host that is already encrypted as if nothing had been fixed, so
            # an encrypted link counts as encrypted.
            if "+DNSOverTLS" in s:
                if section == "global":
                    if global_dot is None:
                        global_dot = True
                else:
                    link_dot = True
            elif "-DNSOverTLS" in s:
                if section == "global" and global_dot is None:
                    global_dot = False
        m = re.search(r"DNSSEC=(\S+)", s)
        if m and out["dnssec"] is None:
            out["dnssec"] = m.group(1)
        m = re.search(r"resolv\.conf mode:\s*(\S+)", s)
        if m:
            out["resolv_mode"] = m.group(1)
        if s.startswith("DNS Servers:"):
            parts = s.split(":", 1)[1].split()
            out["servers"].extend(parts)
    current = re.search(r"Current DNS Server:\s*(\S+)", status)
    if current and current.group(1) not in out["servers"]:
        out["servers"].insert(0, current.group(1))

    seen_dot = True if link_dot else global_dot
    out["dot"] = seen_dot
    dnssec = (out["dnssec"] or "").lower()
    validated = dnssec not in ("", "no/unsupported", "no", "unsupported")
    out["validated"] = validated

    if seen_dot is False:
        out["reasons"].append("DNSOverTLS is off — queries leave in plaintext")
    if not validated:
        out["reasons"].append(
            f"DNSSEC={out['dnssec'] or 'unset'} — answers are not validated, "
            "so a spoofed reply is accepted")
    # A `#name` in the server list is what turns DoT into authenticated DoT.
    out["authenticated"] = any("#" in s for s in out["servers"])
    if seen_dot and not out["authenticated"]:
        out["reasons"].append(
            "DoT is on but no resolver carries a #tls-name, so the "
            "connection is encrypted without being authenticated")

    out["secure"] = bool(seen_dot) and validated
    return out


def _dns_posture_lines(posture: dict) -> list:
    """Human-readable summary shared by the audit section and harden notes."""
    if not posture.get("available"):
        return [f"DNS posture: not assessed — {r}" for r in posture["reasons"]]
    servers = ", ".join(posture["servers"]) or "(none reported)"
    lines = [
        f"DNS posture: {'encrypted + validated' if posture['secure'] else 'INSECURE'}",
        f"  resolvers: {servers}",
        f"  DNSOverTLS: {'on' if posture['dot'] else 'off'}"
        f"   DNSSEC: {posture.get('dnssec') or 'unset'}",
    ]
    if posture["reasons"]:
        lines.append("  " + "\n  ".join(posture["reasons"]))
        lines.append("  Fix: rex.py --harden dns")
    return lines


# ============================================================
# HARDENING — deterministic remediation for fail2ban / ClamAV / DNS
# ============================================================
# The audit sections above can only *report* that fail2ban is absent, or that
# ClamAV has no signature refresh and no scan schedule. Handing that text to an
# LLM yields a plausible `apt install` line and little else — no jail policy,
# no recurring scan, no idempotence, and a different answer every run. These
# planners are the offline, reviewed alternative: a fixed command plan per
# target that goes through the same apply_commands() guard as AI-suggested
# fixes, or exports as a shell script for a human to run under a real sudo.
#
# Two sudo spellings matter. The apply form uses `sudo -n` so an unattended run
# fails fast instead of blocking forever on a password prompt (the host we
# tested on needs one). The exported script uses plain `sudo` because a human
# is sitting in front of it.

HARDEN_TARGETS = ("fail2ban", "clamav", "dns")

HARDEN_ALIASES = {
    "fail2ban": "fail2ban", "f2b": "fail2ban", "intrusion": "fail2ban",
    "clamav": "clamav", "clam": "clamav", "antivirus": "clamav", "av": "clamav",
    "dns": "dns", "dot": "dns", "dnssec": "dns", "resolved": "dns",
    "systemd-resolved": "dns",
}

# Written to /etc/fail2ban/jail.local — deliberately not jail.conf, so package
# upgrades never clobber the policy. `bantime.increment` is the part a default
# install lacks: repeat offenders get exponentially longer bans instead of
# starting from scratch every findtime window.
FAIL2BAN_JAIL_TEMPLATE = """\
# Managed by rex (ÆGIS) {version} — generated hardening baseline.
# Local overrides live here so upgrades to jail.conf never clobber them.
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
# Escalating bans: a host banned N times is banned for factor^N, capped at 1w.
bantime.increment = true
bantime.factor    = 2
bantime.maxtime   = 1w
banaction = {banaction}
backend   = systemd
ignoreip  = 127.0.0.1/8 ::1

[sshd]
enabled  = true
mode     = aggressive
maxretry = 3
"""

CLAMAV_SCAN_SERVICE = """\
[Unit]
Description=rex (ÆGIS) weekly malware scan
Documentation=man:clamdscan(1) man:clamscan(1)
After=clamav-daemon.service
Wants=clamav-daemon.service

[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle
# clamdscan talks to the daemon (with the signature DB already resident) and is
# far faster than clamscan, which reloads the database on every invocation.
ExecStart=/bin/sh -c 'if command -v clamdscan >/dev/null 2>&1; then clamdscan --multiscan --fdpass --infected {target}; else clamscan -r -i {target}; fi'
"""

CLAMAV_SCAN_TIMER = """\
[Unit]
Description=rex (ÆGIS) weekly malware scan schedule

[Timer]
OnCalendar=Sun 03:00
Persistent=true
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
"""


def _install_cmd(packages, sudo_prefix):
    """Non-interactive package install for this platform, or None."""
    if IS_WIN:
        return None
    if IS_MAC:
        # Homebrew refuses to run as root, so no sudo prefix here.
        return f"brew install {' '.join(packages)}"
    pkgs = " ".join(packages)
    if shutil.which("apt-get"):
        return (f"{sudo_prefix} env DEBIAN_FRONTEND=noninteractive "
                f"apt-get install -y {pkgs}")
    if shutil.which("dnf"):
        return f"{sudo_prefix} dnf install -y {pkgs}"
    if shutil.which("pacman"):
        return f"{sudo_prefix} pacman -S --noconfirm {pkgs}"
    if shutil.which("zypper"):
        return f"{sudo_prefix} zypper --non-interactive install {pkgs}"
    return None


def _step(command, summary, why="", mutating=True, expect_failure=False):
    return {"command": command, "summary": summary, "why": why,
            "mutating": mutating, "expect_failure": expect_failure,
            "blocked": danger_reason(command) or ""}


def _write_file_step(path, content, sudo_prefix, summary, why=""):
    """A heredoc write. Quoted delimiter keeps the shell from expanding the
    config, which matters for jail.local's `%`-free but brace-heavy content."""
    cmd = (f"{sudo_prefix} tee {path} > /dev/null <<'REX_EOF'\n"
           f"{content}REX_EOF")
    return _step(cmd, summary, why)


def _harden_fail2ban(sudo_prefix="sudo -n") -> dict:
    """Install fail2ban and give it an SSH policy that actually bans."""
    if IS_WIN:
        return {"target": "fail2ban", "supported": False, "steps": [], "notes": [
            ("fail2ban is Unix-only. Windows equivalent: Defender Firewall plus an "
             "account lockout policy (secpol.msc → Account Lockout Policy).")]}

    # banaction picks the firewall fail2ban drives. ufw and nftables both ship
    # on modern Ubuntu; bare iptables is the last resort.
    if shutil.which("ufw"):
        banaction = "ufw"
    elif shutil.which("nft"):
        banaction = "nftables-multiport"
    else:
        banaction = "iptables-multiport"

    notes = [f"banaction = {banaction} (chosen from the firewalls present on PATH)"]
    steps, packages = [], ["fail2ban"]

    if shutil.which("apt-get") and shutil.which("systemctl"):
        # backend = systemd (set in the jail policy) reads the journal through
        # these bindings; without them fail2ban falls back with a warning.
        packages.append("python3-systemd")

    install = _install_cmd(packages, sudo_prefix)
    if install is None:
        return {"target": "fail2ban", "supported": False, "steps": [], "notes": [
            ("no supported package manager found — install fail2ban manually, then "
             "re-run `rex.py --harden fail2ban` to get the jail policy.")]}

    steps.append(_step(install, "Install fail2ban",
                       "the package ships the daemon and its default jails"))
    steps.append(_write_file_step(
        "/etc/fail2ban/jail.local",
        FAIL2BAN_JAIL_TEMPLATE.format(banaction=banaction, version=VERSION),
        sudo_prefix,
        "Write the SSH jail policy",
        "1h ban after 3 failed SSH logins in 10m, escalating for repeat offenders; "
        "localhost is never banned"))
    steps.append(_step(f"{sudo_prefix} systemctl enable --now fail2ban",
                       "Start fail2ban now and at every boot",
                       "an installed-but-inactive fail2ban blocks nothing — the "
                       "audit section reports exactly that as a warning"))
    steps.append(_step(f"{sudo_prefix} fail2ban-client status sshd",
                       "Verify the sshd jail is active", "", mutating=False))
    notes.append("After applying, re-run `rex.py --audit --sections "
                 "intrusion-prevention-fail2ban` to confirm the jail reports active.")
    return {"target": "fail2ban", "supported": True, "steps": steps,
            "notes": notes, "banaction": banaction}


def _harden_clamav(sudo_prefix="sudo -n", target: str = "/home") -> dict:
    """Install ClamAV, refresh signatures, and schedule a recurring scan."""
    if IS_WIN:
        return {"target": "clamav", "supported": False, "steps": [], "notes": [
            ("On Windows, prefer Defender (already resident) over ClamAV. If you "
             "want ClamAV anyway: winget install ClamAV, then run freshclam.")]}

    packages = ["clamav"]
    # clamav-daemon provides clamd, which clamdscan needs. Only Debian/Ubuntu
    # split it out; on other distros the single package covers it.
    if shutil.which("apt-get"):
        packages.append("clamav-daemon")

    install = _install_cmd(packages, sudo_prefix)
    if install is None:
        return {"target": "clamav", "supported": False, "steps": [], "notes": [
            ("no supported package manager found — install ClamAV manually "
             "(see the installer hint in the audit section).")]}

    if IS_MAC:
        updater = "freshclam"
    else:
        updater = f"{sudo_prefix} freshclam"

    steps = [
        _step(install, "Install ClamAV" + (" + clamd" if len(packages) > 1 else ""),
              "clamdscan (daemon-backed) is far faster than clamscan for repeat scans"),
        # freshclam refuses to update while the freshclam service holds the
        # lock, so stop it first. Non-fatal if the unit does not exist yet.
        _step(f"{sudo_prefix} systemctl stop clamav-freshclam",
              "Pause the signature-refresh service",
              "freshclam cannot take the database lock while the service holds it"),
        _step(updater, "Download the signature database",
              "a fresh install ships stale or empty definitions"),
        _write_file_step("/etc/systemd/system/rex-clamav-scan.service",
                         CLAMAV_SCAN_SERVICE.format(target=target),
                         sudo_prefix, "Define the weekly scan unit",
                         "a one-off scan finds threats once; a timer finds them weekly"),
        _write_file_step("/etc/systemd/system/rex-clamav-scan.timer",
                         CLAMAV_SCAN_TIMER, sudo_prefix,
                         "Schedule the weekly scan",
                         "Sunday 03:00 with a 30m jitter, catching up if the host "
                         "was asleep (Persistent=true)"),
        _step(f"{sudo_prefix} systemctl daemon-reload",
              "Reload systemd", "the two new unit files are not visible until this runs"),
        _step(f"{sudo_prefix} systemctl enable --now clamav-freshclam",
              "Enable daily signature updates", "stale definitions miss recent malware"),
        _step(f"{sudo_prefix} systemctl enable --now rex-clamav-scan.timer",
              "Enable the weekly scan timer",
              "enabling the timer (not the service) is what creates the schedule"),
    ]
    return {"target": "clamav", "supported": True, "steps": steps,
            "notes": [f"Scan target: {target}",
                      "Inspect results with: journalctl -u rex-clamav-scan"]}


def _harden_dns(sudo_prefix="sudo -n") -> dict:
    """Encrypt and validate DNS through a systemd-resolved drop-in.

    A drop-in under resolved.conf.d/ rather than an edit to resolved.conf, so a
    package upgrade never reverts it and a hand-written local override still
    wins by sorting after this file.
    """
    if IS_WIN:
        return {"target": "dns", "supported": False, "steps": [], "notes": [
            ("Windows DoH is per-interface and registry-driven; set it in "
             "Settings → Network → DNS encryption, or via the DoH policy in "
             "gpedit (Computer Configuration → Administrative Templates → "
             "Network → DNS Client).")]}
    if IS_MAC:
        return {"target": "dns", "supported": False, "steps": [], "notes": [
            ("macOS has no systemd-resolved. Use an encrypted resolver profile "
             "(e.g. a .mobileconfig installing Cloudflare or Quad9 over DoH), "
             "which is a per-network setting rex will not overwrite.")]}

    posture = dns_posture()
    if not posture["available"]:
        return {"target": "dns", "supported": False, "steps": [], "notes": [
            ("systemd-resolved is not present, so there is nothing to "
             "configure here. Install and enable it (systemd-resolved package), "
             "then re-run `rex.py --harden dns`.")] + posture["reasons"]}

    notes = [
        f"Current resolvers: {', '.join(posture['servers']) or '(none)'}",
        f"Current state: DNSOverTLS={'on' if posture['dot'] else 'off'}, "
        f"DNSSEC={posture.get('dnssec') or 'unset'}",
        "Upstream becomes Cloudflare + Quad9 over authenticated TLS; the "
        "carrier/ISP resolver stops being used for lookups.",
        "DNSSEC=allow-downgrade keeps captive portals working and falls back "
        "to plaintext DNS on networks that block port 853. Change it to "
        "DNSSEC=yes in the drop-in to fail closed instead.",
        "Nothing is lost by having both: a resolver that does not answer is "
        "retried at the other one.",
    ]

    nm_link = _nm_dns_link()
    steps = []
    if nm_link:
        # NetworkManager owns the resolvers: a global DNS= would be queried
        # alongside the DHCP-pushed carrier server (which wins for this link),
        # leaving traffic in plaintext while the drop-in looked correct. Set
        # the encrypted resolvers on the connection so NM hands them to
        # resolved as the per-link servers, and enable DoT per-link.
        notes.insert(0, f"NetworkManager manages '{nm_link}', so the encrypted "
                        "resolvers are set on the connection rather than "
                        "globally: per-link DNS from NM overrides a global DNS=.")
        notes.insert(1, "nmcli has no DNSSEC property, so validation still "
                        "comes from the resolved drop-in.")
        steps.extend([
            _step(f'{sudo_prefix} nmcli con mod "{nm_link}" '
                  f'ipv4.dns "{DNS_SECURE_SERVERS}"',
                  "Point IPv4 resolvers at Cloudflare + Quad9, pinned by TLS name",
                  "the #tls-name suffix is what makes resolved authenticate the "
                  "certificate; encryption alone proves nothing about who answered"),
            _step(f'{sudo_prefix} nmcli con mod "{nm_link}" '
                  f'ipv6.dns "{DNS_SECURE_SERVERS_V6}"',
                  "Point IPv6 resolvers at the same two operators",
                  "a host with a working v6 path would otherwise keep resolving "
                  "over unencrypted v6 after the v4 change"),
            _step(f'{sudo_prefix} nmcli con mod "{nm_link}" '
                  f'ipv4.ignore-auto-dns yes',
                  "Stop accepting the DHCP-supplied IPv4 resolver",
                  "otherwise the carrier resolver is pushed back in on the next "
                  "lease and answered alongside the encrypted ones"),
            _step(f'{sudo_prefix} nmcli con mod "{nm_link}" '
                  f'ipv6.ignore-auto-dns yes',
                  "Stop accepting the DHCP-supplied IPv6 resolver", ""),
            _step(f'{sudo_prefix} nmcli con mod "{nm_link}" '
                  f'connection.dns-over-tls yes',
                  "Require DNS-over-TLS on this connection",
                  "without this resolved may still talk plaintext to a server "
                  "that fails the TLS handshake"),
        ])
    else:
        notes.insert(0, "No NetworkManager-managed link found, so the resolvers "
                        "are set globally in the resolved drop-in.")

    steps.extend([
        # Creating the directory first matters on a stock Ubuntu: the
        # resolved.conf.d drop-in directory does not exist, and `tee` into a
        # missing directory fails before it can write anything.
        _step(f"{sudo_prefix} mkdir -p {DNS_DROPIN_DIR}",
              "Create the resolved drop-in directory",
              "it does not exist on a stock install, so the write would fail"),
        _write_file_step(
            DNS_DROPIN_PATH,
            (DNS_NM_DROPIN_TEMPLATE if nm_link else DNS_DROPIN_TEMPLATE).format(
                version=VERSION, servers=DNS_SECURE_SERVERS),
            sudo_prefix,
            ("Write the DNSSEC policy" if nm_link
             else "Write the encrypted-DNS policy"),
            ("nmcli cannot set DNSSEC, so validation is configured here; the "
             "resolvers themselves live on the connection"
             if nm_link else
             "DNSOverTLS=yes encrypts every lookup and pins the "
             "resolver certificate by TLS name; DNSSEC validates "
             "the answer itself")),
    ])

    if nm_link:
        steps.append(_step(f'{sudo_prefix} nmcli con up "{nm_link}"',
                           "Apply the connection profile",
                           "nmcli con mod writes the profile; the running link "
                           "keeps the old resolvers until it is brought up"))

    steps.extend([
        _step(f"{sudo_prefix} systemctl restart systemd-resolved",
              "Apply the policy",
              "resolved reads its configuration only at startup"),
        _step("resolvectl status", "Show the resolver now in force", "",
              mutating=False),
        # The two probes are the evidence. A query for a deliberately broken
        # DNSSEC name must fail once validation is real; before this change it
        # returned NOERROR, which is exactly how an unvalidated resolver looks.
        _step("resolvectl query dnssec-failed.org",
              "Verify DNSSEC validation is live (this query must FAIL)",
              "a resolver that validates cannot return an A record for a "
              "deliberately broken signature; NOERROR means nothing is checked",
              mutating=False, expect_failure=True),
        _step("resolvectl query cloudflare.com",
              "Verify normal resolution still works", "",
              mutating=False),
    ])
    return {"target": "dns", "supported": True, "steps": steps, "notes": notes,
            "posture": {k: posture.get(k) for k in
                        ("dot", "dnssec", "secure", "servers")}}


HARDEN_BUILDERS = {
    "fail2ban": _harden_fail2ban,
    "clamav":   _harden_clamav,
    "dns":      _harden_dns,
}


def resolve_harden_targets(spec: str) -> tuple:
    """'all', 'clam', 'fail2ban,clamav' → (resolved, unknown)."""
    if not spec or not spec.strip():
        return [], []
    if spec.strip().lower() in ("all", "*"):
        return list(HARDEN_TARGETS), []
    resolved, unknown = [], []
    for raw in spec.split(","):
        name = raw.strip().lower()
        if not name:
            continue
        target = HARDEN_ALIASES.get(name)
        if target is None:
            unknown.append(raw.strip())
        elif target not in resolved:
            resolved.append(target)
    return resolved, unknown


def build_harden_plan(spec: str, sudo_prefix="sudo -n", scan_target="/home") -> dict:
    """Deterministic plan for the requested targets — never touches the host."""
    resolved, unknown = resolve_harden_targets(spec)
    plans = []
    for target in resolved:
        builder = HARDEN_BUILDERS[target]
        if target == "clamav":
            plans.append(builder(sudo_prefix=sudo_prefix, target=scan_target))
        else:
            plans.append(builder(sudo_prefix=sudo_prefix))
    return {"schema": SCHEMA_HARDEN, "tool": APP_NAME, "version": VERSION,
            "platform": _OS, "requested": spec, "targets": plans,
            "unknown_targets": unknown,
            "steps": [s for p in plans for s in p["steps"]]}


def harden_script(plan: dict) -> str:
    """Render a plan as a reviewable, human-runnable shell script.

    Step generation is parametrised on the sudo prefix, so the script is built
    from a fresh plan with plain `sudo` rather than by string-rewriting `-n`
    out of the apply form.
    """
    lines = ["#!/bin/sh",
             "# Generated by rex (ÆGIS) — review before running.",
             "# Regenerate with: rex.py --harden-script",
             "# Stops at the first failing step: without this a step can be",
             "# skipped and the run still looks like it succeeded, leaving the",
             "# host half-hardened. Verify steps expected to fail are exempted.",
             "set -u",
             "set -e",
             ""]
    for t in plan["targets"]:
        if not t["supported"]:
            lines.append(f"# {t['target']}: unsupported on this platform")
            for note in t["notes"]:
                lines.append(f"#   {note}")
            lines.append("")
            continue
        lines.append(f"# ---- {t['target']} ----")
        for note in t["notes"]:
            lines.append(f"# {note}")
        lines.append("")
        for index, step in enumerate(t["steps"], 1):
            if step["why"]:
                lines.append(f"# {step['summary']}: {step['why']}")
            if step.get("expect_failure"):
                # Without this a human running the script sees a non-zero exit
                # and assumes the hardening failed, when the failure is proof
                # that it worked. Guarded so `set -e` does not abort the run.
                lines.append("# NOTE: a non-zero exit here is the PASS condition.")
                lines.append("if " + step["command"] + "; then")
                lines.append(f'    echo "rex: step {index} of {t["target"]} '
                             'unexpectedly succeeded, so it did not verify anything" >&2')
                lines.append("    exit 1")
                lines.append("fi")
                lines.append("")
                continue
            # Every mutating step is prefixed so a failure names the step that
            # broke: with `set -e` at the top, a rejected command aborts the run
            # instead of leaving the host silently half-hardened.
            if step.get("mutating", True):
                lines.append(f'echo "==> [{index}] {step["summary"]}"')
            lines.append(step["command"])
            lines.append("")
    return "\n".join(lines)


# Audit sections whose finding maps 1:1 onto a HARDEN_BUILDERS target. Network
# is deliberately absent here — its only warn condition today is an insecure
# DNS posture (see the `dns_posture()` call in AuditEngine's Network branch),
# but that is carried in free text rather than a structured field, so
# build_plan gates on the same marker string the audit itself prints instead
# of trusting status alone: a second, unrelated warn condition added to
# Network later must not silently trigger a DNS harden.
SECTION_HARDEN_TARGETS = {
    "Intrusion Prevention (fail2ban)": "fail2ban",
    VIRUS_SECTION:                     "clamav",
}
NETWORK_DNS_MARKER = "DNS posture: INSECURE"


def build_plan(report: dict, sudo_prefix="sudo -n", scan_target="/home") -> dict:
    """Map an audit report's fixable findings onto deterministic harden steps.

    Pure and read-only like build_harden_plan, which it reuses per target —
    this only decides *which* targets a given audit implies and in what
    order. A fixable finding with no deterministic builder (every section
    outside fail2ban/ClamAV/DNS) is listed in `manual_followup` instead of
    silently dropped, pointing at the per-section AI-assisted `--fix` path.
    """
    triggered: dict = {}
    manual = []
    for f in report.get("findings", []):
        if not f.get("fixable"):
            continue
        section = f.get("section")
        target = SECTION_HARDEN_TARGETS.get(section)
        if section == "Network" and NETWORK_DNS_MARKER in (f.get("output") or ""):
            target = "dns"
        if target and target in HARDEN_BUILDERS:
            triggered.setdefault(target, []).append(f["id"])
        else:
            manual.append({"id": f["id"], "section": section,
                           "severity": f.get("severity"),
                           "fix_hint": f"rex.py --fix {section!r}"})

    # Canonical HARDEN_TARGETS order, not audit-section order: the plan must
    # read the same as `--harden all`, since the CLI, the GUI card and the web
    # dashboard all render this one document (see SCHEMA_PLAN below).
    plans = []
    for target in HARDEN_TARGETS:
        if target not in triggered:
            continue
        builder = HARDEN_BUILDERS[target]
        plan = (builder(sudo_prefix=sudo_prefix, target=scan_target)
                if target == "clamav" else builder(sudo_prefix=sudo_prefix))
        plan["triggered_by"] = triggered[target]
        plans.append(plan)

    return {"schema": SCHEMA_PLAN, "tool": APP_NAME, "version": VERSION,
            "platform": _OS, "audit_timestamp": report.get("timestamp"),
            "targets": plans, "steps": [s for p in plans for s in p["steps"]],
            "manual_followup": manual,
            "nothing_to_do": not plans and not manual}


# ============================================================
# MACHINE CONTRACT
# ============================================================
# Stable identifiers so an agent can assert on them across rex versions.
SCHEMA_AUDIT        = "aegis.rex.audit/1"
SCHEMA_FIX          = "aegis.rex.fix/1"
SCHEMA_CAPABILITIES = "aegis.rex.capabilities/1"
SCHEMA_HARDEN       = "aegis.rex.harden/1"
# One document that *arranges* the fixes an audit implies. Same shape for the
# CLI, the GUI card and the web dashboard, so all three front-ends show the
# same order and the same command text.
SCHEMA_PLAN         = "aegis.rex.plan/1"

EXIT_CLEAN    = 0   # audit ran, nothing at or above the --fail-on threshold
EXIT_FINDINGS = 1   # audit ran, findings at or above the threshold
EXIT_USAGE    = 2   # bad arguments / bad input file
EXIT_PROVIDER = 3   # AI provider unreachable, unauthorized, or out of budget
EXIT_APPLY    = 4   # --apply ran and at least one command failed
EXIT_NETWORK  = 5   # --submit-report/--submit-sample: report endpoint unreachable

SEVERITY_BY_STATUS = {
    "critical": "critical",
    "error":    "high",
    "warn":     "medium",
    "ok":       "none",
    "info":     "none",
}

# Matches SecurityAuditWindow's export: these hold credentials and account data.
REDACTED_SECTIONS = ("Sudo / Privileges", "SSH Config", "Users & Groups")

# The one placeholder the report/export uses in place of a sensitive section's
# output, so an agent can detect redaction by string comparison.
REDACTED_SENSITIVE = "[REDACTED — sensitive data omitted from report]"

# The GUI enables AI Fix for exactly these (see btn_ai_fix.setEnabled).
FIXABLE_STATUSES = ("warn", "critical", "error")


def section_id(section: str) -> str:
    """Stable slug for a section name: 'SSH Config' -> 'ssh-config'."""
    return re.sub(r"[^a-z0-9]+", "-", section.lower()).strip("-")


def audit_score(results: dict) -> dict:
    """Same formula the GUI's summary panel uses, so the CLI and the window
    never disagree about whether a host passed.

    A section that was stopped midway contributes its findings (if any) but
    also marks the whole run partial. The arithmetic stays honest — nothing was
    found, so the score is genuinely 100 — but the *grade* cannot be GOOD when
    part of a section was never scanned: that is the same absence-of-evidence-
    is-not-a-pass rule the GUI's stopped branch already applies.
    """
    warnings = [(s, st) for s, (st, _out) in results.items()
                if st in FIXABLE_STATUSES]
    warn_count = sum(1 for _, st in warnings if st == "warn")
    crit_count = sum(1 for _, st in warnings if st in ("critical", "error"))
    score = max(0, 100 - warn_count * 5 - crit_count * 15)
    partial = [s for s, (_st, out) in results.items()
               if isinstance(out, str) and "[scan_status:stopped]" in out]
    if partial:
        grade = "INCOMPLETE"
    else:
        grade = "GOOD" if score >= 80 else "FAIR" if score >= 50 else "POOR"
    return {"score": score, "grade": grade,
            "warnings": warn_count, "critical": crit_count,
            "partial_sections": partial}


def build_report(results: dict, scan_path: str | None = None, include_output: bool = True,
                 redact: bool = True) -> dict:
    """Turn {section: (status, output)} into the stable audit document."""
    findings = []
    for idx, section in enumerate(SECTIONS):
        if section not in results:
            continue
        status, output = results[section]
        output = output or ""
        is_redacted = redact and section in REDACTED_SECTIONS
        finding = {
            "id":         section_id(section),
            "section":    section,
            "index":      idx,
            "status":     status,
            "severity":   SEVERITY_BY_STATUS.get(status, "unknown"),
            "fixable":    status in FIXABLE_STATUSES,
            "redacted":   is_redacted,
            # "[N/A on Windows] ..." means the check does not apply here, which
            # is different from passing — models must not read it as a pass.
            "applicable": not output.startswith("[N/A on"),
            "line_count": len(output.splitlines()),
            "output":     (REDACTED_SENSITIVE
                           if is_redacted else (output if include_output else None)),
        }
        if section == VIRUS_SECTION:
            # PLAN.md Phase 7: whether the feed signature file was fresh
            # (cache reused, no network call), refetched, or unavailable
            # (fetch failed — scored on local signatures only). Set on every
            # scan outcome, not just a threat finding, because feed_status
            # is a property of the fetch, independent of what was found.
            feed_status_match = re.search(r"\[feed_status:(\w+)\]", output)
            if feed_status_match:
                finding["feed_status"] = feed_status_match.group(1)
        if section == VIRUS_SECTION and status == "critical":
            # PLAN.md Phase 10: derived from the per-line [source] tags
            # written at the scan site, not hardcoded — findings here are one
            # dict per SECTION, not per threat line, so a report that mixes
            # a local hit with a feed-matched one (once Phase 7 exists) must
            # say "mixed" rather than silently picking one. The per-line
            # tags in `output` remain the authoritative per-line answer.
            sources_present = {
                src for src in (SIGNATURE_SOURCE_LOCAL, SIGNATURE_SOURCE_FEED,
                                SIGNATURE_SOURCE_HEURISTIC)
                if f"[{src}]" in output
            }
            if len(sources_present) == 1:
                finding["signature_source"] = next(iter(sources_present))
            elif sources_present:
                finding["signature_source"] = "mixed"
            else:
                # Untagged threat lines predate Phase 10's tagging (or came
                # from a path this phase didn't update) — reported as
                # unknown rather than assumed safe.
                finding["signature_source"] = "unknown"
        findings.append(finding)

    score = audit_score(results)
    return {
        "schema":          SCHEMA_AUDIT,
        "tool":            APP_NAME,
        "version":         VERSION,
        "platform":        _OS,
        "platform_detail": platform.platform(),
        "timestamp":       datetime.datetime.now().isoformat(),  # noqa: DTZ005
        "hostname":        socket.gethostname(),
        "scan_path":       scan_path,
        "summary": {
            "sections_expected": len(SECTIONS),
            "sections_run":      len(results),
            # These buckets are disjoint and sum to sections_run: every finding
            # is ok, info, or one of FIXABLE_STATUSES (warn/critical/error), so
            # clean + info + fixable accounts for every section that ran.
            # `info` used to have no key at all, so a reader could not tell
            # "no such section ran" from "a section ran and had nothing to
            # report" -- the text summary printed 16 clean against 19 sections
            # run and silently lost the other three. `not_applicable` is a
            # SUBSET of `clean` (an N/A check reports status "ok"), so it is
            # deliberately not part of the disjoint sum.
            "clean":             sum(1 for f in findings if f["status"] == "ok"),
            "info":              sum(1 for f in findings if f["status"] == "info"),
            "fixable":           sum(1 for f in findings if f["fixable"]),
            "not_applicable":    sum(1 for f in findings if not f["applicable"]),
            "unassessed":        sum(1 for f in findings if f["status"] == "error"),
            "partial":           len(score["partial_sections"]),
            **score,
        },
        "redacted_sections": list(REDACTED_SECTIONS) if redact else [],
        # Ids whose status is "error": the check did not complete, so their
        # absence from the clean count is not a pass. Cause is usually a
        # missing module (pip install psutil) or an unreadable file.
        "unassessed":        [f["id"] for f in findings if f["status"] == "error"],
        "findings":          findings,
    }


def _self_sha256():
    """This running file's own SHA-256 (PLAN.md Phase 8) — purely
    informational. Lets a script or agent that already has a copy diff what
    it's running against what the download page currently advertises,
    without a separate tool invocation. rex.py cannot meaningfully attest to
    its own integrity this way — a tampered copy could patch this function
    out too. The actual verification is RELEASING.md's `ssh-keygen -Y
    verify` against the signed release; this field is a convenience, not
    a proof.
    """
    try:
        with open(__file__, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None


def _rex_anonymity_contract() -> dict:
    """PLAN.md Phase 12: the anonymity block, computed from live config state
    rather than hardcoded, so it stays truthful once Phase 6 (opt-in malware
    reporting) exists. _load_config() never writes, so calling this on a
    fresh machine does not itself mint an install id."""
    iid = _load_config().get("rex_install_id")
    reporting_enabled = iid is not None
    return {
        "account_required": False,
        # PLAN.md Phase 16: a single top-level boolean can't say "required
        # for reporting, not for the audit" — account_required stays False
        # (the audit path genuinely needs no account) and this list is the
        # per-command fact instead of a second, contradictory boolean.
        "account_required_for": ["--submit-report", "--submit-sample"],
        "api_key_required": False,
        "install_id": iid,
        "telemetry": False,
        "analytics": False,
        "calls_home": [REPORT_ENDPOINT] if reporting_enabled else [],
        # PLAN.md Phase 15: the GUI's own sign-in gate, reported honestly —
        # it is shown, it is skippable, and (this phase) it blocks nothing.
        # account_required/api_key_required stay False here; Phase 16 is
        # the one place that becomes conditionally true, scoped to
        # submitting a malware report.
        "gui_sign_in_prompt": {"shown": True, "skippable": True, "blocks_audit": False},
        "malware_reporting": {
            "enabled": reporting_enabled,
            "opt_in_flag": "--submit-report",
            "sends": ["sha256", "file_size", "file_name",
                      "install_id", "client_verdict"],
            "sends_file_bytes_with": "--submit-sample",
            "endpoint": REPORT_ENDPOINT,
            "install_id_persisted_when": "only after first opt-in",
        },
        "anonymous_by_default": anonymous_mode(),
        "default_provider": DEFAULT_PROVIDER if anonymous_mode() else "ollama",
        "keyless_providers": list(KEYLESS_PROVIDERS),
        "local_providers": list(LOCAL_PROVIDERS),
        "audit_network_calls": [],
        "opt_out_env": f"{ANONYMOUS_ENV}=0",
        "force_lane_flag": "--anonymous",
        "note": "The audit path makes no outbound connection at all. --fix is "
                "the only thing the audit path can reach the network through, "
                "and only for the provider you name; `pollinations` completes "
                "it without identifying anyone. --submit-report/--submit-sample "
                "are separate, user-invoked commands, never called from "
                "--audit; see malware_reporting for what they send once you "
                "run them. Anonymous is not the same as private: only ollama "
                "keeps the finding on this machine.",
    }


def capabilities() -> dict:
    """Self-description. This is the contract an agent reads first: it can
    discover every command, schema, exit code and provider without scraping
    --help prose or reading this file's source."""
    return {
        "schema":  SCHEMA_CAPABILITIES,
        "tool":    APP_NAME,
        "version": VERSION,
        "self_sha256": _self_sha256(),
        "entrypoint": "python3 rex.py",
        "headless": True,
        "gui_available": HAS_QT,
        "requires": {
            "python":  ">=3.10",
            "modules": {"psutil": f"optional - without it {len(PSUTIL_GATED_SECTIONS)} "
                                  f"of {len(SECTIONS)} sections report status error",
                        "PyQt6": "GUI only - not needed for --audit"},
            "display": "not required for any -- command",
        },
        "commands": [
            {"flag": "--capabilities", "summary": "Print this document as JSON and exit.",
             "args": [], "exit_codes": [EXIT_CLEAN]},
            {"flag": "--list-checks", "summary": "List audit sections and their stable ids.",
             "args": ["--json"], "exit_codes": [EXIT_CLEAN]},
            {"flag": "--audit", "summary": "Run the audit and emit a report.",
             "args": ["--json", "--sections ID,ID", "--scan-path DIR", "--output FILE",
                      "--fail-on none|warn|critical", "--sequential"],
             "emits": SCHEMA_AUDIT,
             "exit_codes": [EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE]},
            {"flag": "--fix", "summary": "Ask a provider for the fix to one finding. "
                                         "Never applies anything without --apply. "
                                         "Refuses (commands [], no_finding true, "
                                         "provider null) when the section's own "
                                         "verdict is not fixable; --force prompts "
                                         "anyway.",
             "args": ["SECTION_OR_ID", "--provider", "--model", "--report FILE",
                      "--print-prompt", "--apply", "--yes", "--force", "--json"],
             "emits": SCHEMA_FIX,
             "exit_codes": [EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_PROVIDER, EXIT_APPLY]},
            {"flag": "--harden", "summary": "Deterministic install+harden plan for "
                                            "fail2ban/clamav/dns (or 'all'). Plans "
                                            "only; never executes without --apply --yes.",
             "args": ["TARGET", "--apply", "--yes", "--harden-script",
                      "--scan-target DIR", "--json"],
             "emits": SCHEMA_HARDEN,
             "targets": list(HARDEN_TARGETS),
             "exit_codes": [EXIT_CLEAN, EXIT_USAGE, EXIT_APPLY]},
            {"flag": "--harden-script", "summary": "With --harden: emit the plan as a "
                                                   "reviewable POSIX shell script for a "
                                                   "human to run under interactive sudo. "
                                                   "Never executes.",
             "args": ["--harden TARGET", "--json"],
             "emits": SCHEMA_HARDEN,
             "exit_codes": [EXIT_CLEAN, EXIT_USAGE]},
            {"flag": "--plan", "summary": "Audit (or reuse --report), then arrange every "
                                          "fixable finding that maps onto a --harden "
                                          "target into one ordered plan; findings with "
                                          "no deterministic builder are listed under "
                                          "manual_followup instead of dropped. Plans "
                                          "only; never executes without --apply --yes.",
             "args": ["--report FILE", "--apply", "--yes", "--scan-target DIR", "--json"],
             "emits": SCHEMA_PLAN,
             "targets": list(HARDEN_TARGETS),
             "exit_codes": [EXIT_CLEAN, EXIT_USAGE, EXIT_APPLY]},
            {"flag": "--suppressed-signatures", "summary": "List sha256 hashes "
                                                            "suppressed locally. Local "
                                                            "only; never reported upstream.",
             "args": ["--json"], "exit_codes": [EXIT_CLEAN]},
            {"flag": "--unsuppress", "summary": "Remove one hash from the local "
                                                "suppression list.",
             "args": ["SHA256", "--json"], "exit_codes": [EXIT_CLEAN, EXIT_USAGE]},
            {"flag": "--sign-in", "summary": "Sign in headlessly (persists "
                                             "aegis_api_key) so --submit-report/"
                                             "--submit-sample don't need one. "
                                             "'google' (default) opens a browser; "
                                             "'key' prompts for a pasted key on stdin.",
             "args": ["{google,key}", "--json"], "exit_codes": [EXIT_CLEAN, EXIT_USAGE]},
            {"flag": "--submit-report", "summary": "Hash a file and report its SHA-256 "
                                                    "to the AEGIS malware feed. No bytes "
                                                    "leave the machine. Requires signing "
                                                    "in first (--sign-in, or AEGIS_API_KEY).",
             "args": ["PATH", "--report-id", "--json"],
             "exit_codes": [EXIT_CLEAN, EXIT_USAGE, EXIT_NETWORK]},
            {"flag": "--submit-sample", "summary": "As --submit-report, plus opt-in "
                                                    "upload of the file's bytes "
                                                    f"(base64, <= {MAX_SAMPLE_BYTES // (1024 * 1024)} MB).",
             "args": ["PATH", "--report-id", "--json"],
             "exit_codes": [EXIT_CLEAN, EXIT_USAGE, EXIT_NETWORK]},
        ],
        "schemas": {"audit": SCHEMA_AUDIT, "fix": SCHEMA_FIX,
                    "harden": SCHEMA_HARDEN, "plan": SCHEMA_PLAN,
                    "capabilities": SCHEMA_CAPABILITIES},
        "exit_codes": {
            str(EXIT_CLEAN):    "success — audit ran (or nothing met an explicit --fail-on threshold)",
            str(EXIT_FINDINGS): "audit ran and findings met the explicit --fail-on threshold",
            str(EXIT_USAGE):    "bad arguments or unreadable input",
            str(EXIT_PROVIDER): "provider unreachable/unauthorized/out of budget",
            str(EXIT_APPLY):    "a fix was applied and at least one command failed",
            str(EXIT_NETWORK):  "--submit-report/--submit-sample could not reach the report endpoint",
        },
        "default_fail_on": "none",
        "status_vocabulary": {
            "ok":       "check passed",
            "warn":     "issue worth fixing",
            "critical": "active threat (ClamAV found malware)",
            "error":    "check could not complete — absence of evidence, not a pass",
            "info":     "informational",
        },
        "severity_map": SEVERITY_BY_STATUS,
        "fixable_statuses": list(FIXABLE_STATUSES),
        "checks": [{"id": section_id(s), "section": s, "index": i}
                   for i, s in enumerate(SECTIONS)],
        "providers": {
            "ollama":   {"requires": ["ollama serve"],
                         "config_keys": ["ollama_url", "ollama_model"],
                         "env": [], "default_model": OLLAMA_MODEL,
                         "api_key_required": False, "account_required": False,
                         "anonymous": True,
                         "leaves_machine": False,
                         "auto_pulls_model": True},
            "pollinations": {"requires": [],
                         "config_keys": ["pollinations_url", "pollinations_model"],
                         "env": [], "default_model": POLLINATIONS_MODEL,
                         "api_key_required": False, "account_required": False,
                         "anonymous": True,
                         "default": DEFAULT_PROVIDER == "pollinations",
                         "leaves_machine": True,
                         "anonymous_tier": True,
                         "note": "Keyless, accountless hosted lane: no API key, no "
                                 "signup, no attribution header. Anonymous, NOT "
                                 "private — the finding text leaves the machine and "
                                 "the shared tier is rate-limited (429 is retryable, "
                                 "not a configuration error). Chain-of-thought in "
                                 "`reasoning` is discarded, never returned as commands."},
            "claude":   {"requires": ["api key"],
                         "config_keys": ["claude_api_key", "claude_model"],
                         "env": ["ANTHROPIC_API_KEY"], "default_model": CLAUDE_MODEL,
                         "api_key_required": True, "account_required": True,
                         "anonymous": False,
                         "leaves_machine": True},
            "deepseek": {"requires": ["api key"],
                         "config_keys": ["deepseek_api_key", "deepseek_model", "deepseek_url"],
                         "env": ["DEEPSEEK_API_KEY"], "default_model": DEEPSEEK_MODEL,
                         "api_key_required": True, "account_required": True,
                         "anonymous": False,
                         "leaves_machine": True,
                         "note": "reasoning models bill hidden chain-of-thought against "
                                 f"max_tokens ({AI_MAX_TOKENS}); an empty reply means the "
                                 "budget went on reasoning."},
        },
        # Machine-readable anonymity contract, so an agent does not have to
        # infer it: the audit and the pollinations lane need no account, no key
        # and no install id, and nothing on the audit path calls home.
        #
        # PLAN.md Phase 12: install_id/calls_home read the config file rather
        # than hardcoding None/[] — _load_config() never writes, so a fresh
        # machine still reports install_id: None here, and only a prior,
        # user-invoked --submit-report/--submit-sample (which is what persists
        # rex_install_id) flips malware_reporting.enabled/calls_home true.
        "anonymity": _rex_anonymity_contract(),
        "config_file": CONFIG_PATH,
        "safety": {
            "applies_by_default": False,
            "apply_requires": "--apply --yes",
            "blocked_paths": list(BLOCKED_PATHS),
            "danger_patterns": [{"pattern": p, "reason": r} for p, r in DANGER_PATTERNS],
            "sensitive_sections_redacted_in_reports": list(REDACTED_SECTIONS),
        },
        "examples": [
            "rex.py --capabilities",
            "rex.py --audit --json",
            "rex.py --audit --json --sections ssh-config,firewall --fail-on critical",
            "rex.py --audit --json --output /tmp/report.json",
            "rex.py --fix ssh-config --provider deepseek --json",
            "rex.py --fix 'SSH Config' --provider deepseek --print-prompt --json",
            "rex.py --fix ssh-config --report /tmp/report.json --provider deepseek --json",
        ],
    }


# ============================================================
# CLI
# ============================================================
def _resolve_section(name: str):
    """Accept a stable id ('ssh-config') or an exact/partial section name."""
    if not name:
        return None
    slug = section_id(name)
    for s in SECTIONS:
        if section_id(s) == slug:
            return s
    lowered = name.strip().lower()
    matches = [s for s in SECTIONS if lowered in s.lower()]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValueError(f"ambiguous section {name!r} matches: {matches}")
    return None


def _build_argparser():
    import argparse
    p = argparse.ArgumentParser(
        prog="rex.py",
        description=f"{APP_NAME} v{VERSION} — security audit + AI remediation.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Run with no arguments for the GUI.\n"
               "Machine contract: rex.py --capabilities",
    )
    p.add_argument("--gui", action="store_true", help="force the GUI")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    p.add_argument("--capabilities", action="store_true",
                   help="print the machine-readable capability document and exit")
    p.add_argument("--list-checks", action="store_true",
                   help="list audit sections (ids usable with --sections/--fix)")
    p.add_argument("--audit", action="store_true", help="run a headless audit")
    p.add_argument("--json", action="store_true",
                   help="emit JSON on stdout (stable; see --capabilities)")
    p.add_argument("--sections", metavar="ID,ID",
                   help="comma-separated section ids or names (default: all)")
    p.add_argument("--scan-path", metavar="DIR",
                   help="opt in to the recursive ClamAV malware scan of DIR "
                        "(long-running; skipped unless you name a directory)")
    p.add_argument("--output", metavar="FILE", help="write the report to FILE as well")
    p.add_argument("--fail-on", choices=["none", "warn", "critical"], default="none",
                   help="exit-code threshold for CI gating (default: none — the audit "
                        "always exits 0 when it ran; pass --fail-on warn|critical to "
                        "exit 1 when findings meet the threshold)")
    p.add_argument("--sequential", action="store_true",
                   help="run checks one at a time (easier to follow in a log)")
    p.add_argument("--fix", metavar="SECTION",
                   help="ask a provider for the remediation of one finding")
    p.add_argument("--force", action="store_true",
                   help="with --fix: build the prompt even when the section's "
                        "own audit status is clean/info. Off by default: a "
                        "prompt for a non-finding yields invented remediation.")
    p.add_argument("--provider", choices=PROVIDER_IDS, help="AI provider for --fix")
    p.add_argument("--model", help="override the provider's model")
    p.add_argument("--api-key", help="override the provider's API key")
    p.add_argument("--anonymous", action="store_true",
                   help="force the keyless, accountless lane (" + DEFAULT_PROVIDER +
                        ") even if a provider key is configured; this is already "
                        "the default for a host that has none")
    p.add_argument("--ollama-url", help=f"Ollama base URL (default: {OLLAMA_URL})")
    p.add_argument("--pollinations-url",
                   help=f"keyless anonymous lane base URL (default: {POLLINATIONS_URL})")
    p.add_argument("--report", metavar="FILE",
                   help="reuse findings from a previous --audit --json report")
    p.add_argument("--print-prompt", action="store_true",
                   help="emit the exact remediation prompt instead of calling a provider")
    p.add_argument("--apply", action="store_true",
                   help="execute the suggested commands (dry-run without --yes)")
    p.add_argument("--yes", action="store_true",
                   help="confirm execution for --apply")
    p.add_argument("--harden", metavar="TARGET",
                   help="deterministic install+harden plan for " +
                        "/".join(HARDEN_TARGETS) + " (or 'all'); never runs "
                        "anything unless --apply --yes is also given")
    p.add_argument("--harden-script", action="store_true",
                   help="with --harden: emit a reviewable shell script for a "
                        "human to run under a real sudo")
    p.add_argument("--plan", action="store_true",
                   help="audit (or reuse --report), then arrange every "
                        "deterministically-fixable finding into one ordered "
                        "plan via --harden's builders; never runs anything "
                        "unless --apply --yes is also given")
    p.add_argument("--scan-target", metavar="DIR", default="/home",
                   help="directory the scheduled ClamAV timer scans "
                        "(default: /home)")
    p.add_argument("--suppressed-signatures", action="store_true",
                   help="list sha256 hashes suppressed locally (PLAN.md Phase 10) — "
                        "a feed-sourced finding you've reviewed and judged a false "
                        "positive. Local only; never reported upstream.")
    p.add_argument("--unsuppress", metavar="SHA256",
                   help="remove one hash from the local suppression list")
    p.add_argument("--sign-in", nargs="?", const="google", choices=["google", "key"],
                   metavar="{google,key}",
                   help="PLAN.md Phase 16: sign in headlessly (persists aegis_api_key "
                        "to CONFIG_PATH), so a later --submit-report/--submit-sample "
                        "doesn't need one. 'google' (the default) opens a browser for "
                        "the same round-trip the GUI's sign-in dialog uses; 'key' "
                        "prompts for a pasted AEGIS Cloud key on stdin.")
    p.add_argument("--submit-report", metavar="PATH",
                   help="hash PATH and report its SHA-256 to the AEGIS malware "
                        "feed (PLAN.md Phase 6). User-initiated only — no bytes "
                        "leave the machine.")
    p.add_argument("--submit-sample", metavar="PATH",
                   help="as --submit-report, plus opt-in upload of PATH's bytes "
                        f"(base64, <= {MAX_SAMPLE_BYTES // (1024 * 1024)} MB; "
                        "refuses over the cap rather than truncating)")
    p.add_argument("--report-id", action="store_true",
                   help="with --submit-report/--submit-sample and --json: print "
                        "the server's report_id and verdict")
    return p


def _emit(payload, as_json: bool, text: str = ""):
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif text:
        print(text)


def _provider_for(args, cfg) -> str:
    """Resolve the AI provider — anonymously, unless told otherwise.

    Order: --anonymous > --provider > saved config > the keyless lane.

    Two rules keep this "total anonymous" rather than merely "supports
    anonymous": an unconfigured host resolves to the accountless lane instead
    of ollama (which needs a model server the fresh install does not have), and
    a provider that cannot work without a credential is never selected when no
    credential exists — it falls back to the keyless lane instead of failing
    with a key error. Nothing here can make rex ask a user to identify.
    """
    if getattr(args, "anonymous", False):
        return DEFAULT_PROVIDER

    provider = args.provider or cfg.get("provider") or _load_config().get("ai_provider")
    if provider not in PROVIDER_IDS:
        provider = DEFAULT_PROVIDER if anonymous_mode() else "ollama"

    if provider in KEY_REQUIRED_PROVIDERS and not cfg.get(f"{provider}_api_key"):
        return DEFAULT_PROVIDER
    return provider


def _cli_main(argv) -> int:
    args = _build_argparser().parse_args(argv)

    # ── discovery ────────────────────────────────────────────
    if args.capabilities:
        _emit(capabilities(), True)
        return EXIT_CLEAN

    if args.list_checks:
        checks = [{"id": section_id(s), "section": s,
                   "index": i, "platform": _OS} for i, s in enumerate(SECTIONS)]
        text = "\n".join(f"{c['id']:<28} {c['section']}" for c in checks)
        _emit({"schema": SCHEMA_CAPABILITIES, "version": VERSION, "checks": checks},
              args.json, text)
        return EXIT_CLEAN

    if args.suppressed_signatures:
        sigs = sorted(_load_config().get("suppressed_signatures") or [])
        _emit({"schema": SCHEMA_CAPABILITIES, "suppressed_signatures": sigs},
              args.json, "\n".join(sigs) if sigs else "No suppressed signatures.")
        return EXIT_CLEAN

    if args.unsuppress:
        cfg = _load_config()
        sigs = cfg.get("suppressed_signatures") or []
        sha = args.unsuppress.strip().lower()
        if sha not in sigs:
            print(f"rex: {sha} is not suppressed", file=sys.stderr)
            return EXIT_USAGE
        _save_config({"suppressed_signatures": [s for s in sigs if s != sha]})
        _emit({"schema": SCHEMA_CAPABILITIES, "unsuppressed": sha}, args.json,
              f"Unsuppressed {sha}.")
        return EXIT_CLEAN

    if args.sign_in:
        try:
            if args.sign_in == "key":
                key = input("Paste your AEGIS Cloud API key: ").strip()
                data = _verify_aegis_key(key)
                _emit(data, args.json, f"Signed in. plan: {data.get('plan')}")
            else:
                result = _google_sign_in()
                _emit(result, args.json,
                      f"Signed in as {result.get('username') or 'your AEGIS account'}.")
        except (ValueError, RuntimeError, TimeoutError,
                urllib.error.URLError, OSError) as e:
            print(f"rex: sign-in failed: {e}", file=sys.stderr)
            return EXIT_USAGE
        return EXIT_CLEAN

    if args.submit_report or args.submit_sample:
        path = args.submit_report or args.submit_sample
        include_bytes = bool(args.submit_sample)
        if not os.path.isfile(path):
            print(f"rex: {path}: no such file", file=sys.stderr)
            return EXIT_USAGE
        try:
            result = submit_malware_report(path, include_bytes=include_bytes)
        except PermissionError as e:
            print(f"rex: {e}", file=sys.stderr)
            return EXIT_USAGE
        except RexSubmitTooLarge as e:
            print(f"rex: {e}", file=sys.stderr)
            return EXIT_USAGE
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            print(f"rex: could not reach {REPORT_ENDPOINT}: {e}", file=sys.stderr)
            return EXIT_NETWORK
        if args.report_id:
            _emit(result, args.json,
                  f"report_id: {result.get('report_id')}  "
                  f"verdict: {result.get('verdict')}")
        else:
            _emit(result, args.json, "Report submitted.")
        return EXIT_CLEAN

    if args.harden:
        resolved, unknown = resolve_harden_targets(args.harden)
        if unknown:
            print(f"unknown hardening target(s): {', '.join(unknown)} "
                  f"(known: {', '.join(HARDEN_TARGETS)}, all)", file=sys.stderr)
            return EXIT_USAGE
        if not resolved:
            print("--harden needs at least one target", file=sys.stderr)
            return EXIT_USAGE

        prefix = "sudo" if args.harden_script else "sudo -n"
        plan = build_harden_plan(args.harden, sudo_prefix=prefix,
                                 scan_target=args.scan_target)

        if args.harden_script:
            script = harden_script(plan)
            # Every other --harden exit path reports `applied`, so a consumer
            # asserting `applied is False` would KeyError on this one. The
            # script is never executed here — say so explicitly.
            plan["applied"] = False
            if args.json:
                plan["script"] = script
                _emit(plan, True)
            else:
                print(script)
            return EXIT_CLEAN

        unsupported = [t["target"] for t in plan["targets"] if not t["supported"]]
        blocked = [s for s in plan["steps"] if s["blocked"]]

        if args.apply:
            if not args.yes:
                plan["applied"] = False
                plan["dry_run"] = True
                _emit(plan, args.json,
                      f"Dry run — {len(plan['steps'])} step(s) planned. Re-run with "
                      f"--apply --yes to execute.")
                return EXIT_CLEAN
            if blocked:
                plan["applied"] = False
                plan["error"] = "plan contains blocked commands"
                _emit(plan, args.json,
                      "Refusing to apply — the plan contains blocked command(s).")
                return EXIT_USAGE
            ok, applied = apply_commands(
                [s["command"] for s in plan["steps"]],
                on_progress=lambda m: None if args.json else print(m, file=sys.stderr),
                timeout=600,   # apt install + a full signature download
            )
            # A verification probe may be *supposed* to fail — `resolvectl query
            # dnssec-failed.org` returning an answer is the broken state. Judge
            # those steps against their own expectation so a working host does
            # not report EXIT_APPLY after a fully successful run.
            expect = {s["command"]: s.get("expect_failure", False)
                      for s in plan["steps"]}
            for r in applied:
                if not r.get("executed") or "exit_code" not in r:
                    continue
                if not expect.get(r["command"]):
                    continue
                passed = (r["exit_code"] != 0)
                r["expectation"] = "failure expected; " + (
                    "met" if passed else "NOT met — the probe succeeded, so the "
                                         "setting is not in effect")
                r["ok"] = passed
            ok = all(r["ok"] for r in applied if r.get("executed"))
            plan["applied"] = True
            plan["apply_results"] = applied
            plan["apply_ok"] = ok
            manual = [r for r in applied if r.get("needs_manual_sudo")]
            plan["needs_manual_sudo"] = [r["needs_manual_sudo"] for r in manual]
            if manual:
                plan["apply_summary"] = (
                    "sudo needs a password on this host — nothing was changed. "
                    "Re-run `rex.py --harden "
                    f"{args.harden} --harden-script` and run that with sudo.")
            else:
                plan["apply_summary"] = ("all steps succeeded" if ok
                                         else "some steps failed")
            plan["applied"] = ok
            _emit(plan, args.json, plan["apply_summary"])
            return EXIT_CLEAN if ok else EXIT_APPLY

        plan["applied"] = False
        lines = []
        for t in plan["targets"]:
            head = f"{t['target']} — " + ("plan" if t["supported"]
                                          else "unsupported on this platform")
            lines.append(head)
            for note in t["notes"]:
                lines.append(f"  note: {note}")
            for step in t["steps"]:
                lines.append(f"  - {step['summary']}")
                lines.append(f"      $ {step['command'].splitlines()[0]}"
                             + (" …" if "\n" in step["command"] else ""))
            lines.append("")
        if unsupported:
            lines.append(f"unsupported here: {', '.join(unsupported)}")
        lines.append(f"{len(plan['steps'])} step(s). Nothing has been run. "
                     "Apply with --apply --yes, or export a script with "
                     "--harden-script.")
        _emit(plan, args.json, "\n".join(lines))
        return EXIT_CLEAN

    if not (args.audit or args.fix or args.plan):
        print("Nothing to do. Try --audit, --fix, --capabilities, or run without "
              "arguments for the GUI.", file=sys.stderr)
        return EXIT_USAGE

    # ── section selection ────────────────────────────────────
    sections = list(SECTIONS)
    if args.sections:
        sections = []
        for raw in args.sections.split(","):
            raw = raw.strip()
            if not raw:
                continue
            resolved = _resolve_section(raw)
            if resolved is None:
                print(f"unknown section: {raw!r} (see --list-checks)", file=sys.stderr)
                return EXIT_USAGE
            if resolved not in sections:
                sections.append(resolved)

    # Deliberately NOT defaulted to $HOME here: the engine reads a None scan
    # path as "no target was requested", which is what keeps the long recursive
    # ClamAV walk out of a routine audit. See AuditEngine.__init__.
    scan_path = args.scan_path

    # ── plan ─────────────────────────────────────────────────
    # Placed after section/scan_path resolution (needed for the no---report
    # live-audit branch below) but before --audit/--fix, which --plan does
    # not require and must not be forced to pass alongside it.
    if args.plan:
        if args.report:
            try:
                with open(args.report, encoding="utf-8") as f:
                    audit_doc = json.load(f)
            except (OSError, ValueError) as e:
                print(f"could not read report {args.report}: {e}", file=sys.stderr)
                return EXIT_USAGE
        else:
            engine = AuditEngine(sections, scan_path=scan_path)
            plan_results = (engine.collect(progress=None) if args.sequential
                            else engine.collect_parallel())
            audit_doc = build_report(plan_results,
                                     scan_path=scan_path or os.path.expanduser("~"))

        plan = build_plan(audit_doc, sudo_prefix="sudo -n",
                          scan_target=args.scan_target)

        if plan["nothing_to_do"]:
            plan["applied"] = False
            _emit(plan, args.json,
                  "Nothing to plan — no fixable finding maps to a "
                  "deterministic hardening target.")
            return EXIT_CLEAN

        blocked = [s for s in plan["steps"] if s["blocked"]]

        if args.apply:
            if not args.yes:
                plan["applied"] = False
                plan["dry_run"] = True
                _emit(plan, args.json,
                      f"Dry run — {len(plan['steps'])} step(s) planned across "
                      f"{len(plan['targets'])} target(s), "
                      f"{len(plan['manual_followup'])} finding(s) need --fix "
                      f"instead. Re-run with --apply --yes to execute.")
                return EXIT_CLEAN
            if blocked:
                plan["applied"] = False
                plan["error"] = "plan contains blocked commands"
                _emit(plan, args.json,
                      "Refusing to apply — the plan contains blocked command(s).")
                return EXIT_USAGE
            ok, applied = apply_commands(
                [s["command"] for s in plan["steps"]],
                on_progress=lambda m: None if args.json else print(m, file=sys.stderr),
                timeout=600,
            )
            # Same expect_failure handling as --harden --apply: a DNS probe
            # step's PASS condition is a non-zero exit, so judging every step
            # by a flat `exit_code == 0` would report EXIT_APPLY on a host that
            # fully succeeded.
            expect = {s["command"]: s.get("expect_failure", False)
                      for s in plan["steps"]}
            for r in applied:
                if not r.get("executed") or "exit_code" not in r:
                    continue
                if not expect.get(r["command"]):
                    continue
                passed = (r["exit_code"] != 0)
                r["expectation"] = "failure expected; " + (
                    "met" if passed else "NOT met — the probe succeeded, so the "
                                         "setting is not in effect")
                r["ok"] = passed
            ok = all(r["ok"] for r in applied if r.get("executed"))
            plan["apply_results"] = applied
            manual_sudo = [r for r in applied if r.get("needs_manual_sudo")]
            plan["needs_manual_sudo"] = [r["needs_manual_sudo"] for r in manual_sudo]
            if manual_sudo:
                plan["apply_summary"] = (
                    "sudo needs a password on this host — nothing was changed. "
                    "Re-run the equivalent `--harden <target> --harden-script` "
                    "for each target below and run that under a real sudo.")
            else:
                plan["apply_summary"] = ("all steps succeeded" if ok
                                         else "some steps failed")
            plan["applied"] = ok
            _emit(plan, args.json, plan["apply_summary"])
            return EXIT_CLEAN if ok else EXIT_APPLY

        plan["applied"] = False
        lines = [(f"plan: {len(plan['steps'])} step(s) across "
                  f"{len(plan['targets'])} deterministic target(s)")]
        for t in plan["targets"]:
            lines.append(f"  {t['target']} — {len(t['steps'])} step(s), "
                         f"triggered by {', '.join(t['triggered_by'])}")
        if plan["manual_followup"]:
            lines.append(f"  {len(plan['manual_followup'])} finding(s) need the "
                         f"AI-assisted path instead (no deterministic builder):")
            for m in plan["manual_followup"]:
                lines.append(f"    {m['severity']:<8} {m['id']:<28} -> {m['fix_hint']}")
        lines.append("Re-run with --apply --yes to execute the deterministic steps.")
        _emit(plan, args.json, "\n".join(lines))
        return EXIT_CLEAN

    # ── audit ────────────────────────────────────────────────
    results = None
    if args.audit:
        engine = AuditEngine(sections, scan_path=scan_path)
        try:
            if args.sequential:
                results = engine.collect(progress=None)
            else:
                results = engine.collect_parallel()
        except KeyboardInterrupt:
            # Ctrl-C during an audit used to bubble to main(), print
            # "interrupted" and exit 2 — throwing away every section that had
            # already finished. Report the partial result instead, and say
            # plainly that the sections which never ran were not assessed.
            results = getattr(engine, "partial_results", None) or {}
            ran = len(results)
            expected_n = len(sections)
            print(f"\ninterrupted — {ran}/{expected_n} sections ran",
                  file=sys.stderr)
            partial = build_report(
                results, scan_path=scan_path or os.path.expanduser("~"))
            for f in partial.get("findings", []):
                if f.get("status") == "ok":
                    continue
                label = f["severity"] if f["fixable"] else f["status"]
                print(f"  {label:<8} {f['id']:<28} {f['section']}")
            print(f"  {expected_n - ran} section(s) not run — not assessed, "
                  f"not passed", file=sys.stderr)
            return EXIT_USAGE
        report = build_report(results,
                              scan_path=scan_path or os.path.expanduser("~"))

        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2, ensure_ascii=False)
                if not IS_WIN:
                    os.chmod(args.output, 0o600)
            except OSError as e:
                print(f"could not write {args.output}: {e}", file=sys.stderr)
                return EXIT_USAGE

        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            s = report["summary"]
            print(f"{APP_NAME} v{VERSION} — {report['hostname']} ({report['platform']})")
            # Every bucket is named and they sum to sections_run, so a reader
            # can add the line up. It read "— {fixable} finding(s)" while
            # counting only warn/critical/error: an audit whose single finding
            # was informational printed "0 finding(s)" next to a JSON payload
            # carrying that finding, and the `info` sections appeared in
            # neither bucket, so three of 19 sections were simply absent from
            # the text output.
            print(f"score {s['score']} ({s['grade']}) — "
                  f"{s['fixable']} fixable, {s['info']} info, "
                  f"{s['clean']} clean, {s['not_applicable']} n/a "
                  f"({s['sections_run']} sections run)")
            # Fixable findings first — they are the ones with an action — but
            # print info as well. It used to be filtered out entirely, which is
            # how a section that ran and had something to say became invisible.
            # `--fix` refuses an info section (see FIXABLE_STATUSES above), so
            # the informational line is context, not a to-do: the severity
            # column already distinguishes them.
            for f in report["findings"]:
                if f["status"] == "ok":
                    continue
                # `info` maps to severity "none" (nothing is wrong), which
                # would print a severity column reading "none". Print the
                # status word instead so the line says what it is; fixable
                # findings keep the severity grade they have always shown.
                label = f["severity"] if f["fixable"] else f["status"]
                print(f"  {label:<8} {f['id']:<28} {f['section']}")

    # ── fix ──────────────────────────────────────────────────
    if args.fix:
        section = _resolve_section(args.fix)
        if section is None:
            print(f"unknown section: {args.fix!r} (see --list-checks)", file=sys.stderr)
            return EXIT_USAGE

        finding  = ""
        redacted = False
        if args.report:
            try:
                with open(args.report, encoding="utf-8") as f:
                    prior = json.load(f)
            except (OSError, ValueError) as e:
                print(f"could not read report {args.report}: {e}", file=sys.stderr)
                return EXIT_USAGE
            hit = next((f for f in prior.get("findings", [])
                        if f.get("id") == section_id(section)), None)
            if hit is None:
                print(f"section {section!r} not present in {args.report}",
                      file=sys.stderr)
                return EXIT_USAGE
            finding  = hit.get("output") or ""
            redacted = bool(hit.get("redacted"))
            if redacted and not args.yes:
                print(f"{section!r} is redacted in that report — re-run without "
                      f"--report to audit it live, or pass --yes to send the "
                      f"placeholder text.", file=sys.stderr)
                return EXIT_USAGE
        else:
            engine  = AuditEngine([section], scan_path=scan_path)
            _status, finding = engine.collect([section])[section]
            # A section that is clean or merely informational has nothing to
            # remediate. Asking the model anyway produced a confident list of
            # commands for a finding that did not exist — the model cannot say
            # "there is no finding", it can only answer the prompt it is given.
            # The status is the audit's own verdict, so it is the authority
            # here: refuse instead, and say which verdict was reached.
            if not args.force and _status not in FIXABLE_STATUSES:
                note = (f"{section!r} is {_status} on this host — nothing to "
                        f"remediate, so no provider was contacted. "
                        f"(--force overrides.)")
                if args.json:
                    _emit({
                        "schema": SCHEMA_FIX, "tool": APP_NAME, "version": VERSION,
                        "section": section, "section_id": section_id(section),
                        "provider": None, "model": None,
                        "redacted_finding": False, "prompt": None,
                        "status": _status, "no_finding": True,
                        "error": None, "commands": [], "blocked": [],
                        "needs_sudo": [], "applied": False,
                        "apply_results": None,
                    }, True, note)
                else:
                    print(note)
                return EXIT_CLEAN

        prompt = build_prompt(section, finding)
        cfg    = load_provider_config(
            args.provider,
            ollama_url=args.ollama_url,
            deepseek_api_key=args.api_key if args.provider == "deepseek" else None,
            claude_api_key=args.api_key if args.provider == "claude" else None,
            deepseek_model=args.model if args.provider == "deepseek" else None,
            claude_model=args.model if args.provider == "claude" else None,
            ollama_model=args.model if args.provider == "ollama" else None,
        )
        provider = _provider_for(args, cfg)
        model    = cfg.get(f"{provider}_model")

        if args.print_prompt:
            payload = {
                "schema": SCHEMA_FIX, "tool": APP_NAME, "version": VERSION,
                "section": section, "section_id": section_id(section),
                "provider": provider, "model": model,
                "redacted_finding": redacted, "prompt": prompt,
                "error": None, "commands": [], "blocked": [], "needs_sudo": [],
                # No provider was called and nothing was executed, but the key
                # is present so every fix/1 document has the same shape.
                "applied": False, "apply_results": None,
            }
            _emit(payload, args.json, prompt)
            return EXIT_CLEAN

        def _status(msg):
            if not args.json:
                print(msg, file=sys.stderr)

        def _token(tok):
            if not args.json:
                sys.stdout.write(tok)
                sys.stdout.flush()

        text, err = provider_stream(provider, prompt, cfg,
                                    on_token=_token, on_status=_status)
        if not args.json and text:
            print()

        plan = classify_commands(clean_commands(text or ""))
        payload = {
            "schema": SCHEMA_FIX, "tool": APP_NAME, "version": VERSION,
            "section": section, "section_id": section_id(section),
            "provider": provider, "model": model,
            "status": (results or {}).get(section, ("", ""))[0] if results else None,
            "redacted_finding": redacted,
            "error": err,
            "raw_response": text or "",
            "commands": [c["command"] for c in plan["executable"]],
            "blocked": plan["blocked"],
            "needs_sudo": plan["needs_sudo"],
            "applied": False,
            "apply_results": None,
        }

        if err:
            if args.json:
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                print(err, file=sys.stderr)
            return EXIT_PROVIDER

        if args.apply:
            if not args.yes:
                payload["applied"] = False
                payload["dry_run"] = True
                _emit(payload, args.json,
                      "Dry run — re-run with --apply --yes to execute.")
                return EXIT_CLEAN
            ok, applied = apply_commands(
                [c["command"] for c in plan["executable"]],
                on_progress=_status,
            )
            payload["applied"]     = True
            payload["apply_results"] = applied
            payload["apply_ok"]    = ok
            payload["apply_summary"] = ("all commands succeeded" if ok
                                        else "some commands failed or were blocked")
            _emit(payload, args.json, payload["apply_summary"])
            return EXIT_CLEAN if ok else EXIT_APPLY

        _emit(payload, args.json, "\n".join(payload["commands"])
              or "No executable commands in the model's reply.")
        return EXIT_CLEAN

    # ── exit code from the audit ─────────────────────────────
    if results is None:
        return EXIT_CLEAN
    threshold = {"none": (), "warn": ("warn", "critical", "error"),
                 "critical": ("critical",)}[args.fail_on]
    hit = any(st in threshold for st, _ in results.values())
    return EXIT_FINDINGS if hit else EXIT_CLEAN

class _ProviderWorker(QThread):
    """Qt wrapper around provider_stream(). The Qt-free function does the work;
    this only turns callbacks into signals, so the dialog and the CLI run the
    same prompt through the same parser."""

    result_ready  = pyqtSignal(str)   # final full text (or error string)
    token_ready   = pyqtSignal(str)   # each streaming token
    status_update = pyqtSignal(str)

    def __init__(self, prompt: str, provider: str, cfg: dict):
        QThread.__init__(self)
        self.prompt   = prompt
        self.provider = provider
        self.cfg      = cfg
        self._abort   = False

    def stop(self):
        self._abort = True

    def run(self):
        text, err = provider_stream(
            self.provider, self.prompt, self.cfg,
            on_token=lambda t: None if self._abort else self.token_ready.emit(t),
            on_status=self.status_update.emit,
        )
        self.result_ready.emit(err or text)


class OllamaWorker(_ProviderWorker):
    def __init__(self, prompt: str, model: str, base_url: str):
        super().__init__(prompt, "ollama",
                         {"ollama_model": model, "ollama_url": base_url})


class ClaudeWorker(_ProviderWorker):
    def __init__(self, prompt: str, model: str, api_key: str):
        super().__init__(prompt, "claude",
                         {"claude_model": model, "claude_api_key": api_key})


class DeepSeekWorker(_ProviderWorker):
    """Streams a remediation suggestion from DeepSeek's OpenAI-compatible API."""

    def __init__(self, prompt: str, model: str, api_key: str,
                 base_url: str = DEEPSEEK_URL):
        super().__init__(prompt, "deepseek",
                         {"deepseek_model": model, "deepseek_api_key": api_key,
                          "deepseek_url": base_url})


class PollinationsWorker(_ProviderWorker):
    """The accountless lane: no key, no signup, no attribution header.

    Nothing is read from the environment or the config file but the URL and
    model, so there is no credential in this worker to leak — which is the
    property that makes rex usable on a host that identifies nobody.
    """

    def __init__(self, prompt: str, model: str = POLLINATIONS_MODEL,
                 base_url: str = POLLINATIONS_URL):
        super().__init__(prompt, "pollinations",
                         {"pollinations_model": model,
                          "pollinations_url":   base_url})



class ApplyWorker(QThread):
    progress = pyqtSignal(str)
    finished = pyqtSignal(str, str)  # summary, full output

    def __init__(self, cmds, blocked_paths, sudo_paths):
        QThread.__init__(self)
        self.cmds          = cmds
        self.blocked_paths = blocked_paths
        self.sudo_paths    = sudo_paths

    def run(self):
        ok, results = apply_commands(
            self.cmds,
            on_progress=self.progress.emit,
            blocked_paths=self.blocked_paths,
            sudo_paths=self.sudo_paths,
        )
        lines = []
        for r in results:
            if r.get("blocked"):
                lines.append(f"⛔  $ {r['command']}\n"
                             f"[Blocked: {r['blocked']} — not executed]")
            elif r.get("needs_manual_sudo"):
                lines.append(f"⚠  $ {r['command']}\n"
                             f"[Needs sudo password — run manually:\n"
                             f"  {r['needs_manual_sudo']}]")
            elif r.get("error"):
                lines.append(f"✖  $ {r['command']}\nError: {r['error']}")
            else:
                mark = "✓" if r["ok"] else f"✖ (exit {r.get('exit_code')})"
                disp = (("sudo " + r["command"]) if r.get("ran_as") == "sudo -n"
                        else r["command"])
                lines.append(f"{mark}  $ {disp}\n{r['output']}")
        summary = ("✓ All commands succeeded" if ok
                   else "⚠ Some commands need manual review")
        self.finished.emit(summary, "\n\n".join(lines))


class _GoogleSignInWorker(QThread):
    """Bridges _google_sign_in()'s up-to-5-minute blocking wait onto the Qt
    main thread — same pattern _ProviderWorker uses for provider_stream()."""

    succeeded = pyqtSignal(dict)
    failed    = pyqtSignal(str)

    def __init__(self, api_base="https://aegiscloud.org"):
        QThread.__init__(self)
        self.api_base = api_base

    def run(self):
        try:
            result = _google_sign_in(api_base=self.api_base)
        except Exception as e:  # noqa: BLE001 — surfaced via the signal, not raised on this thread
            self.failed.emit(str(e))
            return
        self.succeeded.emit(result)


# ── Icon set ──────────────────────────────────────────────
# Buttons carry drawn icons, not emoji. A button label beginning with a
# pictograph is whatever glyph the OS font layer substitutes: a different picture
# per platform, tinted by the vendor's palette rather than by ours, and
# unreadable to a screen reader that announces the codepoint instead of the
# meaning. These are 16x16 stroke paths rendered through the same QSvgRenderer
# path the Google mark already uses, so every button draws from one mechanism.
_ICON_PATHS = {
    "key": '<path d="M6.6 9.4a3.1 3.1 0 1 1 .9-2.1c0 .5-.1 1-.4 1.4l5.6 5.6"/>'
           '<circle cx="5.1" cy="8.9" r="1.05"/><path d="M10.6 6.2 12.4 4.4"/>',
    "door": '<path d="M6.4 2.6H4.1a1.3 1.3 0 0 0-1.3 1.3v8.2a1.3 1.3 0 0 0 1.3 1.3h2.3"/>'
            '<path d="M9.9 5.3 12.6 8l-2.7 2.7"/><path d="M12.6 8H6.2"/>',
    "die": '<rect x="2.6" y="2.6" width="10.8" height="10.8" rx="2.2"/>'
           '<circle cx="5.9" cy="5.9" r="1"/><circle cx="10.1" cy="10.1" r="1"/>'
           '<circle cx="8" cy="8" r="1"/>',
    "spark": '<path d="M8 2.2 9.5 6 13.3 7.5 9.5 9 8 12.8 6.5 9 2.7 7.5 6.5 6z"/>',
    "wand": '<path d="M8.4 2.9 2.9 8.4a1.1 1.1 0 0 0 0 1.6l1.1 1.1a1.1 1.1 0 0 0 1.6 0l5.5-5.5"/>'
            '<path d="M11.2 1.9v2.2M13.4 3.5l-1.5 1.5M13.2 6.6h-2.2"/>',
}


def svg_icon(name, size=14, color=None):
    """One stroke icon as a QIcon, tinted to the sidebar text ramp."""
    if QSvgRenderer is None:  # PyQt unavailable — callers guard on it already
        return QIcon()
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" '
        'fill="none" stroke="' + (color or COLORS.get("text2", "#9aa0a6")) + '" '
        'stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">'
        + _ICON_PATHS[name] + '</svg>'
    ).encode()
    renderer = QSvgRenderer(QByteArray(svg))
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    return QIcon(pixmap)


# ── Rx seal ───────────────────────────────────────────────
# The brand mark: a gold Rx ligature inside a gold ring, on a black plate.
# Drawn as vector paths rather than set in a typeface so it renders the same
# on a machine that has never seen the font, and so one definition serves the
# 16px taskbar, the 30px sidebar lockup and the 256px dock without a raster
# asset per size. Gold rather than cyan on purpose: at 16px a teal ring
# dissolves into the chrome it sits on, while gold holds its edge.
_RX_SEAL_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<circle cx="32" cy="32" r="31" fill="#070708"/>'
    '<circle cx="32" cy="32" r="28.4" fill="none" '
    'stroke="#d4af37" stroke-width="3.2"/>'
    '<circle cx="32" cy="32" r="23.6" fill="none" '
    'stroke="#8a6d1f" stroke-width="1"/>'
    '<g fill="none" stroke="#d4af37" stroke-width="3.4" '
    'stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M17 43V21"/>'
    '<path d="M17 21h8.5a7 7 0 0 1 0 14H17"/>'
    '<path d="M25.5 35 34 43"/>'
    '<path d="M37 33 47 43"/>'
    '<path d="M47 33 37 43"/>'
    '</g></svg>'
)


def rx_seal_pixmap(size=64):
    """The Rx seal at `size` px, or None when Qt is unavailable.

    QPixmap construction does not raise without a live QApplication -- it
    aborts the process -- so this carries the same guard as
    _installed_font_families(). A headless test or --audit run must degrade to
    "no seal", never take the process down."""
    if QSvgRenderer is None or QPixmap is None:
        return None
    try:
        if QApplication.instance() is None:
            return None
    except Exception:
        return None
    renderer = QSvgRenderer(QByteArray(_RX_SEAL_SVG.encode()))
    if not renderer.isValid():
        return None
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter)
    painter.end()
    return pixmap


def rx_seal_icon():
    """Window/taskbar icon, rasterised from the one seal definition at every
    size a desktop actually asks for — a single 64px pixmap is downsampled by
    the window manager into a smeared ring at 16px."""
    if QSvgRenderer is None or QIcon is None:
        return QIcon()
    icon = QIcon()
    for size in (16, 22, 24, 32, 48, 64, 128, 256):
        pixmap = rx_seal_pixmap(size)
        if pixmap is not None:
            icon.addPixmap(pixmap)
    return icon


class SignInDialog(QDialog):

    """PLAN.md Phase 15 — the sign-in gate, shown once per profile from
    main() before SecurityAuditWindow exists. Layout matches
    aegiscode-plugin's onboarding card (desktop/renderer/index.html,
    style.css .onboard-*) exactly — same glyph, headline, Google pill, key
    pill, status line, skip link. Skippable, and nothing here ever blocks
    the audit (see PLAN.md Phase 16 for where sign-in becomes a hard
    requirement, scoped narrowly to submitting a malware report)."""

    # Exact path data from aegiscode-plugin/desktop/renderer/index.html:1747-1752
    # (the plugin's own Google "G" mark) — pixel-equivalent, not redrawn.
    _G_SVG = (
        b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">'
        b'<path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.9 29.3 36 24 36'
        b'c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.1 8 3l5.7-5.7C34.6 6.5 29.6 4 '
        b'24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.7-.4-3.5z"/>'
        b'<path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.6 16 19 13 24 13c3.1 0 5.8 1.1 '
        b'8 3l5.7-5.7C34.6 6.5 29.6 4 24 4 16.3 4 9.6 8.3 6.3 14.7z"/>'
        b'<path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 '
        b'36 24 36c-5.3 0-9.7-3.1-11.3-7.6l-6.5 5C9.5 39.6 16.2 44 24 44z"/>'
        b'<path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.3-2.3 4.3-4.1 5.6'
        b'l6.2 5.2C40.9 36.6 44 30.9 44 24c0-1.3-.1-2.7-.4-3.5z"/>'
        b'</svg>'
    )

    # aegiscode-plugin style.css: --google-blue. Not in rex's own COLORS dict
    # (that dict is rex's brand palette; this one color belongs to Google's,
    # not rex's, identity and is used nowhere else).
    GOOGLE_BLUE = "#4285f4"

    def __init__(self, parent=None, api_base="https://aegiscloud.org"):
        super().__init__(parent)
        self.api_base = api_base
        self.result = None  # {"api_key", "username"?, "plan"?} once signed in
        self._worker = None
        self.setWindowTitle("Welcome to rex")
        self.setFixedWidth(360)
        # aegiscode-plugin's --r-pill is CSS `999px` (relative to the
        # button's own height); QSS border-radius is a fixed px value, so
        # it is computed here from this dialog's ~40px-tall buttons instead
        # of copying the keyword literally, which would do nothing in QSS.
        pill = 20
        self.setStyleSheet(f"""
            QDialog {{ background:{COLORS['bg']}; }}
            QLabel#glyph  {{ color:{COLORS['text']}; font-size:40px; font-weight:800; }}
            QLabel#title  {{ color:{COLORS['text']}; font-size:17px; font-weight:600; }}
            QLabel#sub    {{ color:{COLORS['text2']}; font-size:12px; }}
            QLabel#status {{ color:{COLORS['text2']}; font-size:11px; min-height:14px; }}
            QPushButton {{ border-radius:{pill}px; border:1px solid {COLORS['border2']};
                           background:{COLORS['bg2']}; color:{COLORS['text']};
                           font-size:13px; font-weight:600; padding:11px 16px; }}
            QPushButton#google {{ background:{self.GOOGLE_BLUE}; border-color:{self.GOOGLE_BLUE};
                                  color:#ffffff; }}
            QPushButton#key {{ border-color:{COLORS['cyan']}; color:{COLORS['cyan']}; }}
            QPushButton#key:hover {{ background:{COLORS['cyan']}; color:#04140f; }}
            QPushButton#verify {{ background:{COLORS['cyan']}; border-color:{COLORS['cyan']};
                                 color:#04140f; }}
            QPushButton#verify:hover {{ background:{COLORS['cyan_dim']}; border-color:{COLORS['cyan_dim']};
                                        color:#04140f; }}
            QPushButton#skip {{ background:transparent; border:none; font-weight:normal;
                                color:{COLORS['text3']}; font-size:11px; padding:4px; }}
            QPushButton:disabled {{ color:{COLORS['text3']}; border-color:{COLORS['border']}; }}
            QLineEdit {{ background:{COLORS['bg3']}; color:{COLORS['text']};
                         border:1px solid {COLORS['border']}; border-radius:6px;
                         padding:8px; font-size:12px; }}
        """)

        layout = QVBoxLayout(self)
        layout.setSpacing(8)
        layout.setContentsMargins(28, 32, 28, 20)
        layout.setAlignment(Qt.AlignmentFlag.AlignHCenter)

        glyph = QLabel("Æ")
        glyph.setObjectName("glyph")
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(glyph)

        title = QLabel("Welcome to rex")
        title.setObjectName("title")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)

        sub = QLabel("Sign in to report malware findings to the AEGIS feed.")
        sub.setObjectName("sub")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub.setWordWrap(True)
        layout.addWidget(sub)
        layout.addSpacing(8)

        self.btn_google = QPushButton("  Continue with Google")
        self.btn_google.setObjectName("google")
        self.btn_google.setIcon(self._google_icon())
        layout.addWidget(self.btn_google)

        self.btn_fun = QPushButton("  Fun passphrase")
        self.btn_fun.setObjectName("key")
        self.btn_fun.setIcon(svg_icon("die"))
        layout.addWidget(self.btn_fun)

        self.btn_key = QPushButton("Continue with an AEGIS Cloud key")
        self.btn_key.setObjectName("key")
        layout.addWidget(self.btn_key)

        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText("Paste your AEGIS Cloud API key")
        self.key_input.setVisible(False)
        layout.addWidget(self.key_input)

        self.fun_input = QLineEdit()
        self.fun_input.setReadOnly(True)
        self.fun_input.setVisible(False)
        layout.addWidget(self.fun_input)

        self.btn_verify = QPushButton("Verify")
        self.btn_verify.setObjectName("verify")
        self.btn_verify.setVisible(False)
        layout.addWidget(self.btn_verify)

        self.btn_copy = QPushButton("Copy passphrase")
        self.btn_copy.setObjectName("verify")
        self.btn_copy.setVisible(False)
        layout.addWidget(self.btn_copy)

        self.status = QLabel("")
        self.status.setObjectName("status")
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.btn_skip = QPushButton("Skip for now")
        self.btn_skip.setObjectName("skip")
        layout.addWidget(self.btn_skip)

        self.btn_google.clicked.connect(self._start_google)
        self.btn_fun.clicked.connect(self._generate_fun_passphrase)
        self.btn_key.clicked.connect(self._reveal_key_field)
        self.btn_verify.clicked.connect(self._verify_key)
        self.btn_copy.clicked.connect(self._copy_passphrase)
        self.btn_skip.clicked.connect(self.reject)

    def _google_icon(self):
        renderer = QSvgRenderer(QByteArray(self._G_SVG))
        pixmap = QPixmap(18, 18)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        renderer.render(painter)
        painter.end()
        return QIcon(pixmap)

    def _set_busy(self, busy, message="", color=None):
        self.btn_google.setEnabled(not busy)
        self.btn_fun.setEnabled(not busy)
        self.btn_key.setEnabled(not busy)
        self.btn_verify.setEnabled(not busy)
        self.btn_copy.setEnabled(not busy)
        self.status.setStyleSheet(f"color:{color or COLORS['text2']};")
        self.status.setText(message)

    def _generate_fun_passphrase(self):
        """Generate a memorable 3-word passphrase like 'blue-elephant-coffee'."""
        colors = ["red", "blue", "green", "yellow", "purple", "orange", "pink", "silver"]
        animals = ["fox", "eagle", "dolphin", "panda", "tiger", "wolf", "lion", "owl"]
        things = ["coffee", "guitar", "mountain", "ocean", "forest", "sunset", "thunder", "crystal"]

        passphrase = "-".join([
            random.choice(colors),
            random.choice(animals),
            random.choice(things),
        ])
        self.fun_input.setText(passphrase)
        self.fun_input.setVisible(True)
        self.btn_copy.setVisible(True)
        self.status.setText("Remember this passphrase or copy it")
        _save_config({"aegis_api_key": passphrase})
        self.result = {"api_key": passphrase, "username": "fun-passphrase"}
        self.accept()

    def _copy_passphrase(self):
        """Copy passphrase to clipboard."""
        clipboard = QApplication.clipboard()
        clipboard.setText(self.fun_input.text())
        self.status.setText("Copied to clipboard!")
        QTimer.singleShot(1500, lambda: self.status.setText(""))

    def _reveal_key_field(self):
        self.key_input.setVisible(True)
        self.btn_verify.setVisible(True)
        self.key_input.setFocus()

    def _start_google(self):
        self._set_busy(True, "Opening your browser…")
        self._worker = _GoogleSignInWorker(self.api_base)
        self._worker.succeeded.connect(self._on_google_success)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _on_google_success(self, result):
        self.result = result
        self._set_busy(False, f"Signed in as {result.get('username') or 'your AEGIS account'}.",
                        color=COLORS["green"])
        self.accept()

    def _verify_key(self):
        key = self.key_input.text().strip()
        if not key:
            return
        self._set_busy(True, "Verifying…")
        try:
            data = _verify_aegis_key(key, api_base=self.api_base)
        except Exception as e:  # noqa: BLE001 — shown in the dialog, not raised to the caller
            self._on_failed(str(e))
            return
        self.result = {"api_key": key, "plan": data.get("plan")}
        self._set_busy(False, "Signed in.", color=COLORS["green"])
        self.accept()

    def _on_failed(self, message):
        self._set_busy(False, message, color=COLORS["red"])


class RemediationDialog(QDialog):
    def __init__(self, parent, section: str, finding: str,
                 provider: str = "ollama",
                 ollama_url: str = "http://localhost:11434",
                 ollama_model: str = "llama3.2",
                 claude_api_key: str = "",
                 claude_model: str = "claude-haiku-4-5-20251001",
                 deepseek_api_key: str = "",
                 deepseek_model: str = DEEPSEEK_MODEL,
                 deepseek_url: str = DEEPSEEK_URL,
                 pollinations_model: str = POLLINATIONS_MODEL,
                 pollinations_url: str = POLLINATIONS_URL):
        super().__init__(parent)
        self.setWindowTitle(f"AI Fix — {section}")
        self.resize(700, 520)
        self.setStyleSheet(f"""
            QDialog   {{ background:{COLORS['bg2']}; color:{COLORS['text']}; }}
            QLabel    {{ color:{COLORS['text']}; font-size:12px; }}
            QTextEdit {{ background:{COLORS['bg3']}; color:{COLORS['text']};
                         border:1px solid {COLORS['border']}; border-radius:6px;
                         font-family:{_mono_font_stack()};
                         font-size:12px; padding:8px; }}
            QPushButton {{ background:{COLORS['bg3']}; color:{COLORS['text']};
                           border:1px solid {COLORS['border']}; border-radius:14px;
                           padding:7px 18px; font-size:12px; }}
            QPushButton#apply {{ background:{COLORS['cyan']}; color:#04140f;
                                 font-weight:bold; border:none; }}
            QPushButton#apply:hover {{ background:{COLORS['cyan_dim']}; color:#04140f; }}
            QPushButton#apply:pressed {{ background:#0a4a3d; color:#04140f; }}
            QPushButton:hover  {{ border-color:{COLORS['cyan']}; color:{COLORS['cyan']};
                                 background: rgba(0, 229, 192, 8); }}
            QPushButton:pressed {{ background: rgba(0, 229, 192, 12); }}
            QPushButton:disabled {{ color:{COLORS['text3']}; border-color:{COLORS['bg3']}; }}
        """)

        self.applied_output = None
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(16, 16, 16, 16)


        layout.addWidget(QLabel(f"<b style='color:{COLORS['cyan']}'>Section:</b> {section}"))

        lbl_f = QLabel("Finding:")
        lbl_f.setStyleSheet(f"color:{COLORS['text2']};")
        layout.addWidget(lbl_f)
        finding_view = QTextEdit()
        finding_view.setReadOnly(True)
        finding_view.setPlainText(finding[:900] + ("…" if len(finding) > 900 else ""))
        finding_view.setFixedHeight(120)
        layout.addWidget(finding_view)

        provider_label = {
            "claude": "Claude", "deepseek": "DeepSeek",
            "pollinations": "Pollinations (anonymous, no key)",
        }.get(provider, "Ollama")
        lbl_fix = QLabel(f"{provider_label} suggestion  (you can edit before applying):")
        lbl_fix.setStyleSheet(f"color:{COLORS['cyan']};font-weight:bold;")
        layout.addWidget(lbl_fix)

        self.lbl_ai_status = QLabel(f"Connecting to {provider_label}…")
        self.lbl_ai_status.setStyleSheet(f"color:{COLORS['text2']};font-size:11px;")
        layout.addWidget(self.lbl_ai_status)

        self.fix_view = QTextEdit()
        self.fix_view.setPlaceholderText("Response will appear here…")
        layout.addWidget(self.fix_view)

        lbl_warn = QLabel("⚠  Always review the command before applying.")
        lbl_warn.setStyleSheet(f"color:{COLORS['orange']};font-size:11px;")
        layout.addWidget(lbl_warn)

        btn_row = QHBoxLayout()
        self.btn_apply = QPushButton("▶  Apply Fix")
        self.btn_apply.setObjectName("apply")
        self.btn_apply.setEnabled(False)
        btn_skip = QPushButton("Close")
        btn_row.addWidget(self.btn_apply)
        btn_row.addStretch()
        btn_row.addWidget(btn_skip)
        layout.addLayout(btn_row)

        self.btn_apply.clicked.connect(self._apply)
        btn_skip.clicked.connect(self.reject)

        # Start AI query in background QThread
        prompt = REMEDIATION_PROMPT.format(
            os=_OS, section=section, finding=finding[:1200]
        )
        if provider == "claude":
            self._worker = ClaudeWorker(prompt, claude_model, claude_api_key)
        elif provider == "deepseek":
            self._worker = DeepSeekWorker(prompt, deepseek_model,
                                          deepseek_api_key, deepseek_url)
        elif provider == "pollinations":
            # No credential is passed, because the lane has none: the anonymous
            # tier is requested by asking without identifying anyone.
            self._worker = PollinationsWorker(prompt, pollinations_model,
                                              pollinations_url)
        else:
            self._worker = OllamaWorker(prompt, ollama_model, ollama_url)
        self._worker.status_update.connect(self._on_status)
        self._worker.token_ready.connect(self._on_token)
        self._worker.result_ready.connect(self._on_result)
        self._worker.start()

    def _on_status(self, msg: str):
        self.lbl_ai_status.setText(msg)

    def _on_token(self, token: str):
        self.lbl_ai_status.setText("Generating…")
        cursor = self.fix_view.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        cursor.insertText(token)
        self.fix_view.setTextCursor(cursor)

    def _on_result(self, text: str):
        if text.startswith("["):
            self.lbl_ai_status.setText(text)
            self.fix_view.setPlainText(text)
            return

        if not text or text == "NO_FIX_AVAILABLE":
            self.lbl_ai_status.setText("ℹ  No automated fix available for this finding.")
            self.fix_view.setPlainText(text or "NO_FIX_AVAILABLE")
            return

        # Validate every command and annotate dangerous ones in-place
        lines     = text.splitlines()
        annotated = []
        has_danger = False
        for line in lines:
            danger = self._check_danger(line.strip())
            if danger:
                has_danger = True
                annotated.append(f"# ⛔ BLOCKED — {danger}\n# {line}")
            else:
                annotated.append(line)

        self.fix_view.setPlainText("\n".join(annotated))

        if has_danger:
            self.lbl_ai_status.setText(
                "⚠  Dangerous commands detected (blocked with # ⛔) — review before applying"
            )
            self.lbl_ai_status.setStyleSheet(f"color:{COLORS['orange']};font-size:11px;font-weight:bold;")
        else:
            self.lbl_ai_status.setText("✓  Done — review and edit before applying")
        self.btn_apply.setEnabled(True)

    # Kept as class attributes for compatibility. The definitions live at
    # module level so that `--apply` and this dialog cannot disagree about
    # what is safe to run — one classifier, two front-ends.
    _DANGER_PATTERNS = DANGER_PATTERNS
    _BLOCKED_PATHS   = BLOCKED_PATHS
    _SUDO_PATHS      = SUDO_PATHS

    @classmethod
    def _check_danger(cls, cmd: str) -> str:
        """Return a human-readable reason if cmd is dangerous, else empty string."""
        return danger_reason(cmd)

    @staticmethod
    def _clean_commands(raw: str) -> list:
        """Strip LLM formatting noise and return executable command lines."""
        return clean_commands(raw)


    def _apply(self):
        raw = self.fix_view.toPlainText().strip()
        if not raw:
            return
        cmds = self._clean_commands(raw)
        if not cmds:
            self.applied_output = "No executable commands found in suggestion."
            self.accept()
            return

        self.btn_apply.setEnabled(False)
        self.btn_apply.setText("⏳  Running…")
        self.lbl_ai_status.setText("⏳  Applying fix…")

        self._apply_worker = ApplyWorker(cmds, self._BLOCKED_PATHS, self._SUDO_PATHS)
        self._apply_worker.progress.connect(self._on_apply_progress)
        self._apply_worker.finished.connect(self._on_apply_done)
        self._apply_worker.start()

    def _on_apply_progress(self, line: str):
        self.lbl_ai_status.setText(f"⏳  {line}")

    def _on_apply_done(self, summary: str, output: str):
        self.applied_output = f"{summary}\n\n{output}"
        self.accept()


class PlanDialog(QDialog):
    """GUI front-end for build_plan() — the deterministic counterpart to
    RemediationDialog. No AI call and no streaming: the plan is already
    fully known before this dialog opens, so there is nothing to wait on
    except the human's decision to run it.
    """

    def __init__(self, parent, plan: dict):
        super().__init__(parent)
        self.plan = plan
        self.applied_output = None
        self.setWindowTitle("Fix All — deterministic plan")
        self.resize(760, 560)
        self.setStyleSheet(f"""
            QDialog   {{ background:{COLORS['bg2']}; color:{COLORS['text']}; }}
            QLabel    {{ color:{COLORS['text']}; font-size:12px; }}
            QTextEdit {{ background:{COLORS['bg3']}; color:{COLORS['text']};
                         border:1px solid {COLORS['border']}; border-radius:6px;
                         font-family:{_mono_font_stack()};
                         font-size:12px; padding:8px; }}
            QPushButton {{ background:{COLORS['bg3']}; color:{COLORS['text']};
                           border:1px solid {COLORS['border']}; border-radius:14px;
                           padding:7px 18px; font-size:12px; }}
            QPushButton#apply {{ background:{COLORS['cyan']}; color:#04140f;
                                 font-weight:bold; border:none; }}
            QPushButton#apply:hover {{ background:{COLORS['cyan_dim']}; color:#04140f; }}
            QPushButton#apply:pressed {{ background:#0a4a3d; color:#04140f; }}
            QPushButton:hover  {{ border-color:{COLORS['cyan']}; color:{COLORS['cyan']};
                                 background: rgba(0, 229, 192, 8); }}
            QPushButton:pressed {{ background: rgba(0, 229, 192, 12); }}
            QPushButton:disabled {{ color:{COLORS['text3']}; border-color:{COLORS['bg3']}; }}
        """)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(16, 16, 16, 16)

        targets = [t["target"] for t in plan["targets"]]
        lbl_head = QLabel(
            f"<b style='color:{COLORS['cyan']}'>{len(plan['steps'])} step(s)</b> "
            f"across {len(targets)} deterministic target(s): {', '.join(targets) or '—'}"
        )
        layout.addWidget(lbl_head)

        preview = QTextEdit()
        preview.setReadOnly(True)
        lines = []
        for t in plan["targets"]:
            lines.append(f"── {t['target']} (triggered by: {', '.join(t['triggered_by'])}) ──")
            for step in t["steps"]:
                lines.append(f"  $ {step['command'].splitlines()[0]}"
                             + (" …" if "\n" in step["command"] else ""))
            lines.append("")
        if plan["manual_followup"]:
            lines.append("── needs the AI-assisted path instead (no deterministic builder) ──")
            for m in plan["manual_followup"]:
                lines.append(f"  {m['severity']:<8} {m['section']}  ->  {m['fix_hint']}")
        preview.setPlainText("\n".join(lines))
        layout.addWidget(preview)

        lbl_warn = QLabel("⚠  Every command runs through the same guard --apply --yes "
                          "uses on the CLI. Review before applying.")
        lbl_warn.setStyleSheet(f"color:{COLORS['orange']};font-size:11px;")
        layout.addWidget(lbl_warn)

        self.lbl_status = QLabel("")
        self.lbl_status.setStyleSheet(f"color:{COLORS['text2']};font-size:11px;")
        layout.addWidget(self.lbl_status)

        btn_row = QHBoxLayout()
        self.btn_apply = QPushButton("▶  Apply All")
        self.btn_apply.setObjectName("apply")
        self.btn_apply.setEnabled(bool(plan["steps"]))
        btn_close = QPushButton("Close")
        btn_row.addWidget(self.btn_apply)
        btn_row.addStretch()
        btn_row.addWidget(btn_close)
        layout.addLayout(btn_row)

        self.btn_apply.clicked.connect(self._confirm_and_apply)
        btn_close.clicked.connect(self.reject)

    def _confirm_and_apply(self):
        from PyQt6.QtWidgets import QMessageBox
        n = len(self.plan["steps"])
        reply = QMessageBox.question(
            self, "Apply All",
            f"Run all {n} step(s) now? Some may need sudo and will be skipped "
            f"(not run as a different user) if a password is required.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.btn_apply.setEnabled(False)
        self.btn_apply.setText("⏳  Running…")
        self.lbl_status.setText("⏳  Applying plan…")
        cmds = [s["command"] for s in self.plan["steps"]]
        self._apply_worker = ApplyWorker(cmds, BLOCKED_PATHS, SUDO_PATHS)
        self._apply_worker.progress.connect(self._on_progress)
        self._apply_worker.finished.connect(self._on_done)
        self._apply_worker.start()

    def _on_progress(self, line: str):
        self.lbl_status.setText(f"⏳  {line}")

    def _on_done(self, summary: str, output: str):
        self.applied_output = f"{summary}\n\n{output}"
        self.accept()


# ============================================================
# HUVUD FÖNSTER
# ============================================================
class SecurityAuditWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} v{VERSION}")
        self.setWindowIcon(rx_seal_icon())
        self.resize(1200, 800)
        self.results  = {}
        self.worker   = None
        self._apply_theme()
        self._build_ui()
        self._restore_config()
        self._update_account_status()

    def _restore_config(self):
        cfg = _load_config()
        if cfg.get("ollama_url"):
            self.ollama_url.setText(cfg["ollama_url"])
        if cfg.get("ollama_model"):
            self.ollama_model.setText(cfg["ollama_model"])
        if cfg.get("claude_api_key"):
            self.claude_api_key.setText(cfg["claude_api_key"])
        if cfg.get("claude_model"):
            self.claude_model.setText(cfg["claude_model"])
        if cfg.get("deepseek_api_key"):
            self.deepseek_api_key.setText(cfg["deepseek_api_key"])
        elif os.environ.get("DEEPSEEK_API_KEY"):
            # Convenience: a key already exported in the shell just works.
            self.deepseek_api_key.setText(os.environ["DEEPSEEK_API_KEY"])
        if cfg.get("deepseek_model"):
            self.deepseek_model.setText(cfg["deepseek_model"])
        if cfg.get("ai_provider") in PROVIDER_IDS:
            self.provider_combo.setCurrentIndex(PROVIDER_IDS.index(cfg["ai_provider"]))

    def _apply_theme(self):
        self.setStyleSheet(f"""
            QMainWindow, QWidget {{
                background-color: {COLORS['bg']};
                color: {COLORS['text']};
                font-family: {_ui_font_stack()};
                font-size: 12px;
            }}
            QScrollBar:vertical {{
                background: {COLORS['bg2']};
                width: 6px;
                border: none;
            }}
            QScrollBar::handle:vertical {{
                background: {COLORS['border']};
                min-height: 20px;
                border-radius: 3px;
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
            QListWidget {{
                background: {COLORS['bg2']};
                border: 1px solid {COLORS['border']};
                border-radius: 8px;
                outline: none;
            }}
            QListWidget::item {{
                padding: 6px 10px;
                border-bottom: 1px solid {COLORS['bg3']};
                border-left: 2px solid transparent;
            }}
            QListWidget::item:selected {{
                background: rgba(0, 229, 192, 36);
                border-left: 2px solid {COLORS['cyan']};
                color: {COLORS['cyan']};
            }}
            QListWidget::item:hover {{
                background: {COLORS['bg3']};
            }}
            QPushButton {{
                background: {COLORS['bg3']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border']};
                /* Pill radius = half this button's own ~24px fixed height
                   (6px padding x2 + ~12px line-height), same math as
                   SignInDialog's pill (PLAN.md Phase 15/18). */
                border-radius: 12px;
                padding: 6px 14px;
                font-size: 11px;
            }}
            QPushButton:hover {{
                border-color: {COLORS['cyan']};
                color: {COLORS['cyan']};
                background: rgba(0, 229, 192, 8);
            }}
            QPushButton:pressed {{
                background: rgba(0, 229, 192, 12);
            }}
            QPushButton:disabled {{
                color: {COLORS['text3']};
                border-color: {COLORS['bg3']};
            }}
            QPushButton#btn_run {{
                background: {COLORS['cyan']};
                color: #04140f;
                font-weight: bold;
                border: none;
            }}
            QPushButton#btn_run:hover {{
                background: {COLORS['cyan_dim']};
                color: #04140f;
            }}
            QPushButton#btn_run:pressed {{
                background: #0a4a3d;
            }}
            QTextEdit {{
                background: {COLORS['bg2']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border']};
                border-radius: 8px;
                padding: 10px;
                font-family: {_mono_font_stack()};
                font-size: 13px;
                line-height: 1.5;
            }}
            QProgressBar {{
                background: {COLORS['bg3']};
                border: 1px solid {COLORS['border']};
                border-radius: 3px;
                height: 6px;
                text-align: center;
            }}
            QProgressBar::chunk {{
                background: {COLORS['cyan']};
                border-radius: 3px;
            }}
            QLabel#title {{
                color: {COLORS['cyan']};
                font-family: {_display_font_stack()};
                font-size: 16px;
                font-weight: bold;
                letter-spacing: 2px;
            }}
            QLabel#subtitle {{
                color: {COLORS['text3']};
                font-size: 10px;
            }}
            QFrame#sidebar {{
                background: {COLORS['bg2']};
                border-right: 1px solid {COLORS['border']};
            }}
        """)

    def _build_ui(self):
        central = LatticeWidget()
        central.setAutoFillBackground(True)
        pal = central.palette()
        pal.setColor(QPalette.ColorRole.Window, QColor(COLORS["bg"]))
        central.setPalette(pal)
        self.setCentralWidget(central)

        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── SIDEBAR ──────────────────────────────────────────
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(12, 16, 12, 12)
        sb.setSpacing(8)

        # Sidebar lockup: seal + wordmark on one baseline. The seal is a pixmap
        # sized to the cap height rather than an image in the stylesheet, so it
        # cannot be scaled off its aspect ratio by a DPI change.
        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(0, 0, 0, 0)
        brand_row.setSpacing(8)
        seal = rx_seal_pixmap(30)
        if seal is not None:
            lbl_seal = QLabel()
            lbl_seal.setObjectName("seal")
            lbl_seal.setPixmap(seal)
            lbl_seal.setFixedSize(30, 30)
            brand_row.addWidget(lbl_seal)
        lbl_title = QLabel("ÆGIS")
        lbl_title.setObjectName("title")
        brand_row.addWidget(lbl_title)
        brand_row.addStretch()
        sb.addLayout(brand_row)

        lbl_sub = QLabel(f"Security Audit  v{VERSION}  [{_OS}]")
        lbl_sub.setObjectName("subtitle")
        sb.addWidget(lbl_sub)

        sb.addSpacing(12)

        self.section_list = QListWidget()
        for s in SECTIONS:
            item = QListWidgetItem(f"  {s}")
            item.setForeground(QColor(COLORS["text2"]))
            self.section_list.addItem(item)
        self.section_list.currentRowChanged.connect(self._on_section_select)
        sb.addWidget(self.section_list)

        sb.addSpacing(8)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, len(AUDIT_SECTIONS))
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        sb.addWidget(self.progress_bar)

        self.lbl_status = QLabel("Ready")
        self.lbl_status.setStyleSheet(f"color: {COLORS['text3']}; font-size: 10px;")
        sb.addWidget(self.lbl_status)

        sb.addSpacing(8)

        btn_run = QPushButton("▶  Run Audit")
        btn_run.setObjectName("btn_run")
        btn_run.clicked.connect(self._run_audit)
        sb.addWidget(btn_run)
        self.btn_run = btn_run

        btn_export = QPushButton("↓  Export JSON")
        btn_export.clicked.connect(self._export)
        btn_export.setEnabled(False)
        sb.addWidget(btn_export)
        self.btn_export = btn_export

        btn_stop = QPushButton("■  Stop")
        btn_stop.clicked.connect(self._stop_audit)
        btn_stop.setEnabled(False)
        sb.addWidget(btn_stop)
        self.btn_stop = btn_stop

        sb.addSpacing(8)

        # ── AI Provider settings ──────────────────────────────
        from PyQt6.QtWidgets import QComboBox

        lbl_ai = QLabel("AI Provider")
        lbl_ai.setStyleSheet(f"color:{COLORS['text3']};font-size:10px;letter-spacing:1px;")
        sb.addWidget(lbl_ai)

        self.provider_combo = QComboBox()
        self.provider_combo.addItems(["Ollama", "Claude", "DeepSeek", "Pollinations (no key)"])
        self.provider_combo.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text2']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:3px 6px;font-size:10px;"
        )
        sb.addWidget(self.provider_combo)

        # Ollama fields
        self._ollama_widget = QWidget()
        ollama_layout = QVBoxLayout(self._ollama_widget)
        ollama_layout.setContentsMargins(0, 0, 0, 0)
        ollama_layout.setSpacing(4)

        self.ollama_url = QLineEdit("http://localhost:11434")
        self.ollama_url.setPlaceholderText("Ollama URL")
        self.ollama_url.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text2']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:3px 6px;font-size:10px;"
        )
        ollama_layout.addWidget(self.ollama_url)

        self.ollama_model = QLineEdit("llama3.2")
        self.ollama_model.setPlaceholderText("model name")
        self.ollama_model.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text2']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:3px 6px;font-size:10px;"
        )
        ollama_layout.addWidget(self.ollama_model)
        sb.addWidget(self._ollama_widget)

        # Claude fields
        self._claude_widget = QWidget()
        claude_layout = QVBoxLayout(self._claude_widget)
        claude_layout.setContentsMargins(0, 0, 0, 0)
        claude_layout.setSpacing(4)

        self.claude_api_key = QLineEdit()
        self.claude_api_key.setPlaceholderText("sk-ant-… API key")
        self.claude_api_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.claude_api_key.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text2']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:3px 6px;font-size:10px;"
        )
        claude_layout.addWidget(self.claude_api_key)

        self.claude_model = QLineEdit("claude-haiku-4-5-20251001")
        self.claude_model.setPlaceholderText("Claude model")
        self.claude_model.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text2']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:3px 6px;font-size:10px;"
        )
        claude_layout.addWidget(self.claude_model)
        self._claude_widget.setVisible(False)
        sb.addWidget(self._claude_widget)

        # DeepSeek fields
        self._deepseek_widget = QWidget()
        deepseek_layout = QVBoxLayout(self._deepseek_widget)
        deepseek_layout.setContentsMargins(0, 0, 0, 0)
        deepseek_layout.setSpacing(4)

        self.deepseek_api_key = QLineEdit()
        self.deepseek_api_key.setPlaceholderText("sk-… DeepSeek API key")
        self.deepseek_api_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.deepseek_api_key.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text2']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:3px 6px;font-size:10px;"
        )
        deepseek_layout.addWidget(self.deepseek_api_key)

        self.deepseek_model = QLineEdit(DEEPSEEK_MODEL)
        self.deepseek_model.setPlaceholderText("DeepSeek model")
        self.deepseek_model.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text2']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:3px 6px;font-size:10px;"
        )
        deepseek_layout.addWidget(self.deepseek_model)

        lbl_ds_hint = QLabel("falls back to $DEEPSEEK_API_KEY")
        lbl_ds_hint.setStyleSheet(f"color:{COLORS['text3']};font-size:9px;")
        deepseek_layout.addWidget(lbl_ds_hint)

        self._deepseek_widget.setVisible(False)
        sb.addWidget(self._deepseek_widget)

        self.provider_combo.currentIndexChanged.connect(self._on_provider_change)

        btn_ai_fix = QPushButton("  AI Fix")
        btn_ai_fix.setIcon(svg_icon("wand"))
        btn_ai_fix.clicked.connect(self._ai_fix_current)
        btn_ai_fix.setEnabled(False)
        btn_ai_fix.setToolTip("Ask AI to suggest a fix for the selected section")
        sb.addWidget(btn_ai_fix)
        self.btn_ai_fix = btn_ai_fix

        btn_fix_all = QPushButton("  Fix All")
        btn_fix_all.setIcon(svg_icon("spark"))
        btn_fix_all.clicked.connect(self._fix_all)
        btn_fix_all.setEnabled(False)
        btn_fix_all.setToolTip("Arrange every fixable finding into one deterministic "
                               "plan (fail2ban/ClamAV/DNS) — same engine as --plan")
        sb.addWidget(btn_fix_all)
        self.btn_fix_all = btn_fix_all

        sb.addSpacing(12)

        # ── ACCOUNT ──────────────────────────────────────────
        lbl_account = QLabel("Account")
        lbl_account.setStyleSheet(f"color:{COLORS['text3']};font-size:10px;letter-spacing:1px;")
        sb.addWidget(lbl_account)

        self.lbl_account_status = QLabel("Not signed in")
        self.lbl_account_status.setStyleSheet(f"color:{COLORS['text3']};font-size:10px;")
        self.lbl_account_status.setWordWrap(True)
        sb.addWidget(self.lbl_account_status)

        btn_sign_in = QPushButton("  Sign In")
        btn_sign_in.setIcon(svg_icon("key"))
        btn_sign_in.clicked.connect(self._open_sign_in)
        sb.addWidget(btn_sign_in)
        self.btn_sign_in = btn_sign_in

        btn_sign_out = QPushButton("  Sign Out")
        btn_sign_out.setIcon(svg_icon("door"))
        btn_sign_out.clicked.connect(self._sign_out)
        btn_sign_out.setEnabled(False)
        sb.addWidget(btn_sign_out)
        self.btn_sign_out = btn_sign_out

        sb.addStretch()
        root.addWidget(sidebar)

        # ── MAIN AREA ─────────────────────────────────────────
        main_area = QWidget()
        main_layout = QVBoxLayout(main_area)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(8)

        self.lbl_section = QLabel("Select a section →")
        self.lbl_section.setStyleSheet(
            f"color: {COLORS['cyan']}; font-family: {_display_font_stack()}; "
            f"font-size: 14px; font-weight: bold;"
        )
        main_layout.addWidget(self.lbl_section)

        self.lbl_section_status = QLabel("")
        self.lbl_section_status.setStyleSheet(f"color: {COLORS['text3']}; font-size: 10px;")
        main_layout.addWidget(self.lbl_section_status)

        # ── Virus scan toolbar (only visible for Virus Scan) ──

        self.scan_toolbar = QWidget()
        scan_tb_layout = QHBoxLayout(self.scan_toolbar)
        scan_tb_layout.setContentsMargins(0, 0, 0, 4)
        scan_tb_layout.setSpacing(6)

        lbl_path = QLabel("Path:")
        lbl_path.setStyleSheet(f"color:{COLORS['text2']};font-size:12px;")
        scan_tb_layout.addWidget(lbl_path)

        self.scan_path_input = QLineEdit(os.path.expanduser("~"))
        self.scan_path_input.setStyleSheet(
            f"background:{COLORS['bg3']};color:{COLORS['text']};border:1px solid {COLORS['border']};"
            f"border-radius:6px;padding:5px 8px;font-size:12px;"
        )
        scan_tb_layout.addWidget(self.scan_path_input, stretch=1)

        btn_browse = QPushButton("Browse…")
        btn_browse.setFixedWidth(80)
        btn_browse.clicked.connect(self._browse_scan_path)
        scan_tb_layout.addWidget(btn_browse)

        self.btn_run_scan = QPushButton("▶  Run Virus Scan")
        self.btn_run_scan.setObjectName("btn_run")
        self.btn_run_scan.setFixedWidth(150)
        self.btn_run_scan.clicked.connect(self._run_virus_scan)
        scan_tb_layout.addWidget(self.btn_run_scan)

        self.scan_meter = ScanMeterWidget()
        # Progress can arrive before the first explicit run (a restored
        # session, or a scan started from the CLI bridge). _run_audit and
        # _run_virus_scan reset this list, but neither has run yet at
        # construction time, and _on_scan_progress appends unconditionally.
        self._scan_log = []
        self.scan_meter.hide()
        scan_tb_layout.addWidget(self.scan_meter, stretch=1)

        self.btn_stop_scan = QPushButton("■  Stop")
        self.btn_stop_scan.setFixedWidth(70)
        self.btn_stop_scan.setEnabled(False)
        self.btn_stop_scan.clicked.connect(self._stop_virus_scan)
        scan_tb_layout.addWidget(self.btn_stop_scan)

        self.scan_toolbar.setVisible(False)
        main_layout.addWidget(self.scan_toolbar)

        self.output_view = QTextEdit()
        self.output_view.setReadOnly(True)
        self.output_view.setPlaceholderText("Run audit to populate results...")
        main_layout.addWidget(self.output_view)

        root.addWidget(main_area)

        self.section_list.setCurrentRow(0)

    def _on_provider_change(self, index: int):
        self._ollama_widget.setVisible(index == 0)
        self._claude_widget.setVisible(index == 1)
        self._deepseek_widget.setVisible(index == 2)
        _save_config({"ai_provider": PROVIDER_IDS[index]})

    def _browse_scan_path(self):
        path = QFileDialog.getExistingDirectory(self, "Select scan directory",
                                                self.scan_path_input.text())
        if path:
            self.scan_path_input.setText(path)

    def _on_section_select(self, row):
        if row < 0:
            return
        section = SECTIONS[row]
        self.lbl_section.setText(section)
        is_virus = section == VIRUS_SECTION
        self.scan_toolbar.setVisible(is_virus)
        if section in self.results:
            status, output = self.results[section]
            self._show_output(status, output)
            self.btn_ai_fix.setEnabled(status in ("warn", "critical", "error"))
        else:
            self.output_view.clear()
            if is_virus:
                self.lbl_section_status.setText("Choose a path and click Run Virus Scan")
            else:
                self.lbl_section_status.setText("Not yet scanned")
            self.btn_ai_fix.setEnabled(False)

    def _show_output(self, status, output):
        colors = {
            "ok":       COLORS["green"],
            "warn":     COLORS["orange"],
            "critical": COLORS["red"],
            "error":    COLORS["red"],
            # Neutral, not green: "info" means nothing was assessed (readiness
            # notes and stopped runs), so it must not borrow the pass colour.
            "info":     COLORS["text2"],
        }
        labels = {
            "ok":       "✓ OK",
            "warn":     "⚠  WARNING",
            "critical": "✖ CRITICAL",
            "error":    "✖ ERROR",
            "info":     "ℹ  INFO",
        }
        c = colors.get(status, COLORS["text2"])
        label = labels.get(status, status.upper())
        self.lbl_section_status.setText(label)
        self.lbl_section_status.setStyleSheet(f"color:{c};font-size:11px;font-weight:bold;")
        escaped = output.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        html_lines = []
        for line in escaped.splitlines():
            if line.startswith("⚠") or "WARNING" in line or "FOUND" in line:
                html_lines.append(f'<span style="color:{COLORS["orange"]}">{line}</span>')
            elif line.startswith("✖") or "ERROR" in line or "CRITICAL" in line:
                html_lines.append(f'<span style="color:{COLORS["red"]}">{line}</span>')
            elif line.startswith("✓") or "OK" in line or "Clean" in line:
                html_lines.append(f'<span style="color:{COLORS["green"]}">{line}</span>')
            else:
                html_lines.append(f'<span style="color:{COLORS["text"]}">{line}</span>')
        html = (
            f'<div style="font-family:{_mono_font_stack()};'
            f'font-size:13px;line-height:1.7;background:{COLORS["bg2"]};'
            f'color:{COLORS["text"]};padding:4px">'
            + "<br>".join(html_lines)
            + "</div>"
        )
        self.output_view.setHtml(html)

    def _run_audit(self):
        self.results = {}
        self._scan_log = []
        self.progress_bar.setRange(0, len(AUDIT_SECTIONS))
        self.progress_bar.setValue(0)
        self._sections_done = 0
        for i, s in enumerate(SECTIONS):
            item = self.section_list.item(i)
            item.setText(f"  {s}")
            item.setForeground(QColor(COLORS["text3"]))
            item.setBackground(QColor(COLORS["bg2"]))
        self.btn_run.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.btn_export.setEnabled(False)
        self.btn_ai_fix.setEnabled(False)
        self.btn_fix_all.setEnabled(False)
        self.lbl_status.setText("Running...")
        self.worker = AuditWorker(AUDIT_SECTIONS)
        self.worker.section_done.connect(self._on_section_done)
        self.worker.all_done.connect(self._on_all_done)
        self.worker.start()

    def _run_virus_scan(self):
        scan_path = self.scan_path_input.text().strip() or os.path.expanduser("~")
        self._scan_log = []
        self.output_view.clear()
        self.lbl_section_status.setText("Scanning…")
        self.lbl_section_status.setStyleSheet(f"color:{COLORS['cyan']};font-size:10px;")
        self.btn_run_scan.setEnabled(False)
        self.btn_stop_scan.setEnabled(True)
        self.scan_meter.start()
        self.scan_worker = AuditWorker([VIRUS_SECTION], scan_path=scan_path)
        self.scan_worker.section_done.connect(self._on_virus_scan_done)
        self.scan_worker.scan_progress.connect(self._on_scan_progress)
        self.scan_worker.start()

    def _stop_virus_scan(self):
        if hasattr(self, "scan_worker"):
            self.scan_worker.stop()
        # The worker now terminates the subprocess, so the button can settle
        # immediately instead of waiting for clamscan to honour the signal.
        self.btn_run_scan.setEnabled(True)
        self.btn_stop_scan.setEnabled(False)
        self.lbl_section_status.setText("Stopping…")
        self.scan_meter.finish()

    def _on_virus_scan_done(self, section, status, output):
        self.results[section] = (status, output)
        self.scan_meter.finish()
        self.btn_run_scan.setEnabled(True)
        self.btn_stop_scan.setEnabled(False)
        # A stopped scan may come back "critical" (threats already found) or
        # "info" (nothing found yet), and the critical case opens with the
        # threat banner rather than the word "Stopped" — so key on the
        # machine marker (with the legacy prefix kept for older output).
        if ("[scan_status:stopped]" in output
                or output.startswith(("Stopped —", "Cancelled —"))):
            self.lbl_section_status.setText("Stopped")
        self._show_output(status, output)
        self.btn_ai_fix.setEnabled(status in ("warn", "critical", "error"))

    def _stop_audit(self):
        if self.worker:
            self.worker.stop()
        self.btn_stop.setEnabled(False)
        # Not a verdict: the sections still running have not produced anything,
        # and _on_all_done will render the partial result a moment from now.
        self.lbl_status.setText("Stopping…")

    def _on_section_done(self, section, status, output):
        self.results[section] = (status, output)
        self._sections_done += 1
        self.progress_bar.setValue(self._sections_done)
        idx = SECTIONS.index(section)
        item = self.section_list.item(idx)

        fg_map = {
            "ok":       COLORS["green"],
            "warn":     COLORS["orange"],
            "critical": COLORS["red"],
            "error":    COLORS["red"],
        }
        bg_map = {
            "ok":       "#0a1a0a",
            "warn":     "#1f1200",
            "critical": "#1f0000",
            "error":    "#1f0000",
        }
        prefix_map = {
            "ok":       "✓ ",
            "warn":     "⚠ ",
            "critical": "✖ ",
            "error":    "✖ ",
        }
        prefix = prefix_map.get(status, "  ")
        item.setText(f"{prefix}{section}")
        item.setForeground(QColor(fg_map.get(status, COLORS["text"])))
        item.setBackground(QColor(bg_map.get(status, COLORS["bg2"])))

        if self.section_list.currentRow() == idx:
            self.lbl_section.setText(section)
            self._show_output(status, output)
        self.lbl_status.setText(f"{self._sections_done}/{len(AUDIT_SECTIONS)} done")

    def _on_scan_progress(self, label, count):
        self.lbl_status.setText(label)
        # count == 0 is the pre-scan "Loading signature database" message; the
        # meter stays indeterminate there because there is genuinely nothing
        # to measure yet.
        if count > 0:
            self.scan_meter.set_progress(count)
        self._scan_log.append(label)
        idx = SECTIONS.index(VIRUS_SECTION)
        if self.section_list.currentRow() == idx:
            # Trim to last 300 lines smoothly
            if len(self._scan_log) > 300:
                self._scan_log = self._scan_log[-300:]
                self.output_view.setPlainText("\n".join(self._scan_log))
            else:
                self.output_view.append(label)
            sb = self.output_view.verticalScrollBar()
            sb.setValue(sb.maximum())

    def _on_all_done(self, stopped=False):
        self.btn_run.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.btn_export.setEnabled(True)
        ran = len(self.results)
        expected = len(AUDIT_SECTIONS)
        warnings = [(s, st, out) for s, (st, out) in self.results.items()
                    if st in ("warn", "critical", "error")]
        if stopped:
            # A stopped audit is not a clean host. Reporting "no issues found"
            # here was the bug: the sections that never ran were counted as
            # passes, so stopping after three sections scored 100/GOOD.
            self.lbl_status.setText(
                f"Stopped — {ran}/{expected} sections ran, "
                f"{len(warnings)} issue(s) so far")
            self.lbl_status.setStyleSheet(f"color:{COLORS['orange']};font-size:10px;")
            self.btn_ai_fix.setEnabled(bool(warnings))
            self.btn_fix_all.setEnabled(bool(warnings))
            self._show_summary(warnings, stopped=True, ran=ran, expected=expected)
            return
        if warnings:
            self.lbl_status.setText(f"Done — {len(warnings)} warning(s)")
            self.lbl_status.setStyleSheet(f"color:{COLORS['orange']};font-size:10px;")
            self.btn_ai_fix.setEnabled(True)
            self.btn_fix_all.setEnabled(True)
            self._show_summary(warnings)
        else:
            self.lbl_status.setText("Audit complete — no issues found")
            self.lbl_status.setStyleSheet(f"color:{COLORS['green']};font-size:10px;")
            self._show_summary([])

    def _show_summary(self, warnings, stopped=False, ran=None, expected=None):
        self.lbl_section.setText("Audit Summary")
        self.lbl_section_status.setText("")
        self.scan_toolbar.setVisible(False)

        # ── Audit score ──────────────────────────────────────────────
        total = len(AUDIT_SECTIONS)
        warn_count     = sum(1 for _, st, _ in warnings if st == "warn")
        critical_count = sum(1 for _, st, _ in warnings if st in ("critical", "error"))
        score = max(0, 100 - warn_count * 5 - critical_count * 15)
        bar_filled = round(score / 5)   # 20-block bar, each block = 5 pts
        bar = "█" * bar_filled + "░" * (20 - bar_filled)
        if stopped:
            # Absence of evidence is not a pass: a stopped run has not assessed
            # the sections it never reached, so it cannot earn a grade.
            score_color = COLORS["orange"]
            grade = "INCOMPLETE"
            clean_span = (f'/ 100 &nbsp;·&nbsp; {max(0, (ran or 0) - len(warnings))}'
                          f'/{ran or 0} sections clean &nbsp;·&nbsp; '
                          f'{max(0, (expected or total) - (ran or 0))} not run')
        elif score >= 80:
            score_color = COLORS["green"]
            grade = "GOOD"
        elif score >= 50:
            score_color = COLORS["orange"]
            grade = "FAIR"
        else:
            score_color = COLORS["red"]
            grade = "POOR"
        if not stopped:
            clean_span = (f'/ 100 &nbsp;·&nbsp; {total - len(warnings)}/{total} sections clean')

        score_html = (
            f'<div style="margin-bottom:16px;padding:12px 14px;'
            f'background:{COLORS["bg3"]};border-radius:6px;'
            f'border:1px solid {score_color}33">'
            f'<div style="color:{COLORS["text2"]};font-size:11px;margin-bottom:6px">'
            f'AUDIT SCORE</div>'
            f'<div style="display:flex;align-items:baseline;gap:12px">'
            f'<span style="color:{score_color};font-size:28px;font-weight:bold">{score}</span>'
            f'<span style="color:{score_color};font-size:12px;font-weight:bold">{grade}</span>'
            f'<span style="color:{COLORS["text2"]};font-size:11px">'
            f'{clean_span}'
            f'</div>'
            f'<div style="color:{score_color};font-size:13px;letter-spacing:1px;margin-top:6px">'
            f'{bar}</div>'
            f'</div>'
        )

        if not warnings:
            verdict = (f'⚠ Stopped before all sections ran — '
                       f'{max(0, (expected or total) - (ran or 0))} section(s) '
                       f'were not assessed, which is not the same as clean.'
                       if stopped else
                       '✓ All sections clean')
            verdict_color = COLORS["orange"] if stopped else COLORS["green"]
            self.output_view.setHtml(
                f'<div style="font-family:{_mono_font_stack()};'
                f'background:{COLORS["bg2"]};color:{COLORS["text"]};padding:4px">'
                + score_html
                + f'<div style="color:{verdict_color};font-size:13px;font-weight:bold">'
                  f'{verdict}</div></div>'
            )
            return

        icon = {"warn": "⚠", "critical": "✖", "error": "✖"}
        color = {"warn": COLORS["orange"], "critical": COLORS["red"], "error": COLORS["red"]}

        lines = [
            score_html,
            (f'<div style="color:{COLORS["orange"]};font-size:12px;font-weight:bold;'
             f'margin-bottom:12px">{len(warnings)} issue(s) found — click a section for details</div>'),
        ]

        for section, status, output in warnings:
            c = color.get(status, COLORS["orange"])
            ic = icon.get(status, "⚠")
            preview_lines = [line for line in output.splitlines() if line.strip()][:6]
            preview = "<br>".join(
                f'<span style="color:{COLORS["text"]}">{line}</span>'
                for line in preview_lines
            )
            lines.append(
                f'<div style="margin-bottom:14px;padding:10px 12px;'
                f'background:{COLORS["bg3"]};border-left:3px solid {c};border-radius:6px">'
                f'<div style="color:{c};font-weight:bold;font-size:13px;margin-bottom:6px">'
                f'{ic} {section}</div>'
                f'<div style="font-size:12px;line-height:1.6">{preview}</div>'
                f'</div>'
            )

        self.output_view.setHtml(
            f'<div style="font-family:{_mono_font_stack()};'
            f'background:{COLORS["bg2"]};color:{COLORS["text"]};padding:4px">'
            + "".join(lines) + "</div>"
        )

    def _ai_fix_current(self):
        from PyQt6.QtWidgets import QMessageBox
        row = self.section_list.currentRow()
        if row < 0:
            QMessageBox.information(self, "AI Fix", "Select a warning section first.")
            return
        section = SECTIONS[row]
        if section not in self.results:
            QMessageBox.information(self, "AI Fix", f"No results yet for: {section}")
            return
        status, output = self.results[section]
        if status not in ("warn", "critical", "error"):
            QMessageBox.information(self, "AI Fix",
                f"'{section}' has no issues to fix (status: {status}).\n"
                "Click on a ⚠ or ✖ section in the list first.")
            return
        try:
            provider = PROVIDER_IDS[self.provider_combo.currentIndex()]
            if provider == "claude":
                _save_config({
                    "claude_api_key": self.claude_api_key.text().strip(),
                    "claude_model":   self.claude_model.text().strip(),
                })
            elif provider == "deepseek":
                _save_config({
                    "deepseek_api_key": self.deepseek_api_key.text().strip(),
                    "deepseek_model":   self.deepseek_model.text().strip(),
                })
            dlg = RemediationDialog(
                self, section, output,
                provider=provider,
                ollama_url=self.ollama_url.text().strip(),
                ollama_model=self.ollama_model.text().strip(),
                claude_api_key=self.claude_api_key.text().strip(),
                claude_model=self.claude_model.text().strip(),
                deepseek_api_key=self.deepseek_api_key.text().strip(),
                deepseek_model=self.deepseek_model.text().strip() or DEEPSEEK_MODEL,
                # No fields to read: the pollinations lane has no URL/model
                # widget because it has nothing to configure — naming the
                # provider is the entire setup.
            )
            dlg.exec()
            if dlg.applied_output:
                self.results[section] = (status, output + "\n\n── Applied fix ──\n" + dlg.applied_output)
                self._show_output(status, self.results[section][1])
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, "AI Fix Error", str(e))

    def _fix_all(self):
        from PyQt6.QtWidgets import QMessageBox
        if not self.results:
            QMessageBox.information(self, "Fix All", "Run an audit first.")
            return
        report = build_report(self.results)
        plan = build_plan(report, scan_target=self.scan_path_input.text().strip() or "/home")
        if plan["nothing_to_do"]:
            QMessageBox.information(self, "Fix All",
                "No fixable finding maps to a deterministic hardening target "
                "(fail2ban/ClamAV/DNS). Use AI Fix on the remaining section(s).")
            return
        try:
            dlg = PlanDialog(self, plan)
            dlg.exec()
            if dlg.applied_output:
                QMessageBox.information(self, "Fix All — result", dlg.applied_output[:4000])
        except Exception as e:  # noqa: BLE001
            QMessageBox.critical(self, "Fix All Error", str(e))

    def _update_account_status(self):
        cfg = _load_config()
        has_key = bool(cfg.get("aegis_api_key"))
        if has_key:
            self.lbl_account_status.setText("✓ Signed in")
            self.lbl_account_status.setStyleSheet(f"color:{COLORS['green']};font-size:10px;")
            self.btn_sign_in.setEnabled(False)
            self.btn_sign_out.setEnabled(True)
        else:
            self.lbl_account_status.setText("Not signed in")
            self.lbl_account_status.setStyleSheet(f"color:{COLORS['text3']};font-size:10px;")
            self.btn_sign_in.setEnabled(True)
            self.btn_sign_out.setEnabled(False)

    def _open_sign_in(self):
        dlg = SignInDialog()
        dlg.exec()
        self._update_account_status()

    def _sign_out(self):
        from PyQt6.QtWidgets import QMessageBox
        reply = QMessageBox.question(
            self, "Sign Out",
            "Remove your AEGIS Cloud key?\n\nYou'll need to sign in again to submit malware reports.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            _save_config({"aegis_api_key": None})
            self._update_account_status()
            QMessageBox.information(self, "Signed Out", "Your AEGIS Cloud key has been removed.")

    def _export(self):
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Audit Report",
            f"aegis_audit_{datetime.date.today()}.json",  # noqa: DTZ011
            "JSON Files (*.json)",
        )
        if not path:
            return

        SENSITIVE = {"Sudo / Privileges", "SSH Config", "Users & Groups"}
        results_export = {}
        for s, (st, out) in self.results.items():
            if s in SENSITIVE:
                results_export[s] = {
                    "status": st,
                    "output": "[REDACTED — sensitive data omitted from export]",
                }
            else:
                results_export[s] = {"status": st, "output": out}

        export_data = {
            "tool":      APP_NAME,
            "version":   VERSION,
            "platform":  _OS,
            "timestamp": datetime.datetime.now().isoformat(),  # noqa: DTZ005
            "hostname":  socket.gethostname(),
            "note":      "Sensitive sections (Sudo/Privileges, SSH Config, Users & Groups) are redacted.",
            "results":   results_export,
        }
        try:
            with open(path, "w") as f:
                json.dump(export_data, f, indent=2)
            # Restrict file permissions (Unix only — no-op on Windows)
            if not IS_WIN:
                os.chmod(path, 0o600)
                self.lbl_status.setText(f"Exported → {os.path.basename(path)}  (chmod 600)")
            else:
                self.lbl_status.setText(f"Exported → {os.path.basename(path)}")
        except Exception as e:  # noqa: BLE001
            self.lbl_status.setText(f"Export failed: {e}")


# ============================================================
# ENTRY POINT
# ============================================================
def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    # Any argument means CLI; no argument keeps the original GUI behaviour.
    if argv and "--gui" not in argv:
        try:
            return _cli_main(argv)
        except KeyboardInterrupt:
            print("\ninterrupted", file=sys.stderr)
            return EXIT_USAGE
        except Exception as e:  # noqa: BLE001 — never a bare traceback
            print(f"rex: {type(e).__name__}: {e}", file=sys.stderr)
            return EXIT_USAGE

    if psutil is None:
        print("rex: warning - " + PSUTIL_MISSING, file=sys.stderr)

    if not HAS_QT:
        print(QT_MISSING_MSG, file=sys.stderr)
        return EXIT_USAGE

    app = QApplication(sys.argv)
    # Set the family app-wide (preserving the default point size) so dialogs and
    # widgets without an explicit stylesheet inherit this platform's UI face
    # rather than Qt's generic default. QFontDatabase needs a live QApplication
    # -- it aborts the
    # process rather than raising when there isn't one -- so this is skipped
    # when a test has substituted a stand-in application object.
    _family = _default_ui_family()
    if _family:
        _af = app.font()
        _af.setFamily(_family)
        app.setFont(_af)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(VERSION)
    # Windows groups taskbar buttons by AppUserModelID. Without an explicit one
    # the process inherits the Python interpreter's identity, so the taskbar
    # shows the Python icon and groups rex with unrelated scripts.
    if IS_WIN:
        # Best-effort: a taskbar cosmetic must never stop rex from starting, so
        # a locked-down shell32 is ignored rather than fatal.
        with contextlib.suppress(Exception):
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                f"io.aegis.rex.{VERSION}")
    # App-level icon so dialogs and the taskbar inherit the seal without every
    # window setting it individually.
    app.setWindowIcon(rx_seal_icon())
    cfg = _load_config()
    if not cfg.get("_onboarding_seen") and not cfg.get("aegis_api_key"):
        SignInDialog().exec()
        _save_config({"_onboarding_seen": True})
    win = SecurityAuditWindow()
    win.show()
    return app.exec()



if __name__ == "__main__":
    sys.exit(main())