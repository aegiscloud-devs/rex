"""A sudo that never ran must not be read as an answer.

Regression for a false clean in the Firewall section. On a host where sudo
itself is broken (no setuid, "no new privileges", a damaged sudo.conf) the
probe `sudo -n ufw status verbose` exits non-zero and writes to stderr:

    sudo: /etc/sudo.conf is owned by uid 65534, should be 0
    sudo: The "no new privileges" flag is set, which prevents sudo from
          running as root.

The section tested only for "need to be root" / "password is required" and
for the *sentinel* form `[timeout]`. The message above matched neither, so
`ufw` stayed non-empty and the section graded **ok** — its entire output
being sudo's failure text. That is a false clean on the one check that
decides whether the host is firewalled at all, and it silently overrode the
readable /etc/ufw/*.conf fallback sitting right below it.

The same three markers are now applied to the fail2ban and AppArmor probes,
which had the same shape: a failed sudo became the "output" they parsed.
"""
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import rex as rexmod  # noqa: E402

# Copied verbatim from the host that exposed this, including the trailing
# guidance line, because the whole string is what used to leak into output.
SUDO_BROKEN = (
    "sudo: /etc/sudo.conf is owned by uid 65534, should be 0\n"
    'sudo: The "no new privileges" flag is set, which prevents sudo from '
    "running as root.\n"
    "sudo: If sudo is running in a container, you may need to adjust the "
    "container configuration to disable the flag."
)


@pytest.fixture
def broken_sudo(monkeypatch):
    """Every sudo -n invocation fails the way a broken sudo does."""

    def fake_cmd(args, timeout=10):
        argv = args.split() if isinstance(args, str) else list(args)
        if argv and argv[0] == "sudo":
            return SUDO_BROKEN
        return ""

    monkeypatch.setattr(rexmod.AuditEngine, "_cmd", staticmethod(fake_cmd))


def test_sudo_failure_text_is_recognised_by_both_markers():
    """The regression is in the shared detectors, so pin them directly."""
    assert rexmod._SUDO_BROKEN.search(SUDO_BROKEN)
    assert not rexmod._SUDO_REFUSED.search(SUDO_BROKEN)
    # The sentinel-only detector is why this slipped through.
    assert not rexmod._probe_failed(SUDO_BROKEN)


def test_firewall_does_not_grade_ok_on_sudo_failure(broken_sudo):
    """The verdict must come from config files or be unassessed — not sudo.

    Grading "ok" is legitimate here *if* it is earned by the readable
    /etc/ufw/*.conf fallback (ENABLED=YES, DEFAULT_INPUT_POLICY=DROP). What
    must never happen is "ok" whose entire justification is sudo's stderr,
    which is what the section did before the fix.
    """
    engine = rexmod.AuditEngine(sections=["Firewall"])
    status, out = engine._run_section("Firewall")

    # The regression itself: sudo's failure text must not leak into a finding.
    assert "no new privileges" not in out, (
        f"sudo's stderr leaked into the finding: {out!r}"
    )
    assert "sudo.conf is owned by uid" not in out, (
        f"sudo's stderr leaked into the finding: {out!r}"
    )
    # And it must not be the thing that decided the status.
    if status == "ok":
        assert "ENABLED" in out, (
            f"firewall graded 'ok' without reading any policy: {out!r}"
        )
    else:
        assert status == "info", (
            f"unexpected status {status!r} for a broken sudo probe: {out!r}"
        )


def test_firewall_falls_back_to_readable_config(broken_sudo):
    """With sudo broken, the readable ufw config must still decide the verdict.

    Skipped when the host has no ufw config at all: then there is nothing to
    fall back to and "info" (unassessed) is the correct answer, which the
    previous test already covers.
    """
    conf = pathlib.Path("/etc/ufw/ufw.conf")
    if not (conf.exists() and conf.is_file()
            and (conf.stat().st_mode & 0o444)):
        pytest.skip("no readable /etc/ufw/ufw.conf on this host")

    engine = rexmod.AuditEngine(sections=["Firewall"])
    status, out = engine._run_section("Firewall")

    assert "ENABLED" in out or status == "info", (
        f"readable ufw config was not used: status={status!r} out={out!r}"
    )


def test_fail2ban_does_not_accept_sudo_failure_as_jail_list(monkeypatch):
    """A failed sudo must leave the jail list unknown, not parsed-as-empty."""
    if not rexmod.shutil.which("fail2ban-client"):
        pytest.skip("fail2ban-client not installed")

    def fake_cmd(args, timeout=10):
        argv = args.split() if isinstance(args, str) else list(args)
        if argv and argv[0] == "sudo":
            return SUDO_BROKEN
        return "Failed to access socket"

    monkeypatch.setattr(rexmod.AuditEngine, "_cmd", staticmethod(fake_cmd))
    engine = rexmod.AuditEngine(sections=["Intrusion Prevention (fail2ban)"])
    _status, out = engine._run_section("Intrusion Prevention (fail2ban)")

    assert "no new privileges" not in out
    assert "none reported" not in out, (
        f"an unread jail list was reported as empty: {out!r}"
    )


# --------------------------------------------------------------------------
# DNS hardening must target the link that actually carries the default route
# --------------------------------------------------------------------------
def test_nm_dns_link_prefers_the_default_route_device(monkeypatch):
    """A connected-but-idle profile must not win over the live default link.

    rex used to return the first non-bridge connection nmcli listed. When a
    laptop has a stale wired profile ahead of its live Wi-Fi link, the DNS
    plan writes the encrypted resolvers to a profile that carries no
    traffic; the real default path keeps the DHCP resolver, so the host stays
    on plaintext DNS while the plan reported success. Verified on this host:
    "Wired connection 7" held the DoT settings while "Wired connection 8"
    (dev enxf297f071dc5e, the default route) still had ignore-auto-dns=no.
    """
    def fake_cmd(args, timeout=10):
        argv = args.split() if isinstance(args, str) else list(args)
        if argv[:3] == ["nmcli", "-t", "-f"]:
            return ("Wired connection 7:eth9:802-3-ethernet\n"
                    "Wired connection 8:wlan0:802-11-wireless\n"
                    "lo:lo:loopback")
        if argv[:2] == ["ip", "route"]:
            return "default via 10.0.0.1 dev wlan0 proto dhcp metric 100"
        return ""

    monkeypatch.setattr(rexmod.AuditEngine, "_cmd", staticmethod(fake_cmd))
    assert rexmod._nm_dns_link() == "Wired connection 8"


def test_nm_dns_link_still_works_without_a_route(monkeypatch):
    """No default route (or no `ip`) must not break link selection."""
    def fake_cmd(args, timeout=10):
        argv = args.split() if isinstance(args, str) else list(args)
        if argv[:3] == ["nmcli", "-t", "-f"]:
            return "Wired connection 7:eth9:802-3-ethernet"
        return "[not found]"

    monkeypatch.setattr(rexmod.AuditEngine, "_cmd", staticmethod(fake_cmd))
    assert rexmod._nm_dns_link() == "Wired connection 7"
