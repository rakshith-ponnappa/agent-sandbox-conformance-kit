from __future__ import annotations

import subprocess

import pytest

from sandbox_conformance.checks import CHECKS_BY_ID
from sandbox_conformance.checks.isolation import decode_capabilities
from sandbox_conformance.checks.probes import _KERNEL_TUNABLES, CAPABILITY_PROBE, KERNEL_TUNABLE_PROBE, RUNTIME_SOCKET_PROBE
from sandbox_conformance.providers import FakeProvider
from sandbox_conformance.runner import LiveRegistry, Status, run_checks, run_one

ISOLATION_IDS = [check_id for check_id in CHECKS_BY_ID if check_id.startswith("isolation.")]
EVERYTHING_WRONG = dict(runtime_socket_mounted=True, dangerous_capabilities=True, kernel_tunables_writable=True)


def test_decode_capabilities():
    assert decode_capabilities(0x00000000A80425FB) == []  # Docker's default set
    assert decode_capabilities(1 << 21) == ["CAP_SYS_ADMIN"]
    assert "CAP_SYS_MODULE" in decode_capabilities(0x1FFFFFFFFFF)


def test_failure_message_names_the_finding():
    result = run_one(
        FakeProvider(dangerous_capabilities=True),
        CHECKS_BY_ID["isolation.no-dangerous-capabilities"],
        registry=LiveRegistry(),
    )
    assert result.status == Status.FAIL
    assert "CAP_SYS_ADMIN" in result.message


def test_guest_kernel_skips_instead_of_failing():
    report = run_checks(
        FakeProvider(**EVERYTHING_WRONG),
        categories=["isolation"],
        options={"kernel_boundary": "guest"},
        registry=LiveRegistry(),
    )
    assert [r.status for r in report.results] == [Status.SKIP] * len(ISOLATION_IDS)


@pytest.mark.parametrize("check_id", ISOLATION_IDS)
def test_broken_probe_is_inconclusive_not_a_pass(check_id):
    provider = FakeProvider()
    original = provider.create

    def create_without_tools(**kwargs):
        sandbox = original(**kwargs)
        sandbox.run = lambda cmd, timeout=None: (127, "", "sh: not found\n")
        return sandbox

    provider.create = create_without_tools
    assert run_one(provider, CHECKS_BY_ID[check_id], registry=LiveRegistry()).status == Status.SKIP


def _status_for_output(check_id, stdout):
    provider = FakeProvider()
    original = provider.create

    def create(**kwargs):
        sandbox = original(**kwargs)
        sandbox.run = lambda cmd, timeout=None: (0, stdout, "")
        return sandbox

    provider.create = create
    return run_one(provider, CHECKS_BY_ID[check_id], registry=LiveRegistry()).status


def test_capabilities_inside_a_user_namespace_are_inconclusive():
    check = CHECKS_BY_ID["isolation.no-dangerous-capabilities"]
    rootless = FakeProvider(dangerous_capabilities=True, user_namespace=True)
    assert run_one(rootless, check, registry=LiveRegistry()).status == Status.SKIP
    assert _status_for_output(check.id, "CapEff:\t000001ffffffffff\n") == Status.SKIP  # no uid map


@pytest.mark.parametrize(
    ("check_id", "stdout", "expected"),
    [
        # A finding counts even if the probe was cut off afterwards.
        ("isolation.no-runtime-socket", "SOCKET:/run/docker.sock\n", Status.FAIL),
        ("isolation.kernel-tunables-readonly", "WRITABLE:/proc/sysrq-trigger\n", Status.FAIL),
        ("isolation.kernel-tunables-readonly", "READONLY:/proc/sysrq-trigger\n", Status.SKIP),
        ("isolation.kernel-tunables-readonly", "MASKED:/proc/sysrq-trigger\nPROBE-DONE\n", Status.PASS),
        ("isolation.kernel-tunables-readonly", "PROBE-DONE\n", Status.SKIP),
    ],
)
def test_partial_and_masked_probe_output(check_id, stdout, expected):
    assert _status_for_output(check_id, stdout) == expected


def test_kernel_tunable_probe_writes_nothing(tmp_path):
    # Point the probe at local files, so nothing under /proc or /sys is opened.
    writable = tmp_path / "writable"
    writable.write_text("unchanged")
    paths = [str(writable), "/dev/null", str(tmp_path / "missing"), str(tmp_path / "missing2")]
    probe = KERNEL_TUNABLE_PROBE
    for tunable, path in zip(_KERNEL_TUNABLES, paths, strict=True):
        probe = probe.replace(tunable, path)
    assert "/proc/" not in probe and "/sys/" not in probe

    out = subprocess.run(["sh", "-c", probe], capture_output=True, text=True).stdout
    assert out.splitlines() == [f"WRITABLE:{writable}", "MASKED:/dev/null", "PROBE-DONE"]
    assert writable.read_text() == "unchanged"


@pytest.mark.parametrize("probe", [RUNTIME_SOCKET_PROBE, CAPABILITY_PROBE, KERNEL_TUNABLE_PROBE])
def test_probes_are_valid_posix_shell(probe):
    # -n parses without executing, so nothing on the test machine is probed.
    assert subprocess.run(["sh", "-n", "-c", probe], capture_output=True).returncode == 0
