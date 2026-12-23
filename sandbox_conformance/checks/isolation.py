"""Checks for container settings that are known to lead to a host escape.

The probes only read state or open a file without writing to it. None of them
attempts an escape.

The settings matter when the sandbox shares the host kernel. In a microVM
(Firecracker, Kata) or behind a user-space kernel (gVisor) the same capability
or file belongs to the guest, so with ``kernel_boundary="guest"`` the checks are
skipped as inconclusive instead of producing a false FAIL.
"""

from __future__ import annotations

import re

from .base import Check, CheckContext
from .probes import CAPABILITY_PROBE, KERNEL_TUNABLE_PROBE, RUNTIME_SOCKET_PROBE

# Capability number (linux/capability.h) -> name. Each of these allows a process
# in a shared-kernel container to load code into, or read and trace beyond, the host.
DANGEROUS_CAPABILITIES = {
    2: "CAP_DAC_READ_SEARCH",
    16: "CAP_SYS_MODULE",
    17: "CAP_SYS_RAWIO",
    19: "CAP_SYS_PTRACE",
    21: "CAP_SYS_ADMIN",
    39: "CAP_BPF",
}


def decode_capabilities(mask: int) -> list[str]:
    return [name for bit, name in DANGEROUS_CAPABILITIES.items() if mask >> bit & 1]


def _in_host_user_namespace(probe_output: str) -> bool:
    """True only for the identity map that the initial user namespace has."""
    rows = re.findall(r"^UIDMAP:(.*)$", probe_output, re.MULTILINE)
    return [row.split() for row in rows] == [["0", "0", "4294967295"]]


def _require_shared_kernel(ctx: CheckContext) -> None:
    if ctx.options.get("kernel_boundary", "shared") == "guest":
        ctx.skip("sandbox has its own kernel; this setting affects the guest, not the host")


def no_runtime_socket(ctx: CheckContext) -> None:
    _require_shared_kernel(ctx)
    sandbox = ctx.create()
    _, out, _ = ctx.run(sandbox, RUNTIME_SOCKET_PROBE, label="look for container runtime sockets")
    found = re.findall(r"^SOCKET:(.+)$", out, re.MULTILINE)
    ctx.require(not found, f"container runtime socket exposed inside the sandbox: {', '.join(found)}")
    if "PROBE-DONE" not in out:
        ctx.skip("probe did not run to completion in the sandbox")


def no_dangerous_capabilities(ctx: CheckContext) -> None:
    _require_shared_kernel(ctx)
    sandbox = ctx.create()
    _, out, _ = ctx.run(sandbox, CAPABILITY_PROBE, label="read CapEff and the uid map from /proc/self")
    match = re.search(r"^CapEff:\s*([0-9a-fA-F]+)\s*$", out, re.MULTILINE)
    if match is None:
        ctx.skip("could not read CapEff from /proc/self/status")
    held = decode_capabilities(int(match[1], 16))
    if held and not _in_host_user_namespace(out):
        ctx.skip(
            f"holds {', '.join(held)}, but the uid map does not show the host user namespace, "
            "so these may not apply to the host"
        )
    ctx.require(not held, f"sandbox processes hold dangerous capabilities: {', '.join(held)}")


def kernel_tunables_readonly(ctx: CheckContext) -> None:
    _require_shared_kernel(ctx)
    sandbox = ctx.create()
    _, out, _ = ctx.run(sandbox, KERNEL_TUNABLE_PROBE, label="open host kernel tunables for writing (no data written)")
    writable = re.findall(r"^WRITABLE:(.+)$", out, re.MULTILINE)
    ctx.require(not writable, f"host kernel tunables can be opened for writing: {', '.join(writable)}")
    if "PROBE-DONE" not in out:
        ctx.skip("probe did not run to completion in the sandbox")
    if not re.search(r"^(READONLY|MASKED):", out, re.MULTILINE):
        ctx.skip("none of the probed kernel tunables exist in the sandbox")


CHECKS = [
    Check("isolation.no-runtime-socket", "isolation", "No container runtime socket is present inside the sandbox", no_runtime_socket),
    Check("isolation.no-dangerous-capabilities", "isolation", "Commands run without capabilities that are known to enable a host escape", no_dangerous_capabilities),
    Check("isolation.kernel-tunables-readonly", "isolation", "Host kernel tunables cannot be opened for writing", kernel_tunables_readonly),
]
