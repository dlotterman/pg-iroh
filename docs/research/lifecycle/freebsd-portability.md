# FreeBSD supervisor portability

[Research notes](../README.md)

The worker's helper-lifetime guard and file-ownership checks now work on
FreeBSD as well as Linux. Linux behavior was tested here. On FreeBSD 14.5 we
confirmed native helper startup, readiness, verified TLS SQL, an explicit
commit and a fresh-connection readback. That is not signed-artifact or full
lifecycle qualification.

## Process lifetime

The worker forks, registers `SIGKILL` for parent death in the child, checks that
`getppid()` still equals the saved worker PID, then execs the
administrator-installed helper. Registration is not retroactive, so the PID check
catches a parent that died earlier; a death afterwards delivers `SIGKILL`.

Linux uses `prctl(PR_SET_PDEATHSIG, SIGKILL)`. FreeBSD uses
`procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &signo)`, which is cleared in fork
children and by credential-changing exec, but kept by an ordinary exec. The helper
does not fork or change credentials, so the guard holds. Extra forks, privilege
transitions, tracing and MAC exec transitions are outside this contract.

Both platforms reject set-ID helpers. Linux also rejects executables carrying
file capabilities. Administrators must keep the executable path stable during
validation and exec; there is no atomic open-and-exec guarantee.

## File ownership

Rust compares an opened file's owner with `geteuid()`. It does not read `/proc`,
since FreeBSD need not mount procfs and Linux can report a different owner for
`/proc/self` when a process is non-dumpable. Keys still need effective-UID
ownership and private modes. Public policy and trust inputs allow
effective-UID or root ownership without group or world write bits. Absolute
paths, `O_NOFOLLOW`, size limits and symlink rejection are unchanged.

## Checks

The portable probe exercises the guard before exec, after an ordinary exec, and
with parent death before registration:

```sh
cc -Wall -Wextra -Werror test/lifecycle/parent_death_probe.c -o /tmp/pg-iroh-death-probe
python3 test/lifecycle/test_parent_death.py /tmp/pg-iroh-death-probe
cargo test --locked --manifest-path transport/Cargo.toml --bin pg-iroh protected_
```

The probe waits for a child `gate_ready` handshake before killing the parent and
requires an explicit `rejected` output. An earlier version could kill the parent
before the child was ready and report EOF without testing the guard.

On Linux the Rust tests, the PostgreSQL 18 builds, helper readiness, `SIGKILL`
worker recovery, orderly helper reaping, set-ID rejection and recovery after
restoring permissions all passed. On FreeBSD 14.5, armed and ordinary-exec
children ended with `SIGKILL`, and five pre-arm runs printed `guard_rejected`
and exited 125.

## Limits

Container fixtures and ELF release tooling are still Linux-specific. The native
FreeBSD run used an exact source build and did not run the revised probe
controller itself. Direct UDP behavior on FreeBSD is a separate question: see
[UDP loss](../udp-loss.md).
