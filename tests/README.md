# tests

A test harness over the package manifests (see the top-level `README.md` for what
a package is). The load-bearing checks run each package's `mcp_servers` block
through chief core's *real* manifest loader (`chief.mcp_manifest`), reached by
putting a core checkout's `src/` on `sys.path` — see `conftest.py`.

## Core resolution knobs

`conftest.py` resolves a chief core checkout from, in order: `$CHIEF_CORE` (if
set, it is **authoritative** — a set-but-invalid path is a loud error, never a
silent fall-through), then `~/code/chief`, `~/chief-gf`, and a sibling `../chief`.

- **`CHIEF_CORE`** — pin an explicit core checkout. If it does not contain
  `src/chief/mcp_manifest.py`, the suite fails loud naming the bad path.
- **`CHIEF_CORE_REQUIRED=1`** — refuse to run unless a core checkout resolves.
  Without it, the real-loader tests *skip* when no core is found (so bare CI
  with no core checkout still passes). With it, an absent core is a hard error.

The owner's machines (dev + mini) carry a chief core checkout, so the done-check
on those machines should run with `CHIEF_CORE_REQUIRED=1` to guarantee the
real-loader tests actually execute instead of silently skipping:

```
CHIEF_CORE_REQUIRED=1 uv run pytest
```

## Bitwarden end-to-end

`test_bitwarden_e2e.py` runs the broker against a throwaway Vaultwarden
container and fills a login into a headless Chrome tab, so it needs Docker, `bw`
on PATH (`npm i -g @bitwarden/cli`) and Google Chrome. Without them it skips;
**`BITWARDEN_E2E_REQUIRED=1`** makes that a failure. `test_bitwarden_fill.py`
(Chrome only, no vault) follows the same rule.
So does `test_bitwarden_approval_page.py`, which approves with a virtual passkey in
that Chrome.
The red-team and leak-audit tests among the e2e ones are written up in
`bitwarden/docs/redteam-report.md`.

## Bitwarden install e2e

`test_bitwarden_install_e2e.py` runs `bitwarden/root_install.sh` and
`root_uninstall.sh` for real in a `debian:trixie` container with systemd as PID 1
(built from `bitwarden_install/Dockerfile`), against a throwaway Vaultwarden. It
needs Docker, `bw` on PATH and the network (the image, pip and npm), and follows the
same `BITWARDEN_E2E_REQUIRED` rule. The container runs `--privileged` on the host's
network, so the Dockerfile masks the units that would act on the host; keep it that
way. macOS has no such test: the owner verifies it on a Mac.
