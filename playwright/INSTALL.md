# Installing playwright

Gives chief a real browser. One server, `playwright` (`scripts/browser_host.py`,
run in the package's own Python environment, `packages/playwright/`), keeps one Google Chrome window (headed, so Google
sign-in accepts it; on a Mac it sits on chief's desktop, on Linux on a virtual
screen) on a **persistent chief-only
profile** — one set of logins shared by every chief session — and gives each
**session its own tab**: one pinned [Playwright MCP](https://github.com/microsoft/playwright-mcp)
child (`@playwright/mcp`, pinned in `scripts/playwright_tools.py`) per session,
idle tabs closed after 10 minutes, at most 4 at once, tab switching refused.
It needs core's `session_context` MCP option (chief ≥ the release carrying
it) to tell sessions apart; `install.sh` refuses an older core. It also serves a phone **login viewer**: chief
texts the owner a one-time link, the owner logs in by hand on their phone,
and the cookies stay in chief's profile. Depends on `screening`.

## Read before installing — tell the owner, get a yes

- The profile at `data/playwright/profile` holds live session cookies for
  every site the owner logs it into. It is a credential: gitignored `data/`,
  mode 700. Log it only into accounts chief should act in.
- Chrome's CDP port (127.0.0.1:9322) gives full control of that logged-in
  browser to any process running as this user on the machine.
- The host answers "which tab is this chief session's?" on the Unix socket
  `data/playwright/tabs.sock`, which only chief's user can reach unless
  `TAB_SOCKET_GROUP` names a group that may too. It is for the bitwarden
  broker, not a tool chief can call; a reinstall keeps the socket bitwarden
  moved.
- Login links are single-use, 15-minute, tailnet-only. They do not ask for the
  web password (owner-approved posture). Mounting them on the tailnet changes
  the machine's `tailscale serve` config (adds `/browser`).
- Browsing is free; acting (click, type, submit, upload, page JS) and reading
  one network request in full (`browser_network_request` — its headers carry
  credentials) raise an approval card per call until the owner answers
  "always", which covers **that tool on that site** (scheme, host and port of
  the session's tab) and no other. The package's `scope` hook (`hooks.py`,
  loaded from the package dir) reads the site; when it can't (no tab yet, not a
  web page) the card offers no "always". A page that moved to another site
  while its card waited is carded again. `browser_run_code_unsafe` goes on
  `gate.never`, and the host neither lists nor runs it.
- Navigation goes only to http(s) sites that are not this machine: the host
  refuses `javascript:`, `data:`, `chrome://`, `file:` and loopback URLs
  (which would run page script without a card, or reach the CDP port).
- Navigation is not side-effect free — a GET can carry data out in a query
  string. Screening on everything the browser returns is the guard.

## Prerequisites

`node` + `npm` on PATH, Google Chrome, and — for phone links — Tailscale with `tailscale serve` already fronting chief's web UI
and **Funnel off** (install refuses to mount `/browser` while Funnel is on:
it would put the login viewer on the public internet).

- **macOS:** Chrome in `/Applications`, and chief's account logged into its desktop:
  a window can't open without one. Until it is, chief doesn't start the browser, and
  calls to it say so (`needs_desktop: true` in the server's entry).
- **Linux:** `google-chrome` or `google-chrome-stable` on PATH, plus `xvfb-run` with
  `xauth` for the virtual screen and Mesa's drivers for WebGL. No desktop is needed.
  On Debian and Ubuntu: `xvfb xauth libgl1-mesa-dri`. Chief can't install these
  itself, so ask the owner to.

## Steps

1. Install `screening` first if it isn't already.
2. Run `TAILSCALE_SERVE=1 bash data/packages/playwright/install.sh` from the
   repo root with the `shell` tool (drop `TAILSCALE_SERVE=1` if the owner
   declined the tailnet mount — links are then localhost-only). It needs the
   network. It:
   - builds the package's Python environment in `packages/playwright/`
     (`chief.pkg.env sync`);
   - npm-installs the pinned server into `data/playwright/server`;
   - creates `data/playwright/{profile,output,workspace}`;
   - copies the skill and its scripts to `skills/playwright/`;
   - refuses if this chief core lacks `session_context`;
   - refuses if Tailscale Funnel is on, else runs
     `tailscale serve --bg --set-path /browser http://127.0.0.1:8131`;
   - wires `config.yaml` via `playwright_tools.py wire`: the `playwright`
     server (`packages/playwright/.venv/bin/python …browser_host.py`,
     absolute paths; `session_context: true`; `needs_desktop: true`; env: the pinned binary, profile, output
     and workspace dirs — children's file access is confined to the
     workspace — ports, public link base, node's `PATH`), removing the older
     two-server layout's `browser-login` entry if present; the read tools +
     `mcp_playwright_login_link` onto `gate.approved`, `browser_run_code_unsafe` onto `gate.never`,
     each write tool onto `gate.always_scope` as `{hook: playwright}`, and
     `mcp_playwright_*` onto `typesafe.screen_tools` **if** that list is set.
     Lists are unioned, never replaced, and a `mcp_servers.playwright.exclude_tools`
     already there is kept, as is a tab socket bitwarden moved;
   - records the install (`chief.registry_apply`).
3. `restart`.
4. Verify: `uv run chief-pkg verify playwright` is clean;
   `browser_navigate` to `https://example.com` and `browser_snapshot` shows
   "Example Domain"; `mcp_playwright_login_link` with
   `https://example.com` returns a link — text it to the owner and ask them to
   open it and tap Done.

## Bumping the pin

Change `PIN` in `scripts/playwright_tools.py`. The package tests then fail
until you re-record `PINNED_TOOLS` from the new release's `tools/list`, set
`PINNED_TOOLS_VERSION` to the new pin, and classify every tool the list adds
(read / write / never). Check any new URL-taking argument against
`URL_ARGS` in `browser_host.py`. Re-run `install.sh`, `restart`.
