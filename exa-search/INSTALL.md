# Installing exa-search

Gives chief web search and page reading through Exa's hosted MCP server
(`https://mcp.exa.ai/mcp`). Nothing runs locally: no binaries, no Python deps.
Results come back as clean text, so there is no HTML scraping step.

## Questions for the owner

1. **API key: start anonymous (recommended).** The hosted server works without
   a key, at a lower rate limit, and anonymous calls bill nothing. Add a key
   only if rate limits actually bite. With a key, every call spends the
   account's credits (free Starter tier: $10/month, about 2,500 searches).
   To add one: the owner creates it at <https://dashboard.exa.ai/api-keys> and
   writes it to `secrets/exa_api_key` themselves, then tell you. Your shell
   cannot read `secrets/` (OS sandbox), so you cannot check the file: take their
   word and run the install with `EXA_KEY=1` (below). Never have them paste the
   key into chat. The key never lands in `config.yaml`: the entry carries
   `x-api-key: ${secret:exa_api_key}`, which the daemon expands at connect time.
2. **Hide from any threads?** (e.g. group chats). Needs a core with per-thread
   MCP opt-out (chief v0.19.0+). `mcp_hide` REPLACES a thread's whole hide
   list, so for each thread the owner names: first read the current list with
   `session action=mcp_hide thread_key=<thread>` (no `mcp`, no card), then call
   it again with `mcp=` that list plus `"mcp_exa_*"`. Each change raises an
   owner approval card and applies only on yes. Do this **before**
   the `restart` in Steps so Exa is never visible there (a glob that matches no
   tool yet is stored with a note, not refused). On an older core, skip this
   and tell the owner it isn't available yet.
3. **Fallback.** If they have another web-search skill installed (e.g.
   `duckduckgo-search`), keep it: the skill falls back to it when Exa fails.

## Steps

1. Run `bash data/packages/exa-search/install.sh` with the `shell` tool (prefix
   `EXA_KEY=1` only if the owner has put a key in `secrets/exa_api_key`). It:
   - copies the skill and `scripts/exa_wire.py` to `skills/exa-search/`;
   - merges `mcp_servers.exa` into `config.yaml` (with the key header only under
     `EXA_KEY=1`; a header naming a missing secret makes core skip the server and
     log it, so if Exa is absent after `restart`, check the daemon log for that);
   - unions the three read-only tools onto `gate.approved` (they only read
     public pages, so no approval cards) and `mcp_exa_*` onto
     `typesafe.screen_tools` **if** that list is set (absent means core's
     default, which already screens `mcp_*`);
   - records the install (`chief.registry_apply`).

   It merges into an existing `mcp_servers.exa` entry (managing only `url`,
   the key header, and a default `timeout`), but rewrites `config.yaml` with
   PyYAML, so **comments in `config.yaml` are dropped**. Tell the owner before
   running it if their config has comments they care about.
2. `restart`.
3. Verify: `uv run chief-pkg verify exa-search` is clean, then call
   `mcp_exa_web_search_exa` with a real query and `numResults: 3`, and confirm
   results come back.
4. Check the hides from question 2 held: `session action=mcp_hide
   thread_key=<thread>` (no `mcp`) reports the list without raising a card.
5. If any of the owner's own skills or schedules do web search, set them an
   explicit budget (searches per run, `numResults`, fetches allowed).

Added or removed the key later? Re-run `install.sh` (with `EXA_KEY=1` if a key
is there) and `restart`.

## Tools

| Tool | Use |
| --- | --- |
| `mcp_exa_web_search_exa` | General web search, returns clean content per result |
| `mcp_exa_web_fetch_exa` | Read one or more URLs as markdown |
| `mcp_exa_web_search_advanced_exa` | Search with domain/date/category filters |

Exa's `agent_run` tool (long, paid multi-step research) is left off. To add it,
append it to `TOOLS` in `scripts/exa_wire.py`, re-run, and restart.

## Optional: usage log (not built yet — design for agents who want it)

If the owner wants to see what is spending their tier, build it as a package
hook, not as a skill instruction (a model "remembering to log" is unreliable).

- Ship `scripts/exa_usage.py` with a `register(hooks)` entry point and declare
  it in `manifest.yaml` under `hooks:` (google-workspace's `gmail_screen.py` is
  the reference for the hook API).
- On every completed tool call whose name matches `mcp_exa_*`, append one line
  to `data/exa/usage.log`: ISO timestamp, thread key, tool name, `numResults`
  or URL count, and ok/error. No queries or page content (privacy, and the log
  stays small).
- Make it an install-time choice (off by default), e.g. config key
  `exa.usage_log: true` that the hook checks on each call.
- A daily cap (fall back to other search after N calls/day) can read the same
  log. Only worth it once an API key is wired.
- Test it: a matching call appends exactly one line, a non-Exa call appends
  nothing, and the hook is a no-op when the config key is off.
