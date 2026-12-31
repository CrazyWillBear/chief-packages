# Installing duckduckgo-search

Works on any platform. Gives chief keyless web search via the `ddgs` CLI.

## Steps

1. Run `bash data/packages/duckduckgo-search/install.sh` with the `shell` tool
   (it needs the network). It copies the skill verbatim to
   `skills/duckduckgo-search/`, builds the package's Python environment
   (`ddgs`) in `packages/duckduckgo-search/` (`chief.pkg.env sync`), and
   records the install in the registry (`chief.registry_apply`).
2. `restart`, only so chief reads the `shell.network_commands` entry the script
   added. Skip it if the entry was already there: the skill itself needs none.
3. Verify: `uv run --project packages/duckduckgo-search ddgs text -q "test" -m 2 -o json` returns results. Empty
   output can mean momentary rate limiting — retry once after a pause before
   concluding it's broken.
4. Read the installed skill once — screening applies to everything fetched
   from the web.
