# Installing youtube-content

Works on any platform. One small Python dependency.

## Steps

1. Run `bash data/packages/youtube-content/install.sh` with the `shell` tool
   (it needs the network). It copies the skill + fetch script to
   `skills/youtube-content/`, builds the package's Python environment
   (`youtube-transcript-api`) in `packages/youtube-content/`
   (`chief.pkg.env sync`), and records the install in the registry
   (`chief.registry_apply`).
2. `restart`, only so chief reads the `shell.network_commands` entry the script
   added. Skip it if the entry was already there: the skill itself needs none.
3. Verify: fetch any public video with captions, e.g.
   `uv run --project packages/youtube-content python skills/youtube-content/scripts/fetch_transcript.py
   "https://www.youtube.com/watch?v=jNQXAC9IVRw" --text-only` — non-empty
   text means it works.
4. Read the installed skill once — transcribe-before-talking is the rule
   that matters.
