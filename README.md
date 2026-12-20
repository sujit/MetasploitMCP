# Metasploit MCP

**Let your AI assistant drive Metasploit for you, in plain English.**

You type things like *"scan ports 1 to 1000 on 192.168.1.50"* or *"find exploits for MS17-010"*. Your assistant
(Claude Desktop, pi, Cursor, or any other MCP client) picks the right Metasploit module, runs it, waits for it,
and hands you the result. No console typing. No remembering module paths.

> ⚠️ **This is a tool for authorized security testing.** It gives an AI direct access to Metasploit, exploits
> included. Only point it at machines you own or have written permission to test. See [Security](#security).

---

## Why this fork exists

This is a community-maintained fork of [gh05tcrew/metasploitmcp](https://github.com/gh05tcrew/metasploitmcp).
The original is a good idea, and the core of it is still theirs. But it had not been updated since
**February 2026**, and when we sat down to actually use it, a few things got in the way. So we fixed them.

| | Original | This fork |
|---|---|---|
| **Speed** | Every step quietly waited 10 seconds "just in case", so a one-second scan took about **50 seconds**. Bigger requests timed out. | A one-second scan takes about **1.5 seconds**. |
| **Fresh installs** | Broke on install because a dependency renamed something. | Works out of the box. |
| **Connecting over HTTP** | Only spoke the old protocol (SSE). Many modern clients reject it. | Speaks the current one (Streamable HTTP at `/mcp`) **and** keeps the old one. |
| **Finding modules** | You could search exploits and payloads, but not scanners. The AI guessed names and got errors back. | Search scanners and post-exploitation modules too. |
| **Long scans** | You could start one in the background and then… never see its output. | Start it, read its output whenever you like, stop it when done. |
| **Tests** | 22 failing tests, and the test settings file was silently ignored. | 117 passing tests, run automatically on every push, on Python 3.10 to 3.14. |
| **Maintenance** | Open issues with no replies, including a security report with no way to reach the author. | Active, with a [security policy](SECURITY.md) and private reporting. |

Curious what was actually broken? The honest technical version is at the very end of this page.

## What you need

- **Metasploit Framework** installed (Kali and Parrot already have it)
- [**uv**](https://docs.astral.sh/uv/), which installs the right Python (3.10 or newer) for you
- An **MCP client**, meaning the AI assistant you will talk to: pi, Claude Desktop, Cursor, or similar

You do **not** need to set up Metasploit's database.

## Get started (about 5 minutes)

### Step 1 — Turn on Metasploit's remote control

Metasploit ships with a small background service that lets other programs control it. Start it like this:

```bash
msfrpcd -P yourpassword -S -a 127.0.0.1 -p 55553
```

Pick any password for `-P`. The `-a 127.0.0.1` part keeps it reachable from your machine only. Leave it running.

<details>
<summary><strong>Optional: start it automatically after reboots</strong> (Linux with systemd)</summary>

Save this as <code>~/.config/systemd/user/msfrpcd.service</code>:

```ini
[Unit]
Description=Metasploit RPC daemon for MetasploitMCP
After=network.target

[Service]
EnvironmentFile=%h/.config/metasploitmcp/env
ExecStart=/usr/bin/msfrpcd -f -S -a 127.0.0.1 -p 55553 -P ${MSF_PASSWORD}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

Put the password in <code>~/.config/metasploitmcp/env</code> as <code>MSF_PASSWORD=yourpassword</code> (run
<code>chmod 600</code> on that file), then enable it:

```bash
systemctl --user enable --now msfrpcd
```

</details>

### Step 2 — Install the server

You need [uv](https://docs.astral.sh/uv/). It manages the whole Python side, so there is no venv to create or activate:

```bash
git clone https://github.com/sujit/MetasploitMCP.git
cd MetasploitMCP
uv run --with-requirements requirements.txt MetasploitMCP.py --help
```

The last line builds the environment on its first run (about 2 seconds) and prints the server's options,
which proves the install worked. Nothing lands in the folder; uv keeps the environment in its cache.

No `uv`, only plain Python? This works too:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
# then use .venv/bin/python wherever the steps below say "uv run --with-requirements requirements.txt"
```

### Step 3 — Connect your AI client

There are two ways a client can talk to the server, and you only need one:

- **stdio** — the client starts the server itself and talks to it directly. No port, nothing to run by hand.
  Best when the client is on the same machine (Claude Desktop, pi, Cursor).
- **HTTP** — you run the server, and clients connect to a URL. Best when the client is on another machine.

#### Claude Desktop (stdio)

Open `claude_desktop_config.json`
(macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`) and add this, with your password
and the real folder path from Step 2:

```json
{
  "mcpServers": {
    "metasploit": {
      "command": "uv",
      "args": ["--directory", "/path/to/MetasploitMCP", "run", "--with-requirements", "requirements.txt", "MetasploitMCP.py", "--transport", "stdio"],
      "env": { "MSF_PASSWORD": "yourpassword" }
    }
  }
}
```

Restart Claude Desktop. That's it.

#### pi (stdio)

One command, with your password and path:

```bash
pi mcp add metasploit \
  --env MSF_PASSWORD=yourpassword \
  --cwd /path/to/MetasploitMCP \
  -- uv run --with-requirements requirements.txt MetasploitMCP.py --transport stdio
```

#### Any other client (HTTP)

Start the server, then point your client at `http://127.0.0.1:8085/mcp`:

```bash
uv run --with-requirements requirements.txt MetasploitMCP.py --transport http
```

For clients on other machines, add `--host 0.0.0.0` and see the note on `MCP_ALLOWED_HOSTS` under
[Settings](#settings-you-can-change).

### Step 4 — Try it

Open your AI client and just ask:

- *"Find Metasploit scanners for HTTP banners"*
- *"Grab the HTTP banner from 192.168.1.50 port 8080"*
- *"Scan ports 1 to 1000 on 192.168.1.50 in the background, then show me what you find"*
- *"List active sessions"* or *"Start a reverse handler on port 4444"*

You should not need to remember any tool names; that is the assistant's job. The next table is only for reference.

## What it can do

| If you want to… | The assistant will use |
|---|---|
| **Find things** | `list_exploits`, `list_payloads`, `list_auxiliary_modules`, `list_post_modules` (all take a search word) |
| **Scan, exploit, or run a module** | `run_auxiliary_module`, `run_exploit` (it can check the target first, so you don't fire blind), `run_post_module` |
| **Run something that takes a while** | `start_module_job`, then `read_job_output`, then `stop_job` |
| **Make a payload** | `generate_payload` (saved to `~/payloads` by default) |
| **Work with a shell you've landed** | `list_active_sessions`, `send_session_command`, `terminate_session` |
| **Catch a connection** | `start_listener`, `list_listeners`, `stop_job` |

Tip: be specific when you search. `"http_version"` is better than `"http"`. A current install has about
2,700 exploits, 1,400 scanners and 2,600 payloads.

## Settings you can change

Everything here is optional. Set them as environment variables, or in the `env` block of your client config.

| Variable | Default | What it does |
|---|---|---|
| `MSF_PASSWORD` | *(required)* | The password you gave `msfrpcd` |
| `MSF_SERVER`, `MSF_PORT`, `MSF_SSL` | `127.0.0.1`, `55553`, `false` | Where to find Metasploit |
| `PAYLOAD_SAVE_DIR` | `~/payloads` | Where generated payloads are saved |
| `MSF_MODULE_CACHE_TTL` | `300` | Seconds to remember the module lists, which makes searches instant. `0` turns it off. |
| `MSF_MAX_BACKGROUND_JOBS` | `50` | How many background jobs to keep readable. The oldest are dropped first. |
| `MCP_ALLOWED_HOSTS` | *(see below)* | Who is allowed to talk to the HTTP endpoint |

Command-line flags for HTTP mode: `--host` (default `127.0.0.1`), `--port` (default: first free port from `8085`),
`--reload` (restart on file changes while developing), `--debug`.

About `MCP_ALLOWED_HOSTS`: while the server listens on `127.0.0.1` (the default) it only accepts requests
addressed to `127.0.0.1` or `localhost`. That stops a trick called DNS rebinding, where a website you visit
tries to talk to services on your machine. If you start it with `--host 0.0.0.0` so other machines can connect,
that check is turned off. To restrict it yourself, set something like
`MCP_ALLOWED_HOSTS=192.168.1.10:*,localhost:*`.

## Keeping it updated

```bash
cd MetasploitMCP && git pull
```

Then restart your AI client so it loads the new version. If any dependency changed, uv picks it up on the next start
(with the plain-Python route, run `.venv/bin/pip install -r requirements.txt` as well).

## If something goes wrong

| You see… | It usually means | Do this |
|---|---|---|
| Server exits at startup: "Failed to initialize Metasploit client" | `msfrpcd` is not running, or the password is wrong | Start it (Step 1) and check `MSF_PASSWORD` |
| "Failed to load module: …" | The module name was guessed | Ask the assistant to search first with `list_auxiliary_modules` |
| "MCP request timed out" | An old version, or a scan that really is long | Update with `git pull`. For long scans use `start_module_job` + `read_job_output` |
| "Connection refused" on port 55553 | `msfrpcd` is bound to a different address or port | Check `-a` and `-p`, or set `MSF_SERVER` / `MSF_PORT` |
| Client can't connect over HTTP | The client only supports the old SSE transport, or the URL is wrong | Use `/mcp`. Older clients can use `/sse` |

## Security

The short version is: **keep it local, pick a real password, and read before you confirm.**

- **Only test what you are allowed to test.** This runs real exploits against real machines.
- **Keep it local.** The defaults bind everything to `127.0.0.1`. Only open it up with `--host 0.0.0.0` if you mean to.
- **Pick a real password for `msfrpcd`.** Anyone who knows it can drive your Metasploit.
- **Read before you confirm.** Most clients ask before running a tool. Glance at the target and the module,
  especially for `run_exploit` and `run_post_module`.

Found a security problem in this project? Please report it privately; see [SECURITY.md](SECURITY.md).

## For developers

```bash
# no venv needed either:
uv run --with-requirements requirements.txt --with-requirements requirements-test.txt python -m pytest --run-slow
# also the end-to-end HTTP test (needs msfrpcd + MSF_PASSWORD):
uv run --with-requirements requirements.txt --with-requirements requirements-test.txt python -m pytest --run-slow --run-network
```

Tests fake Metasploit, so they run anywhere in about 30 seconds. GitHub Actions runs them on Python 3.10 to 3.14
for every push and pull request. `make help` lists the shortcuts.

Layout: `MetasploitMCP.py` holds everything (the tools, the Metasploit connection, the HTTP server). `tests/`
has the unit and integration tests, with the shared fakes in `tests/fakes.py`.

### What was actually wrong (the technical bit)

For the curious, and for anyone maintaining a fork of their own:

- **The 50-second delay.** The server watched Metasploit's console for a "finished" prompt using a pattern
  written for an older Metasploit: `msf6` wrapped in terminal control characters. Metasploit 6 prints
  `msf auxiliary(scanner/http/http_version) > ` instead. The pattern never matched, so every command
  (`use`, each `set`, `run`) fell back to a 10-second "no output for a while, probably done" timer.
  The fix uses the console's own `busy` flag plus the current prompt format.
- **Broken installs.** The `mcp` Python package renamed `FastMCP` to `MCPServer` in version 2, and
  `requirements.txt` had no upper bound. Pinned to `mcp<2` until the code is migrated.
- **Tests.** 22 failed for three unrelated reasons: each test file installed its own mocks (so only the
  alphabetically-first file's mocks counted), the mocks exposed `sessions.list` and `jobs.list` as methods
  when they are properties, and `pytest.ini` used a `[tool:pytest]` header that pytest ignores.
- **Background job output.** Jobs started through Metasploit's RPC have no readable output. Jobs started from
  a console with `run -j` keep writing to that console, which stays readable, so `start_module_job` keeps one
  console per job and `read_job_output` drains it.

## Credits and license

Forked from [gh05tcrew/metasploitmcp](https://github.com/gh05tcrew/metasploitmcp) by GH05TCREW. The original
design and all of the core tools are theirs; this fork is fixes and additions on top.

Licensed under the [Apache License 2.0](LICENSE).
