# Security Policy

MetasploitMCP is a bridge that gives an LLM client direct access to Metasploit Framework,
including exploitation features. Treat the server process, its `MSF_PASSWORD`, and any client
that can reach it as equivalent to shell access on the machine running Metasploit.

## Supported versions

| Branch / release | Supported |
| --- | --- |
| `main` (this fork) | ✅ |
| Upstream `gh05tcrew/metasploitmcp` | ❌ (unmaintained; fixes live here) |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Use GitHub's private vulnerability reporting: **Security tab → "Report a vulnerability"**.
You will get an acknowledgement within a few days and a fix or mitigation on `main`; you are
welcome to propose a patch in the same report.

## Default posture

- **stdio transport**: no network listener at all; the client spawns the process.
- **HTTP transport**: binds to `127.0.0.1` unless `--host` says otherwise. On loopback the
  Streamable HTTP endpoint only accepts loopback `Host` headers (DNS-rebinding protection);
  `--host 0.0.0.0` relaxes that for LAN use. Restrict explicitly with `MCP_ALLOWED_HOSTS`.
- The Metasploit RPC daemon (`msfrpcd`) is a separate process; bind it to `127.0.0.1` and set a
  strong `-P` password. The MCP server never opens Metasploit's RPC port itself.

## Operational advice

- Run only against targets you are authorized to test.
- Prefer a dedicated low-privilege user for the server, and a Metasploit install with a
  database you do not mind an LLM writing to.
- Review `run_exploit` / `run_post_module` calls before confirming them in your client.
