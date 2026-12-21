# Noroxi MCP server

Ask your AI assistant whether what you run is affected by a known vulnerability, and what to update.

Noroxi is a CVE database with website security checks. This repository documents its public [Model Context Protocol](https://modelcontextprotocol.io) server and holds ready-to-copy client configurations and code examples in Python, Node.js, PHP and Go. The server is hosted: there is nothing to install or run.

```
https://noroxi.com/api/mcp
```

- Transport: Streamable HTTP
- Registry name: `com.noroxi/mcp` ([official MCP registry](https://registry.modelcontextprotocol.io))
- Sign-in: optional. The CVE and data lookups work without an account.

## What you can ask

| You ask | Tool the assistant calls |
| --- | --- |
| "Is CVE-2024-3400 exploited in the wild, and which versions fix it?" | `get_cve` |
| "Is lodash 4.17.20 vulnerable? What should I upgrade to?" | `check_package` |
| "Check this package-lock.json for known vulnerabilities." | `scan_sbom` |
| "Is Contact Form 7 version 5.3.1 affected?" | `wordpress_component` |
| "Here is the plugin list of example.com from Site Health. Which ones need an update?" | `wordpress_list_report` |
| "What entered CISA KEV this week?" | `latest_kev` |
| "We run nginx 1.24.0 and OpenSSH 9.3. Anything urgent?" | `check_stack` |
| "This server answers `Apache/2.4.49 (Unix)`. What does that version carry?" | `resolve_banner` |
| "Does example.com have SPF and DMARC set up correctly?" | `quick_lookup`, `security_test` |
| "Which JavaScript libraries does example.com load, and are any of them outdated?" | `js_libraries_scan` |

A real answer, shortened (retrieved 20 December 2026):

```jsonc
// check_package { "purl": "pkg:npm/lodash@4.17.20" }
{
  "package": { "ecosystem": "npm", "name": "lodash", "version": "4.17.20" },
  "vulnerable": true,
  "fixed_in": "4.18.1",
  "vulnerabilities": [
    { "id": "CVE-2026-4800", "severity": "critical", "cvssScore": 9.8, "kev": false, "maturity": "poc",
      "url": "https://noroxi.com/cve/CVE-2026-4800" },
    { "id": "CVE-2021-23337", "severity": "high", "cvssScore": 7.2, "kev": false, "maturity": "poc",
      "url": "https://noroxi.com/cve/CVE-2021-23337" }
    // two more records
  ]
}
```

`fixed_in` is the smallest release that clears every known record for the package, not just the fix of one advisory.

## Connect

### Claude (claude.ai and Claude Desktop)

Settings → Connectors → Add custom connector, then paste the address. Connect with **Sign in**, or leave it unsigned for the lookups.

### Claude Code

```sh
claude mcp add --transport http noroxi https://noroxi.com/api/mcp
```

Run `/mcp` inside Claude Code if you want to sign in.

### ChatGPT

Plugins → + → Add custom MCP server → paste the address, authentication **OAuth**. Custom MCP servers work fully on Business, Enterprise and Edu, and with read-only tools on Pro.

### Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project). File: [examples/cursor.mcp.json](examples/cursor.mcp.json)

```json
{
  "mcpServers": {
    "noroxi": { "url": "https://noroxi.com/api/mcp" }
  }
}
```

### VS Code

`.vscode/mcp.json`. File: [examples/vscode.mcp.json](examples/vscode.mcp.json)

```json
{
  "servers": {
    "noroxi": { "type": "http", "url": "https://noroxi.com/api/mcp" }
  }
}
```

### With an API key

Clients that cannot do OAuth can send a key instead. Create one under [Settings → API and MCP](https://noroxi.com/account/settings/api) (a free account is enough) and add the header. File: [examples/with-api-key.json](examples/with-api-key.json)

```json
{
  "mcpServers": {
    "noroxi": {
      "url": "https://noroxi.com/api/mcp",
      "headers": { "Authorization": "Bearer YOUR_NOROXI_API_KEY" }
    }
  }
}
```

### From your own code

The server speaks JSON-RPC over HTTPS: one `POST` per tool call, no session and no MCP library needed. Each file below is a single script without dependencies. It defines one `call_tool` helper, runs a lookup and prints the result.

| Language | File | Run |
| --- | --- | --- |
| Python 3.8+ | [examples/python_client.py](examples/python_client.py) | `python3 python_client.py pkg:pypi/django@4.2.0` |
| Node.js 18+ | [examples/node_client.mjs](examples/node_client.mjs) | `node node_client.mjs pkg:npm/express@4.17.1` |
| PHP 7.4+ | [examples/php_client.php](examples/php_client.php) | `php php_client.php contact-form-7 5.3.1` |
| Go | [examples/go_client.go](examples/go_client.go) | `go run go_client.go pkg:npm/lodash@4.17.20` |
| Shell | [examples/curl.sh](examples/curl.sh) | `sh curl.sh` |

The request and the reply look the same in every language:

```sh
curl -s -X POST https://noroxi.com/api/mcp -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_cve","arguments":{"id":"CVE-2024-3400"}}}'
```

- `result.structuredContent` holds the answer as JSON. `result.content[0].text` holds the same answer as text.
- `result.isError: true` means the tool refused (missing or invalid argument, rate limit, sign-in needed, invalid target). The reason is in `result.content[0].text`.
- A top-level `error` means the call itself was wrong (unknown tool or method).
- To use your account's daily allowance, set `NOROXI_API_KEY`; every script sends it as `Authorization: Bearer`.

### Every tool, every argument

[TOOLS.md](TOOLS.md) lists all 32 tools with every argument (type, allowed values, default) and 106 example calls. Each call was run against the server before it was written down. The same calls as runnable code:

| Language | File | Run |
| --- | --- | --- |
| Python 3.8+ | [examples/all_tools.py](examples/all_tools.py) | `python3 all_tools.py lookups` |
| Node.js 18+ | [examples/all_tools.mjs](examples/all_tools.mjs) | `node all_tools.mjs get_cve` |
| PHP 7.4+ | [examples/all_tools.php](examples/all_tools.php) | `php all_tools.php check_package` |
| Go | [examples/all_tools.go](examples/all_tools.go) | `go run all_tools.go scan_sbom` |

Without an argument each file lists the tools. With a tool name it runs that tool's examples. `lookups` runs every database lookup, `site` every website check against the domain in `NOROXI_DOMAIN`, `account` every account tool that only reads. Tools that change your account run only when you name them.

[tools.json](tools.json) is the server's own tool list (names, descriptions and input schemas), as returned by `tools/list`.

## Tools

### Lookups

These read the Noroxi database. No request is sent to any website. No sign-in needed.

| Tool | What it does |
| --- | --- |
| `get_cve` | One CVE record: CVSS (NVD and the CNA's own score), CISA KEV, EPSS, exploit maturity, fixed versions |
| `bulk_cves` | Up to 100 CVE ids in one call |
| `search_cves` | Find records by keyword, severity, KEV status or publication window |
| `latest_kev` | Recent additions to the CISA Known Exploited Vulnerabilities catalog |
| `check_package` | One package version (npm, PyPI, Maven, Go, Composer, crates.io, NuGet, RubyGems and other OSV ecosystems) |
| `scan_sbom` | A lockfile or SBOM document: package-lock.json, yarn.lock, pnpm-lock.yaml, composer.lock, CycloneDX JSON, SPDX JSON or a list of purls. Dev dependencies are skipped |
| `check_stack` | Server products with versions, such as `nginx@1.24.0` |
| `resolve_banner` | A service banner → product, version and matching records |
| `wordpress_component` | A WordPress plugin, theme or core version: records that affect it, the access an attacker needs, whether a fix exists, whether wordpress.org closed the plugin |
| `js_library` | A JavaScript library version: records, safe version, end-of-life branch |

### Website checks

These read public information from the site you name. All are passive except `port_scan`.

| Tool | What it does |
| --- | --- |
| `scan_domain` | Scorecard from four tests: security headers, TLS, email authentication, attack surface |
| `security_test` | One test: headers, TLS, email, DNS, cookie consent, subdomains or attack surface |
| `quick_lookup` | A single SPF, DKIM, DMARC, MX, "is it down" or certificate-expiry question. Not counted against the website-check allowance |
| `surface_recon` | Subdomains from certificate logs and DNS, with subdomain takeover signals |
| `stack_for_domain` | Technologies a site reveals and the CVEs recorded for them |
| `wordpress_scan` | WordPress core, plugins and themes a site exposes, matched with known vulnerabilities |
| `wordpress_list_report` | The same WordPress report from a plugin list you paste (Site Health copy, `wp plugin list` output, composer.lock). No request is sent to the site; it counts as one website check |
| `wordpress_hacked_check` | Signs of a WordPress compromise visible from outside (evidence, not a verdict) |
| `js_libraries_scan` | JavaScript libraries a page loads and their known vulnerabilities |
| `port_scan` | TCP connections to common ports. The only active check; needs sign-in |

### Account tools

For people who use the Noroxi panel. They need sign-in and act only on the signed-in account.

`get_account`, `list_findings`, `set_finding_status`, `add_manual_finding`, `list_scans`, `queue_light_scan`, `get_report`, `list_clients`, `list_monitors`, `create_monitor`, `pause_monitor`, `start_maintenance`

The server lists every tool with its input schema: call `tools/list`.

## Limits

| | Without sign-in | Signed in (free account) |
| --- | --- | --- |
| Lookups | 5,000 tool calls per day per IP address | 5,000 calls per day |
| Website checks | 3 per day per IP address, when your client calls from your own machine | counted against the account's hourly scan allowance |
| Port scan, account tools | not available | available |

Paid plans raise the allowance to 25,000 calls per day per key, with up to 5 keys, and add a larger scan allowance: [pricing](https://noroxi.com/en/pricing).

Claude and ChatGPT reach the server from their own infrastructure, so one shared allowance would cover all of their users. From those two clients, website checks need sign-in; the lookups do not.

## What the checks do and do not do

- A match is version evidence. A record applies to your version by the vendor's affected range; that does not prove your installation can be exploited. Where an advisory states a condition (an operating system, a feature that must be enabled), check it before treating the match as urgent.
- Passive checks see only what a site exposes publicly. A component whose version cannot be read is reported as possible, not confirmed, and never as clean.
- Government and military domains are refused by every scan tool.
- No exploit code and no proof-of-concept links are returned. Metasploit module names and Nuclei template ids are given by name.
- Uptime checks run from one location.
- There is no delete tool.

## Data sources

CVE.org (CNA records), NVD, CISA KEV and Vulnrichment, FIRST EPSS, OSV and the GitHub Advisory Database, MSRC, MITRE CAPEC and ATT&CK, WordPress.org. Every record links to its page on noroxi.com, which names the primary source of each field.

## Privacy

Like any web API, the server sees the IP address a request comes from. Noroxi keeps a usage log of tool calls: IP address, client identifier, the input you sent and the result. Website checks send requests to the site you name with an honest user agent listed at [noroxi.com/en/scanners](https://noroxi.com/en/scanners). Details: [privacy policy](https://noroxi.com/en/privacy).

## Links

- API and MCP documentation: https://noroxi.com/en/cve/api
- CVE database: https://noroxi.com/en/cve
- Free website security tools: https://noroxi.com/en/tools
- WordPress scanner: https://noroxi.com/en/wordpress
- Report a problem with the server: [open an issue](../../issues) or write to guvenlik@noroxi.com

## License

The examples and documentation in this repository are released under the [MIT License](LICENSE). The hosted service is covered by the [Noroxi terms](https://noroxi.com/en/terms).
