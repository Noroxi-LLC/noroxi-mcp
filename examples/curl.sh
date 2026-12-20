#!/bin/sh
# The server is plain JSON-RPC over HTTPS, so any tool can be called without an MCP client.
# No key is needed for the lookups below (5,000 tool calls per day per IP address).

MCP=https://noroxi.com/api/mcp

call() {
  curl -s -X POST "$MCP" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"
}

# One CVE record: CVSS, CISA KEV, EPSS, exploit maturity, fixed versions
call get_cve '{"id":"CVE-2024-3400"}'

# Is this package version affected, and which version clears every known record?
call check_package '{"purl":"pkg:npm/lodash@4.17.20"}'

# A WordPress plugin version: records that affect it, access an attacker needs, wordpress.org status
call wordpress_component '{"type":"plugin","slug":"contact-form-7","version":"5.3.1"}'

# What entered CISA KEV in the last 7 days
call latest_kev '{"days":7}'

# List every tool with its input schema
curl -s -X POST "$MCP" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
