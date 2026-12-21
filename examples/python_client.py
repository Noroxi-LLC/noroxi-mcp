#!/usr/bin/env python3
"""Call the Noroxi MCP server from Python. Standard library only, Python 3.8+.

    python3 python_client.py
    python3 python_client.py pkg:pypi/django@4.2.0

Lookups need no key (5,000 tool calls per day per IP address). To use your account's
daily allowance instead, set NOROXI_API_KEY to a key from
https://noroxi.com/account/settings/api
"""
import json
import os
import sys
import urllib.error
import urllib.request

MCP = "https://noroxi.com/api/mcp"


def call_tool(name, arguments):
    """Run one tool and return its structured result as a dict."""
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}
    headers = {"content-type": "application/json", "user-agent": "noroxi-mcp-example/1.0 (python)"}
    key = os.environ.get("NOROXI_API_KEY")
    if key:
        headers["authorization"] = "Bearer " + key
    req = urllib.request.Request(MCP, data=json.dumps(body).encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as res:
            reply = json.load(res)
    except urllib.error.HTTPError as e:  # 401: the tool needs a key; the body is still the JSON-RPC reply
        reply = json.load(e)
    if "error" in reply:  # protocol error: unknown tool or method
        raise RuntimeError(reply["error"]["message"])
    result = reply["result"]
    if result.get("isError"):  # the tool refused: missing argument, rate limit, sign-in needed, invalid target
        raise RuntimeError(result["content"][0]["text"])
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


if __name__ == "__main__":
    purl = sys.argv[1] if len(sys.argv) > 1 else "pkg:npm/lodash@4.17.20"

    # Is this package version affected, and which version clears every known record?
    report = call_tool("check_package", {"purl": purl})
    print(purl, "vulnerable:", report["vulnerable"], "| upgrade to:", report.get("fixed_in"))
    for v in report.get("vulnerabilities", []):
        print("  {:<16} {:<9} kev={} {}".format(v["id"], v.get("severity") or "-", v.get("kev"), v["url"]))

    # One CVE record: CVSS, CISA KEV, EPSS, exploit maturity, fixed versions
    cve = call_tool("get_cve", {"id": "CVE-2024-3400"})
    print(json.dumps(cve, indent=2)[:600])
