#!/usr/bin/env node
// Call the Noroxi MCP server from Node.js. No dependencies, Node 18+ (built-in fetch).
//
//   node node_client.mjs
//   node node_client.mjs pkg:npm/express@4.17.1
//
// Lookups need no key (5,000 tool calls per day per IP address). To use your account's
// daily allowance instead, set NOROXI_API_KEY to a key from
// https://noroxi.com/account/settings/api

const MCP = "https://noroxi.com/api/mcp";

/** Run one tool and return its structured result. */
export async function callTool(name, args) {
  const headers = { "content-type": "application/json", "user-agent": "noroxi-mcp-example/1.0 (node)" };
  if (process.env.NOROXI_API_KEY) headers.authorization = `Bearer ${process.env.NOROXI_API_KEY}`;
  const res = await fetch(MCP, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
  });
  const reply = await res.json();
  if (reply.error) throw new Error(reply.error.message); // protocol error: unknown tool, bad arguments
  const result = reply.result;
  if (result.isError) throw new Error(result.content[0].text); // the tool refused: rate limit, sign-in needed, invalid target
  return result.structuredContent ?? JSON.parse(result.content[0].text);
}

const purl = process.argv[2] ?? "pkg:npm/lodash@4.17.20";

// Is this package version affected, and which version clears every known record?
const report = await callTool("check_package", { purl });
console.log(purl, "vulnerable:", report.vulnerable, "| upgrade to:", report.fixed_in);
for (const v of report.vulnerabilities ?? []) {
  console.log(`  ${v.id.padEnd(16)} ${(v.severity ?? "-").padEnd(9)} kev=${v.kev} ${v.url}`);
}

// What entered CISA KEV in the last 7 days
const kev = await callTool("latest_kev", { days: 7 });
console.log(JSON.stringify(kev, null, 2).slice(0, 600));
