#!/bin/sh
# Claude Code: add the Noroxi MCP server, then sign in with /mcp (optional).
claude mcp add --transport http noroxi https://noroxi.com/api/mcp

# With an API key instead of sign-in:
# claude mcp add --transport http noroxi https://noroxi.com/api/mcp --header "Authorization: Bearer $NOROXI_API_KEY"
