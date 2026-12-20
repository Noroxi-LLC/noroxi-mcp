<?php
// Call the Noroxi MCP server from PHP. Needs the curl extension, PHP 7.4+.
//
//   php php_client.php
//   php php_client.php contact-form-7 5.3.1
//
// Lookups need no key (5,000 tool calls per day per IP address). To use your account's
// daily allowance instead, set NOROXI_API_KEY to a key from
// https://noroxi.com/account/settings/api

const MCP = 'https://noroxi.com/api/mcp';

/** Run one tool and return its structured result as an array. */
function call_tool(string $name, array $arguments): array
{
    $headers = ['content-type: application/json', 'user-agent: noroxi-mcp-example/1.0 (php)'];
    $key = getenv('NOROXI_API_KEY');
    if ($key) {
        $headers[] = 'authorization: Bearer ' . $key;
    }
    $ch = curl_init(MCP);
    curl_setopt_array($ch, [
        CURLOPT_POST => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 60,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_POSTFIELDS => json_encode([
            'jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call',
            'params' => ['name' => $name, 'arguments' => (object) $arguments],
        ]),
    ]);
    $raw = curl_exec($ch);
    if ($raw === false) {
        throw new RuntimeException(curl_error($ch));
    }
    $reply = json_decode($raw, true);
    if (isset($reply['error'])) { // protocol error: unknown tool, bad arguments
        throw new RuntimeException($reply['error']['message']);
    }
    $result = $reply['result'];
    if (!empty($result['isError'])) { // the tool refused: rate limit, sign-in needed, invalid target
        throw new RuntimeException($result['content'][0]['text']);
    }
    return $result['structuredContent'] ?? json_decode($result['content'][0]['text'], true);
}

$slug = $argv[1] ?? 'contact-form-7';
$version = $argv[2] ?? '5.3.1';

// A WordPress plugin version: records that affect it, the access an attacker needs, wordpress.org status.
// This reads the Noroxi database; no request is sent to any website.
$report = call_tool('wordpress_component', ['type' => 'plugin', 'slug' => $slug, 'version' => $version]);
echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
