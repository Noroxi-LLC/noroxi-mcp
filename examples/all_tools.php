<?php
// Every tool of the Noroxi MCP server with every argument: 32 tools, 106 calls.
//
//     php all_tools.php                 list the tools
//     php all_tools.php get_cve         run the examples of one tool
//     php all_tools.php lookups         every database lookup (no key, no website is contacted)
//     php all_tools.php site            every website check, against NOROXI_DOMAIN
//     php all_tools.php account         every account tool that only reads
//
// Tools that change your account (add_manual_finding, set_finding_status, queue_light_scan,
// create_monitor, pause_monitor, start_maintenance) run only when you name them.
//
// Lookups need no key (5,000 tool calls per day per IP address). Account tools and port_scan
// need NOROXI_API_KEY, a key from https://noroxi.com/account/settings/api
//
// Values to replace with your own, read from the environment:
//
//     NOROXI_DOMAIN       a site you are allowed to check; for account tools, a domain in your account
//     NOROXI_IP           a public IPv4 address you own (port_scan)
//     NOROXI_LABEL        a client label of an agency account
//     NOROXI_FINDING      a finding id from list_findings
//     NOROXI_FINDING_KEY  a finding key from list_findings (used together with its domain)
//     NOROXI_MONITOR      a monitor id from list_monitors
//     NOROXI_MONITOR_2    a second monitor id
//
// Needs the curl extension, PHP 7.4+. The argument reference is in TOOLS.md.

const MCP = 'https://noroxi.com/api/mcp';

$DOMAIN = getenv('NOROXI_DOMAIN') ?: "example.com";
$IP = getenv('NOROXI_IP') ?: "203.0.113.10";
$LABEL = getenv('NOROXI_LABEL') ?: "Acme Ltd";
$FINDING = getenv('NOROXI_FINDING') ?: "F-012";
$FINDING_KEY = getenv('NOROXI_FINDING_KEY') ?: "ssl-tls:chain";
$MONITOR = getenv('NOROXI_MONITOR') ?: "00000000-0000-4000-8000-000000000001";
$MONITOR_2 = getenv('NOROXI_MONITOR_2') ?: "00000000-0000-4000-8000-000000000002";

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
        CURLOPT_TIMEOUT => 180,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_POSTFIELDS => json_encode([
            'jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call',
            // (object): a call without arguments must send {} and not []
            'params' => ['name' => $name, 'arguments' => (object) $arguments],
        ]),
    ]);
    $raw = curl_exec($ch);
    if ($raw === false) {
        throw new RuntimeException(curl_error($ch));
    }
    $reply = json_decode($raw, true); // a 401 (the tool needs a key) still carries the JSON-RPC reply
    if (isset($reply['error'])) { // protocol error: unknown tool, unknown method
        throw new RuntimeException($reply['error']['message']);
    }
    $result = $reply['result'];
    if (!empty($result['isError'])) { // the tool refused: missing argument, rate limit, sign-in needed, invalid target
        throw new RuntimeException($result['content'][0]['text']);
    }
    return $result['structuredContent'] ?? json_decode($result['content'][0]['text'], true);
}

// tool => group
$TOOLS = [
    "search_cves" => "lookup",
    "get_cve" => "lookup",
    "bulk_cves" => "lookup",
    "latest_kev" => "lookup",
    "check_package" => "lookup",
    "scan_sbom" => "lookup",
    "check_stack" => "lookup",
    "resolve_banner" => "lookup",
    "wordpress_component" => "lookup",
    "js_library" => "lookup",
    "quick_lookup" => "site",
    "scan_domain" => "site",
    "surface_recon" => "site",
    "stack_for_domain" => "site",
    "security_test" => "site",
    "wordpress_scan" => "site",
    "js_libraries_scan" => "site",
    "wordpress_hacked_check" => "site",
    "wordpress_list_report" => "site",
    "port_scan" => "site",
    "get_account" => "account",
    "list_clients" => "account",
    "list_findings" => "account",
    "get_report" => "account",
    "list_scans" => "account",
    "list_monitors" => "account",
    "add_manual_finding" => "write",
    "set_finding_status" => "write",
    "queue_light_scan" => "write",
    "create_monitor" => "write",
    "pause_monitor" => "write",
    "start_maintenance" => "write",
];

// [tool, what the call shows, arguments]
$EXAMPLES = [
    // ---- Database lookups: no key needed, no website is contacted ----

    // search_cves
    ["search_cves", "Keyword search: the ten records with the highest action score",
        ["query" => "fortinet ssl vpn"]],
    ["search_cves", "Only records in the CISA Known Exploited Vulnerabilities catalog",
        ["query" => "apache tomcat", "kev_only" => true]],
    ["search_cves", "Filter by severity (critical, high, medium, low) and cap the list",
        ["query" => "wordpress", "severity" => ["critical", "high"], "limit" => 5]],
    ["search_cves", "Only records published in the last 30 days",
        ["query" => "nginx", "days" => 30]],
    ["search_cves", "Every argument together",
        [
            "query" => "fortinet",
            "kev_only" => true,
            "severity" => ["critical", "high"],
            "days" => 730,
            "limit" => 50,
        ]],

    // get_cve
    ["get_cve", "One record by CVE id",
        ["id" => "CVE-2024-3400"]],
    ["get_cve", "A GitHub advisory id resolves to its CVE record",
        ["id" => "GHSA-jfh8-c2jp-5v3q"]],
    ["get_cve", "An EU Vulnerability Database id",
        ["id" => "EUVD-2026-70280"]],
    ["get_cve", "A BDU (FSTEC) id",
        ["id" => "BDU:2024-02819"]],

    // bulk_cves
    ["bulk_cves", "Up to 100 ids in one call; ids that are not found come back under 'missing'",
        ["ids" => ["CVE-2024-3400", "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "CVE-1999-99999"]]],

    // latest_kev
    ["latest_kev", "Added to CISA KEV in the last 14 days (the default)",
        []],
    ["latest_kev", "Look back 90 days, the maximum",
        ["days" => 90]],

    // check_package
    ["check_package", "By package URL",
        ["purl" => "pkg:npm/lodash@4.17.20"]],
    ["check_package", "By ecosystem, name and version (Maven names are group:artifact)",
        ["ecosystem" => "maven", "name" => "org.apache.logging.log4j:log4j-core", "version" => "2.14.1"]],
    ["check_package", "A Go module",
        ["ecosystem" => "go", "name" => "golang.org/x/crypto", "version" => "0.17.0"]],
    ["check_package", "A Composer package",
        ["ecosystem" => "packagist", "name" => "guzzlehttp/guzzle", "version" => "7.4.0"]],

    // scan_sbom
    ["scan_sbom", "A list of package URLs, one per line",
        [
            "sbom" => implode("\n", [
                "pkg:npm/lodash@4.17.20",
                "pkg:pypi/django@3.2.0",
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            ]),
        ]],
    ["scan_sbom", "package-lock.json (dev dependencies are skipped). In practice, read the file and pass its text",
        [
            "sbom" => json_encode([
                "name" => "demo",
                "version" => "1.0.0",
                "lockfileVersion" => 3,
                "packages" => [
                    "" => [
                        "name" => "demo",
                        "version" => "1.0.0",
                        "dependencies" => ["lodash" => "4.17.20", "minimist" => "1.2.5"],
                    ],
                    "node_modules/lodash" => ["version" => "4.17.20"],
                    "node_modules/minimist" => ["version" => "1.2.5"],
                    "node_modules/jest" => ["version" => "26.0.0", "dev" => true],
                ],
            ]),
        ]],
    ["scan_sbom", "yarn.lock",
        [
            "sbom" => implode("\n", [
                "# yarn lockfile v1",
                "",
                "lodash@^4.17.20:",
                "  version \"4.17.20\"",
                "  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"",
                "",
                "minimist@^1.2.5:",
                "  version \"1.2.5\"",
                "  resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz\"",
                "",
            ]),
        ]],
    ["scan_sbom", "pnpm-lock.yaml",
        [
            "sbom" => implode("\n", [
                "lockfileVersion: '9.0'",
                "",
                "packages:",
                "",
                "  lodash@4.17.20:",
                "    resolution: {integrity: sha512-x}",
                "",
                "  minimist@1.2.5:",
                "    resolution: {integrity: sha512-y}",
                "",
                "snapshots:",
                "",
                "  lodash@4.17.20: {}",
                "",
                "  minimist@1.2.5: {}",
                "",
            ]),
        ]],
    ["scan_sbom", "composer.lock",
        [
            "sbom" => json_encode([
                "content-hash" => "0123456789abcdef0123456789abcdef",
                "packages" => [
                    ["name" => "guzzlehttp/guzzle", "version" => "7.4.0"],
                    ["name" => "symfony/http-kernel", "version" => "v5.4.0"],
                ],
                "packages-dev" => [["name" => "phpunit/phpunit", "version" => "9.5.0"]],
            ]),
        ]],
    ["scan_sbom", "CycloneDX JSON",
        [
            "sbom" => json_encode([
                "bomFormat" => "CycloneDX",
                "specVersion" => "1.5",
                "components" => [
                    [
                        "type" => "library",
                        "name" => "log4j-core",
                        "version" => "2.14.1",
                        "purl" => "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                    ],
                    [
                        "type" => "library",
                        "name" => "django",
                        "version" => "3.2.0",
                        "purl" => "pkg:pypi/django@3.2.0",
                    ],
                ],
            ]),
        ]],
    ["scan_sbom", "SPDX JSON",
        [
            "sbom" => json_encode([
                "spdxVersion" => "SPDX-2.3",
                "SPDXID" => "SPDXRef-DOCUMENT",
                "name" => "demo",
                "packages" => [
                    [
                        "SPDXID" => "SPDXRef-lodash",
                        "name" => "lodash",
                        "versionInfo" => "4.17.20",
                        "externalRefs" => [
                            [
                                "referenceCategory" => "PACKAGE-MANAGER",
                                "referenceType" => "purl",
                                "referenceLocator" => "pkg:npm/lodash@4.17.20",
                            ],
                        ],
                    ],
                ],
            ]),
        ]],

    // check_stack
    ["check_stack", "A catalog id with a version",
        ["stack" => ["nginx@1.24.0"]]],
    ["check_stack", "The three entry forms: catalog id, p:vendor:product, k:ecosystem:package",
        [
            "stack" => ["nginx@1.24.0", "p:apache:tomcat@9.0.50", "k:npm:lodash@4.17.20", "php@8.1.0"],
            "limit" => 5,
        ]],
    ["check_stack", "Without a version the whole product family matches, so totals are broad",
        ["stack" => ["nginx"], "limit" => 3]],

    // resolve_banner
    ["resolve_banner", "An SSH greeting",
        ["banner" => "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"]],
    ["resolve_banner", "Several services, one per line: HTTP headers, an FTP greeting, an nmap -sV line",
        [
            "banner" => implode("\n", [
                "Server: nginx/1.18.0",
                "X-Powered-By: PHP/7.4.3",
                "220 ProFTPD 1.3.5 Server (Debian)",
                "80/tcp open  http    Apache httpd 2.4.49 ((Unix))",
            ]),
        ]],

    // wordpress_component
    ["wordpress_component", "Every known record of a plugin (type defaults to plugin)",
        ["slug" => "contact-form-7"]],
    ["wordpress_component", "Is this plugin version affected, and what to upgrade to",
        ["type" => "plugin", "slug" => "contact-form-7", "version" => "5.3.1"]],
    ["wordpress_component", "A theme",
        ["type" => "theme", "slug" => "astra", "version" => "3.0.0"]],
    ["wordpress_component", "WordPress core (version is required, slug is not)",
        ["type" => "core", "version" => "6.4.1"]],

    // js_library
    ["js_library", "Records and the per-branch table of a library",
        ["name" => "jquery"]],
    ["js_library", "Is this version affected, and the smallest safe version",
        ["name" => "jquery", "version" => "3.4.1"]],
    ["js_library", "A scoped npm name",
        ["name" => "@angular/core", "version" => "11.0.0"]],

    // ---- Website checks: requests go to the target, so set NOROXI_DOMAIN to a site you are allowed to check ----

    // quick_lookup
    ["quick_lookup", "SPF: include tree and the 10-lookup limit",
        ["kind" => "spf", "domain" => $DOMAIN]],
    ["quick_lookup", "DKIM: 44 common selectors are tried",
        ["kind" => "dkim", "domain" => $DOMAIN]],
    ["quick_lookup", "DKIM with the selector you know",
        ["kind" => "dkim", "domain" => $DOMAIN, "selector" => "google"]],
    ["quick_lookup", "DMARC",
        ["kind" => "dmarc", "domain" => $DOMAIN]],
    ["quick_lookup", "MX records and the mail provider",
        ["kind" => "mx", "domain" => $DOMAIN]],
    ["quick_lookup", "Is the site down",
        ["kind" => "down", "domain" => $DOMAIN]],
    ["quick_lookup", "Certificate expiry, with the issue texts in Turkish (lang: en, tr or ru)",
        ["kind" => "ssl", "domain" => $DOMAIN, "lang" => "tr"]],

    // scan_domain
    ["scan_domain", "The four-test scorecard: grade, findings and a report link",
        ["domain" => $DOMAIN]],

    // surface_recon
    ["surface_recon", "Subdomains, technologies, DNS records and takeover signals",
        ["domain" => $DOMAIN]],

    // stack_for_domain
    ["stack_for_domain", "Technologies of the home page, with CVE counts per technology",
        ["domain" => $DOMAIN]],

    // security_test
    ["security_test", "HTTP security headers",
        ["tool" => "security-headers", "domain" => $DOMAIN]],
    ["security_test", "TLS: certificate, chain, protocols, ciphers",
        ["tool" => "ssl-tls", "domain" => $DOMAIN]],
    ["security_test", "Email authentication: SPF, DKIM, DMARC, MTA-STS",
        ["tool" => "email-security", "domain" => $DOMAIN]],
    ["security_test", "DNS: DNSSEC, CAA, name servers, registration expiry",
        ["tool" => "dns", "domain" => $DOMAIN, "lang" => "ru"]],
    ["security_test", "Cookies and trackers before consent",
        ["tool" => "cookie-consent", "domain" => $DOMAIN]],
    ["security_test", "Passive recon",
        ["tool" => "attack-surface", "domain" => $DOMAIN]],
    ["security_test", "Subdomains with takeover checks",
        ["tool" => "subdomains", "domain" => $DOMAIN]],
    ["security_test", "Full subdomain discovery (deep works only for subdomains, on a purchased paid plan)",
        ["tool" => "subdomains", "domain" => $DOMAIN, "deep" => true, "lang" => "en"]],

    // wordpress_scan
    ["wordpress_scan", "Core, plugins and themes with their vulnerabilities",
        ["domain" => $DOMAIN]],
    ["wordpress_scan", "Deep scan (purchased paid plan) with texts in Turkish",
        ["domain" => $DOMAIN, "deep" => true, "lang" => "tr"]],

    // js_libraries_scan
    ["js_libraries_scan", "JavaScript libraries the home page loads",
        ["domain" => $DOMAIN]],
    ["js_libraries_scan", "Deep scan: more template pages and source maps (purchased paid plan)",
        ["domain" => $DOMAIN, "deep" => true]],

    // wordpress_hacked_check
    ["wordpress_hacked_check", "Signs of compromise visible from outside",
        ["domain" => $DOMAIN]],
    ["wordpress_hacked_check", "The same check with texts in Russian",
        ["domain" => $DOMAIN, "lang" => "ru"]],

    // wordpress_list_report
    ["wordpress_list_report", "A report from slug@version lines; no request is sent to the site",
        [
            "domain" => $DOMAIN,
            "text" => implode("\n", [
                "wordpress@6.4.1",
                "contact-form-7@5.3.1",
                "elementor@3.5.0",
                "woocommerce@6.0.0",
            ]),
        ]],
    ["wordpress_list_report", "The output of `wp plugin list --format=json`, texts in Turkish",
        [
            "domain" => $DOMAIN,
            "text" => json_encode([
                ["name" => "contact-form-7", "status" => "active", "update" => "available", "version" => "5.3.1"],
                ["name" => "akismet", "status" => "inactive", "update" => "none", "version" => "5.3"],
            ]),
            "lang" => "tr",
        ]],

    // port_scan
    ["port_scan", "Common TCP ports of a domain (the only active scan; needs a key)",
        ["domain" => $DOMAIN]],
    ["port_scan", "A public IPv4 address; the owner of the address is checked first",
        ["domain" => $IP]],

    // ---- Account tools that only read: need NOROXI_API_KEY ----

    // get_account
    ["get_account", "Which account is this key connected to",
        []],

    // list_clients
    ["list_clients", "The client portfolio with grades and open findings",
        []],
    ["list_clients", "The same with page links in Turkish",
        ["lang" => "tr"]],

    // list_findings
    ["list_findings", "Open findings, 50 at a time",
        []],
    ["list_findings", "Critical and high findings of one domain",
        ["severity" => "urgent", "domain" => $DOMAIN]],
    ["list_findings", "One client, one scanner, only directly observed evidence",
        ["label" => $LABEL, "source" => "email-security", "confirmed" => true]],
    ["list_findings", "Accepted risks (status: open, accepted, false_positive, fixed or closed)",
        ["status" => "accepted"]],
    ["list_findings", "Assigned to me and past the due date",
        ["assignee" => "me", "overdue" => true]],
    ["list_findings", "Text search and paging",
        ["query" => "SPF", "limit" => 20, "offset" => 20, "lang" => "ru"]],
    ["list_findings", "One finding by its id",
        ["query" => $FINDING]],

    // get_report
    ["get_report", "The client-facing report of the whole account",
        []],
    ["get_report", "One domain",
        ["domain" => $DOMAIN]],
    ["get_report", "One client, in Turkish",
        ["label" => $LABEL, "lang" => "tr"]],

    // list_scans
    ["list_scans", "Recent scans and the state of the background queue",
        []],
    ["list_scans", "The last five scans of one domain",
        ["domain" => $DOMAIN, "limit" => 5]],
    ["list_scans", "One client's scans",
        ["label" => $LABEL, "lang" => "ru"]],

    // list_monitors
    ["list_monitors", "Every uptime monitor",
        []],
    ["list_monitors", "Monitors that need attention (state: up, partial, down, slow, maint, paused, blocked, pending or attention)",
        ["state" => "attention"]],
    ["list_monitors", "Filter by type, client and text",
        ["kind" => "http", "label" => $LABEL, "query" => "shop", "lang" => "tr"]],

    // ---- Account tools that change the account: they run only when you name the tool ----

    // add_manual_finding
    ["add_manual_finding", "The three required fields",
        [
            "domain" => $DOMAIN,
            "title" => "Admin panel reachable without IP restriction",
            "severity" => "medium",
        ]],
    ["add_manual_finding", "Every field. The CVSS score is computed from the vector you give",
        [
            "domain" => $DOMAIN,
            "title" => "Stored XSS in the comment form",
            "severity" => "high",
            "detail" => "The comment body is rendered without output encoding on the article page.",
            "fix" => "Encode user-supplied text on output and add a Content-Security-Policy that blocks inline scripts.",
            "cvss" => "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
            "cwe" => "CWE-79",
            "asset" => "https://{$DOMAIN}/blog/post-1#comments",
            "steps" => "Submitted a comment containing an HTML tag and saw it rendered as markup for another user.",
            "impact" => "A logged-in visitor can run script in other visitors' sessions.",
            "references" => [
                "https://owasp.org/www-community/attacks/xss/",
                "https://cwe.mitre.org/data/definitions/79.html",
            ],
            "lang" => "en",
        ]],

    // set_finding_status
    ["set_finding_status", "Accept the risk of a finding, by its id",
        ["finding" => $FINDING, "status" => "accepted"]],
    ["set_finding_status", "Mark a false positive with an internal note",
        [
            "finding" => $FINDING,
            "status" => "false_positive",
            "note" => "Intermediate certificate is served; the scanner hit a stale edge node.",
            "lang" => "en",
        ]],
    ["set_finding_status", "Reopen it, addressing the finding by key and domain instead of id",
        ["finding" => $FINDING_KEY, "domain" => $DOMAIN, "status" => "open"]],
    ["set_finding_status", "'fixed' is accepted only for manual findings; tool findings close when a later scan no longer sees them",
        ["finding" => $FINDING, "status" => "fixed", "note" => "Fixed in release 2.4.1"]],

    // queue_light_scan
    ["queue_light_scan", "Queue light scans for every domain of one client",
        ["label" => $LABEL]],
    ["queue_light_scan", "Queue the whole account",
        ["all" => true, "lang" => "en"]],

    // create_monitor
    ["create_monitor", "An HTTP monitor with the defaults",
        ["domain" => $DOMAIN]],
    ["create_monitor", "A full URL and a display name",
        ["url" => "https://{$DOMAIN}/pricing", "name" => "Pricing page", "lang" => "en"]],
    ["create_monitor", "Every HTTP setting",
        [
            "domain" => $DOMAIN,
            "kind" => "http",
            "path" => "/health",
            "method" => "HEAD",
            "expect_codes" => "200-299,301",
            "timeout_s" => 5,
            "slow_ms" => 1500,
            "follow_redirects" => true,
            "interval_min" => 15,
            "confirm_after" => 3,
            "second_region" => true,
            "cert_warn_days" => 30,
            "ip_alert" => true,
            "alert_on" => ["down", "up", "slow", "security"],
            "reminder_min" => 60,
            "channels" => ["email", "webhook", "telegram"],
            "security_watch" => true,
            "headers" => [["name" => "X-Health-Token", "value" => "example-value"]],
            "name" => "Health endpoint",
        ]],
    ["create_monitor", "Keyword: the page must contain a text",
        [
            "domain" => $DOMAIN,
            "kind" => "keyword",
            "path" => "/status",
            "keyword" => "All systems operational",
            "keyword_mode" => "contains",
        ]],
    ["create_monitor", "Keyword: the page must not contain a text",
        [
            "domain" => $DOMAIN,
            "kind" => "keyword",
            "keyword" => "Fatal error",
            "keyword_mode" => "absent",
            "method" => "GET",
            "timeout_s" => 20,
            "interval_min" => 30,
        ]],
    ["create_monitor", "Heartbeat: your job calls the URL returned once in the reply (a domain is still required)",
        [
            "domain" => $DOMAIN,
            "kind" => "heartbeat",
            "name" => "Nightly backup job",
            "period_s" => 86400,
            "grace_s" => 3600,
        ]],
    ["create_monitor", "TCP: one allowed port of a domain in your account",
        [
            "domain" => $DOMAIN,
            "kind" => "tcp",
            "port" => 5432,
            "name" => "PostgreSQL port",
            "interval_min" => 10,
        ]],
    ["create_monitor", "DNS: alert when a record changes (dns_type: A, AAAA, CNAME, MX, NS, TXT or CAA)",
        [
            "domain" => $DOMAIN,
            "kind" => "dns",
            "dns_type" => "MX",
            "dns_expect" => "10 mail.{$DOMAIN}",
            "interval_min" => 60,
        ]],
    ["create_monitor", "Agency account: link the site to a client and alert the client's channel",
        ["domain" => $DOMAIN, "label" => $LABEL, "channels" => ["email", "label"]]],

    // pause_monitor
    ["pause_monitor", "Pause one monitor",
        ["id" => $MONITOR]],
    ["pause_monitor", "Pause several at once",
        ["ids" => [$MONITOR, $MONITOR_2], "paused" => true]],
    ["pause_monitor", "Resume",
        ["id" => $MONITOR, "paused" => false]],

    // start_maintenance
    ["start_maintenance", "One hour of maintenance on one monitor, starting now",
        ["id" => $MONITOR]],
    ["start_maintenance", "Several monitors, 30 minutes, shown on status pages with a note",
        ["ids" => [$MONITOR, $MONITOR_2], "minutes" => 30, "note" => "Database upgrade", "public" => true]],
    ["start_maintenance", "A planned window for one client",
        [
            "label" => $LABEL,
            "minutes" => 120,
            "starts_at" => "2027-01-10T22:00:00Z",
            "note" => "Planned hosting migration",
            "public" => false,
        ]],
    ["start_maintenance", "Every monitor in the account",
        ["all" => true, "minutes" => 15]],
];

$pick = $argv[1] ?? '';
$groups = ['lookups' => 'lookup', 'site' => 'site', 'account' => 'account'];
if (!isset($TOOLS[$pick]) && !isset($groups[$pick])) {
    foreach ($TOOLS as $tool => $group) {
        $n = count(array_filter($EXAMPLES, fn ($e) => $e[0] === $tool));
        printf("%-24s %-8s examples: %d\n", $tool, $group, $n);
    }
    echo "\nRun: php all_tools.php <tool> | lookups | site | account\n";
    exit(0);
}
$chosen = array_filter($EXAMPLES, fn ($e) => $e[0] === $pick || $TOOLS[$e[0]] === ($groups[$pick] ?? null));
foreach ($chosen as $e) {
    if (in_array($TOOLS[$e[0]], ['site', 'write'], true) && getenv('NOROXI_DOMAIN') === false) {
        fwrite(STDERR, "Set NOROXI_DOMAIN to a site you are allowed to check.\n");
        exit(1);
    }
}
foreach ($chosen as [$tool, $title, $arguments]) {
    echo "\n# $tool: $title\n";
    echo '  arguments: ', substr(json_encode($arguments, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 0, 300), "\n";
    try {
        $out = json_encode(call_tool($tool, $arguments), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        echo '  result: ', substr($out, 0, 500), "\n";
    } catch (RuntimeException $err) {
        echo '  refused: ', $err->getMessage(), "\n";
    }
}
