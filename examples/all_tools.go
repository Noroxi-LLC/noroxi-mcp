// Every tool of the Noroxi MCP server with every argument: 32 tools, 106 calls.
//
//	go run all_tools.go                 list the tools
//	go run all_tools.go get_cve         run the examples of one tool
//	go run all_tools.go lookups         every database lookup (no key, no website is contacted)
//	go run all_tools.go site            every website check, against NOROXI_DOMAIN
//	go run all_tools.go account         every account tool that only reads
//
// Tools that change your account (add_manual_finding, set_finding_status, queue_light_scan,
// create_monitor, pause_monitor, start_maintenance) run only when you name them.
//
// Lookups need no key (5,000 tool calls per day per IP address). Account tools and port_scan
// need NOROXI_API_KEY, a key from https://noroxi.com/account/settings/api
//
// Values to replace with your own, read from the environment:
//
//	NOROXI_DOMAIN       a site you are allowed to check; for account tools, a domain in your account
//	NOROXI_IP           a public IPv4 address you own (port_scan)
//	NOROXI_LABEL        a client label of an agency account
//	NOROXI_FINDING      a finding id from list_findings
//	NOROXI_FINDING_KEY  a finding key from list_findings (used together with its domain)
//	NOROXI_MONITOR      a monitor id from list_monitors
//	NOROXI_MONITOR_2    a second monitor id
//
// Standard library only. The argument reference is in TOOLS.md.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

const mcp = "https://noroxi.com/api/mcp"

func env(name, fallback string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return fallback
}

var (
	DOMAIN      = env("NOROXI_DOMAIN", "example.com")
	IP          = env("NOROXI_IP", "203.0.113.10")
	LABEL       = env("NOROXI_LABEL", "Acme Ltd")
	FINDING     = env("NOROXI_FINDING", "F-012")
	FINDING_KEY = env("NOROXI_FINDING_KEY", "ssl-tls:chain")
	MONITOR     = env("NOROXI_MONITOR", "00000000-0000-4000-8000-000000000001")
	MONITOR_2   = env("NOROXI_MONITOR_2", "00000000-0000-4000-8000-000000000002")
)

type reply struct {
	Error  *struct{ Message string } `json:"error"`
	Result struct {
		IsError           bool                    `json:"isError"`
		StructuredContent json.RawMessage         `json:"structuredContent"`
		Content           []struct{ Text string } `json:"content"`
	} `json:"result"`
}

// callTool runs one tool and returns its structured result as raw JSON.
func callTool(name string, arguments map[string]any) (json.RawMessage, error) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": arguments},
	})
	req, _ := http.NewRequest("POST", mcp, bytes.NewReader(body))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("user-agent", "noroxi-mcp-example/1.0 (go)")
	if key := os.Getenv("NOROXI_API_KEY"); key != "" {
		req.Header.Set("authorization", "Bearer "+key)
	}
	res, err := (&http.Client{Timeout: 180 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var r reply // a 401 (the tool needs a key) still carries the JSON-RPC reply
	if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
		return nil, err
	}
	if r.Error != nil { // protocol error: unknown tool, unknown method
		return nil, errors.New(r.Error.Message)
	}
	if r.Result.IsError { // the tool refused: missing argument, rate limit, sign-in needed, invalid target
		return nil, errors.New(r.Result.Content[0].Text)
	}
	if len(r.Result.StructuredContent) > 0 {
		return r.Result.StructuredContent, nil
	}
	return json.RawMessage(r.Result.Content[0].Text), nil
}

// toJSON returns the JSON text of a value, for arguments that carry a document.
func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type tool struct{ name, group string }

var tools = []tool{
	{"search_cves", "lookup"},
	{"get_cve", "lookup"},
	{"bulk_cves", "lookup"},
	{"latest_kev", "lookup"},
	{"check_package", "lookup"},
	{"scan_sbom", "lookup"},
	{"check_stack", "lookup"},
	{"resolve_banner", "lookup"},
	{"wordpress_component", "lookup"},
	{"js_library", "lookup"},
	{"quick_lookup", "site"},
	{"scan_domain", "site"},
	{"surface_recon", "site"},
	{"stack_for_domain", "site"},
	{"security_test", "site"},
	{"wordpress_scan", "site"},
	{"js_libraries_scan", "site"},
	{"wordpress_hacked_check", "site"},
	{"wordpress_list_report", "site"},
	{"port_scan", "site"},
	{"get_account", "account"},
	{"list_clients", "account"},
	{"list_findings", "account"},
	{"get_report", "account"},
	{"list_scans", "account"},
	{"list_monitors", "account"},
	{"add_manual_finding", "write"},
	{"set_finding_status", "write"},
	{"queue_light_scan", "write"},
	{"create_monitor", "write"},
	{"pause_monitor", "write"},
	{"start_maintenance", "write"},
}

type example struct {
	tool, title string
	arguments   map[string]any
}

var examples = []example{
	// ---- Database lookups: no key needed, no website is contacted ----

	// search_cves
	{"search_cves", "Keyword search: the ten records with the highest action score",
		map[string]any{"query": "fortinet ssl vpn"}},
	{"search_cves", "Only records in the CISA Known Exploited Vulnerabilities catalog",
		map[string]any{"query": "apache tomcat", "kev_only": true}},
	{"search_cves", "Filter by severity (critical, high, medium, low) and cap the list",
		map[string]any{"query": "wordpress", "severity": []any{"critical", "high"}, "limit": 5}},
	{"search_cves", "Only records published in the last 30 days",
		map[string]any{"query": "nginx", "days": 30}},
	{"search_cves", "Every argument together",
		map[string]any{
			"query":    "fortinet",
			"kev_only": true,
			"severity": []any{"critical", "high"},
			"days":     730,
			"limit":    50,
		}},

	// get_cve
	{"get_cve", "One record by CVE id",
		map[string]any{"id": "CVE-2024-3400"}},
	{"get_cve", "A GitHub advisory id resolves to its CVE record",
		map[string]any{"id": "GHSA-jfh8-c2jp-5v3q"}},
	{"get_cve", "An EU Vulnerability Database id",
		map[string]any{"id": "EUVD-2026-70280"}},
	{"get_cve", "A BDU (FSTEC) id",
		map[string]any{"id": "BDU:2024-02819"}},

	// bulk_cves
	{"bulk_cves", "Up to 100 ids in one call; ids that are not found come back under 'missing'",
		map[string]any{
			"ids": []any{"CVE-2024-3400", "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "CVE-1999-99999"},
		}},

	// latest_kev
	{"latest_kev", "Added to CISA KEV in the last 14 days (the default)",
		map[string]any{}},
	{"latest_kev", "Look back 90 days, the maximum",
		map[string]any{"days": 90}},

	// check_package
	{"check_package", "By package URL",
		map[string]any{"purl": "pkg:npm/lodash@4.17.20"}},
	{"check_package", "By ecosystem, name and version (Maven names are group:artifact)",
		map[string]any{
			"ecosystem": "maven",
			"name":      "org.apache.logging.log4j:log4j-core",
			"version":   "2.14.1",
		}},
	{"check_package", "A Go module",
		map[string]any{"ecosystem": "go", "name": "golang.org/x/crypto", "version": "0.17.0"}},
	{"check_package", "A Composer package",
		map[string]any{"ecosystem": "packagist", "name": "guzzlehttp/guzzle", "version": "7.4.0"}},

	// scan_sbom
	{"scan_sbom", "A list of package URLs, one per line",
		map[string]any{
			"sbom": strings.Join([]string{
				"pkg:npm/lodash@4.17.20",
				"pkg:pypi/django@3.2.0",
				"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
			}, "\n"),
		}},
	{"scan_sbom", "package-lock.json (dev dependencies are skipped). In practice, read the file and pass its text",
		map[string]any{
			"sbom": toJSON(map[string]any{
				"name":            "demo",
				"version":         "1.0.0",
				"lockfileVersion": 3,
				"packages": map[string]any{
					"": map[string]any{
						"name":         "demo",
						"version":      "1.0.0",
						"dependencies": map[string]any{"lodash": "4.17.20", "minimist": "1.2.5"},
					},
					"node_modules/lodash":   map[string]any{"version": "4.17.20"},
					"node_modules/minimist": map[string]any{"version": "1.2.5"},
					"node_modules/jest":     map[string]any{"version": "26.0.0", "dev": true},
				},
			}),
		}},
	{"scan_sbom", "yarn.lock",
		map[string]any{
			"sbom": strings.Join([]string{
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
			}, "\n"),
		}},
	{"scan_sbom", "pnpm-lock.yaml",
		map[string]any{
			"sbom": strings.Join([]string{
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
			}, "\n"),
		}},
	{"scan_sbom", "composer.lock",
		map[string]any{
			"sbom": toJSON(map[string]any{
				"content-hash": "0123456789abcdef0123456789abcdef",
				"packages": []any{
					map[string]any{"name": "guzzlehttp/guzzle", "version": "7.4.0"},
					map[string]any{"name": "symfony/http-kernel", "version": "v5.4.0"},
				},
				"packages-dev": []any{map[string]any{"name": "phpunit/phpunit", "version": "9.5.0"}},
			}),
		}},
	{"scan_sbom", "CycloneDX JSON",
		map[string]any{
			"sbom": toJSON(map[string]any{
				"bomFormat":   "CycloneDX",
				"specVersion": "1.5",
				"components": []any{
					map[string]any{
						"type":    "library",
						"name":    "log4j-core",
						"version": "2.14.1",
						"purl":    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
					},
					map[string]any{
						"type":    "library",
						"name":    "django",
						"version": "3.2.0",
						"purl":    "pkg:pypi/django@3.2.0",
					},
				},
			}),
		}},
	{"scan_sbom", "SPDX JSON",
		map[string]any{
			"sbom": toJSON(map[string]any{
				"spdxVersion": "SPDX-2.3",
				"SPDXID":      "SPDXRef-DOCUMENT",
				"name":        "demo",
				"packages": []any{
					map[string]any{
						"SPDXID":      "SPDXRef-lodash",
						"name":        "lodash",
						"versionInfo": "4.17.20",
						"externalRefs": []any{
							map[string]any{
								"referenceCategory": "PACKAGE-MANAGER",
								"referenceType":     "purl",
								"referenceLocator":  "pkg:npm/lodash@4.17.20",
							},
						},
					},
				},
			}),
		}},

	// check_stack
	{"check_stack", "A catalog id with a version",
		map[string]any{"stack": []any{"nginx@1.24.0"}}},
	{"check_stack", "The three entry forms: catalog id, p:vendor:product, k:ecosystem:package",
		map[string]any{
			"stack": []any{"nginx@1.24.0", "p:apache:tomcat@9.0.50", "k:npm:lodash@4.17.20", "php@8.1.0"},
			"limit": 5,
		}},
	{"check_stack", "Without a version the whole product family matches, so totals are broad",
		map[string]any{"stack": []any{"nginx"}, "limit": 3}},

	// resolve_banner
	{"resolve_banner", "An SSH greeting",
		map[string]any{"banner": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"}},
	{"resolve_banner", "Several services, one per line: HTTP headers, an FTP greeting, an nmap -sV line",
		map[string]any{
			"banner": strings.Join([]string{
				"Server: nginx/1.18.0",
				"X-Powered-By: PHP/7.4.3",
				"220 ProFTPD 1.3.5 Server (Debian)",
				"80/tcp open  http    Apache httpd 2.4.49 ((Unix))",
			}, "\n"),
		}},

	// wordpress_component
	{"wordpress_component", "Every known record of a plugin (type defaults to plugin)",
		map[string]any{"slug": "contact-form-7"}},
	{"wordpress_component", "Is this plugin version affected, and what to upgrade to",
		map[string]any{"type": "plugin", "slug": "contact-form-7", "version": "5.3.1"}},
	{"wordpress_component", "A theme",
		map[string]any{"type": "theme", "slug": "astra", "version": "3.0.0"}},
	{"wordpress_component", "WordPress core (version is required, slug is not)",
		map[string]any{"type": "core", "version": "6.4.1"}},

	// js_library
	{"js_library", "Records and the per-branch table of a library",
		map[string]any{"name": "jquery"}},
	{"js_library", "Is this version affected, and the smallest safe version",
		map[string]any{"name": "jquery", "version": "3.4.1"}},
	{"js_library", "A scoped npm name",
		map[string]any{"name": "@angular/core", "version": "11.0.0"}},

	// ---- Website checks: requests go to the target, so set NOROXI_DOMAIN to a site you are allowed to check ----

	// quick_lookup
	{"quick_lookup", "SPF: include tree and the 10-lookup limit",
		map[string]any{"kind": "spf", "domain": DOMAIN}},
	{"quick_lookup", "DKIM: 44 common selectors are tried",
		map[string]any{"kind": "dkim", "domain": DOMAIN}},
	{"quick_lookup", "DKIM with the selector you know",
		map[string]any{"kind": "dkim", "domain": DOMAIN, "selector": "google"}},
	{"quick_lookup", "DMARC",
		map[string]any{"kind": "dmarc", "domain": DOMAIN}},
	{"quick_lookup", "MX records and the mail provider",
		map[string]any{"kind": "mx", "domain": DOMAIN}},
	{"quick_lookup", "Is the site down",
		map[string]any{"kind": "down", "domain": DOMAIN}},
	{"quick_lookup", "Certificate expiry, with the issue texts in Turkish (lang: en, tr or ru)",
		map[string]any{"kind": "ssl", "domain": DOMAIN, "lang": "tr"}},

	// scan_domain
	{"scan_domain", "The four-test scorecard: grade, findings and a report link",
		map[string]any{"domain": DOMAIN}},

	// surface_recon
	{"surface_recon", "Subdomains, technologies, DNS records and takeover signals",
		map[string]any{"domain": DOMAIN}},

	// stack_for_domain
	{"stack_for_domain", "Technologies of the home page, with CVE counts per technology",
		map[string]any{"domain": DOMAIN}},

	// security_test
	{"security_test", "HTTP security headers",
		map[string]any{"tool": "security-headers", "domain": DOMAIN}},
	{"security_test", "TLS: certificate, chain, protocols, ciphers",
		map[string]any{"tool": "ssl-tls", "domain": DOMAIN}},
	{"security_test", "Email authentication: SPF, DKIM, DMARC, MTA-STS",
		map[string]any{"tool": "email-security", "domain": DOMAIN}},
	{"security_test", "DNS: DNSSEC, CAA, name servers, registration expiry",
		map[string]any{"tool": "dns", "domain": DOMAIN, "lang": "ru"}},
	{"security_test", "Cookies and trackers before consent",
		map[string]any{"tool": "cookie-consent", "domain": DOMAIN}},
	{"security_test", "Passive recon",
		map[string]any{"tool": "attack-surface", "domain": DOMAIN}},
	{"security_test", "Subdomains with takeover checks",
		map[string]any{"tool": "subdomains", "domain": DOMAIN}},
	{"security_test", "Full subdomain discovery (deep works only for subdomains, on a purchased paid plan)",
		map[string]any{"tool": "subdomains", "domain": DOMAIN, "deep": true, "lang": "en"}},

	// wordpress_scan
	{"wordpress_scan", "Core, plugins and themes with their vulnerabilities",
		map[string]any{"domain": DOMAIN}},
	{"wordpress_scan", "Deep scan (purchased paid plan) with texts in Turkish",
		map[string]any{"domain": DOMAIN, "deep": true, "lang": "tr"}},

	// js_libraries_scan
	{"js_libraries_scan", "JavaScript libraries the home page loads",
		map[string]any{"domain": DOMAIN}},
	{"js_libraries_scan", "Deep scan: more template pages and source maps (purchased paid plan)",
		map[string]any{"domain": DOMAIN, "deep": true}},

	// wordpress_hacked_check
	{"wordpress_hacked_check", "Signs of compromise visible from outside",
		map[string]any{"domain": DOMAIN}},
	{"wordpress_hacked_check", "The same check with texts in Russian",
		map[string]any{"domain": DOMAIN, "lang": "ru"}},

	// wordpress_list_report
	{"wordpress_list_report", "A report from slug@version lines; no request is sent to the site",
		map[string]any{
			"domain": DOMAIN,
			"text": strings.Join([]string{
				"wordpress@6.4.1",
				"contact-form-7@5.3.1",
				"elementor@3.5.0",
				"woocommerce@6.0.0",
			}, "\n"),
		}},
	{"wordpress_list_report", "The output of `wp plugin list --format=json`, texts in Turkish",
		map[string]any{
			"domain": DOMAIN,
			"text": toJSON([]any{
				map[string]any{
					"name":    "contact-form-7",
					"status":  "active",
					"update":  "available",
					"version": "5.3.1",
				},
				map[string]any{"name": "akismet", "status": "inactive", "update": "none", "version": "5.3"},
			}),
			"lang": "tr",
		}},

	// port_scan
	{"port_scan", "Common TCP ports of a domain (the only active scan; needs a key)",
		map[string]any{"domain": DOMAIN}},
	{"port_scan", "A public IPv4 address; the owner of the address is checked first",
		map[string]any{"domain": IP}},

	// ---- Account tools that only read: need NOROXI_API_KEY ----

	// get_account
	{"get_account", "Which account is this key connected to",
		map[string]any{}},

	// list_clients
	{"list_clients", "The client portfolio with grades and open findings",
		map[string]any{}},
	{"list_clients", "The same with page links in Turkish",
		map[string]any{"lang": "tr"}},

	// list_findings
	{"list_findings", "Open findings, 50 at a time",
		map[string]any{}},
	{"list_findings", "Critical and high findings of one domain",
		map[string]any{"severity": "urgent", "domain": DOMAIN}},
	{"list_findings", "One client, one scanner, only directly observed evidence",
		map[string]any{"label": LABEL, "source": "email-security", "confirmed": true}},
	{"list_findings", "Accepted risks (status: open, accepted, false_positive, fixed or closed)",
		map[string]any{"status": "accepted"}},
	{"list_findings", "Assigned to me and past the due date",
		map[string]any{"assignee": "me", "overdue": true}},
	{"list_findings", "Text search and paging",
		map[string]any{"query": "SPF", "limit": 20, "offset": 20, "lang": "ru"}},
	{"list_findings", "One finding by its id",
		map[string]any{"query": FINDING}},

	// get_report
	{"get_report", "The client-facing report of the whole account",
		map[string]any{}},
	{"get_report", "One domain",
		map[string]any{"domain": DOMAIN}},
	{"get_report", "One client, in Turkish",
		map[string]any{"label": LABEL, "lang": "tr"}},

	// list_scans
	{"list_scans", "Recent scans and the state of the background queue",
		map[string]any{}},
	{"list_scans", "The last five scans of one domain",
		map[string]any{"domain": DOMAIN, "limit": 5}},
	{"list_scans", "One client's scans",
		map[string]any{"label": LABEL, "lang": "ru"}},

	// list_monitors
	{"list_monitors", "Every uptime monitor",
		map[string]any{}},
	{"list_monitors", "Monitors that need attention (state: up, partial, down, slow, maint, paused, blocked, pending or attention)",
		map[string]any{"state": "attention"}},
	{"list_monitors", "Filter by type, client and text",
		map[string]any{"kind": "http", "label": LABEL, "query": "shop", "lang": "tr"}},

	// ---- Account tools that change the account: they run only when you name the tool ----

	// add_manual_finding
	{"add_manual_finding", "The three required fields",
		map[string]any{
			"domain":   DOMAIN,
			"title":    "Admin panel reachable without IP restriction",
			"severity": "medium",
		}},
	{"add_manual_finding", "Every field. The CVSS score is computed from the vector you give",
		map[string]any{
			"domain":   DOMAIN,
			"title":    "Stored XSS in the comment form",
			"severity": "high",
			"detail":   "The comment body is rendered without output encoding on the article page.",
			"fix":      "Encode user-supplied text on output and add a Content-Security-Policy that blocks inline scripts.",
			"cvss":     "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
			"cwe":      "CWE-79",
			"asset":    "https://" + DOMAIN + "/blog/post-1#comments",
			"steps":    "Submitted a comment containing an HTML tag and saw it rendered as markup for another user.",
			"impact":   "A logged-in visitor can run script in other visitors' sessions.",
			"references": []any{
				"https://owasp.org/www-community/attacks/xss/",
				"https://cwe.mitre.org/data/definitions/79.html",
			},
			"lang": "en",
		}},

	// set_finding_status
	{"set_finding_status", "Accept the risk of a finding, by its id",
		map[string]any{"finding": FINDING, "status": "accepted"}},
	{"set_finding_status", "Mark a false positive with an internal note",
		map[string]any{
			"finding": FINDING,
			"status":  "false_positive",
			"note":    "Intermediate certificate is served; the scanner hit a stale edge node.",
			"lang":    "en",
		}},
	{"set_finding_status", "Reopen it, addressing the finding by key and domain instead of id",
		map[string]any{"finding": FINDING_KEY, "domain": DOMAIN, "status": "open"}},
	{"set_finding_status", "'fixed' is accepted only for manual findings; tool findings close when a later scan no longer sees them",
		map[string]any{"finding": FINDING, "status": "fixed", "note": "Fixed in release 2.4.1"}},

	// queue_light_scan
	{"queue_light_scan", "Queue light scans for every domain of one client",
		map[string]any{"label": LABEL}},
	{"queue_light_scan", "Queue the whole account",
		map[string]any{"all": true, "lang": "en"}},

	// create_monitor
	{"create_monitor", "An HTTP monitor with the defaults",
		map[string]any{"domain": DOMAIN}},
	{"create_monitor", "A full URL and a display name",
		map[string]any{"url": "https://" + DOMAIN + "/pricing", "name": "Pricing page", "lang": "en"}},
	{"create_monitor", "Every HTTP setting",
		map[string]any{
			"domain":           DOMAIN,
			"kind":             "http",
			"path":             "/health",
			"method":           "HEAD",
			"expect_codes":     "200-299,301",
			"timeout_s":        5,
			"slow_ms":          1500,
			"follow_redirects": true,
			"interval_min":     15,
			"confirm_after":    3,
			"second_region":    true,
			"cert_warn_days":   30,
			"ip_alert":         true,
			"alert_on":         []any{"down", "up", "slow", "security"},
			"reminder_min":     60,
			"channels":         []any{"email", "webhook", "telegram"},
			"security_watch":   true,
			"headers":          []any{map[string]any{"name": "X-Health-Token", "value": "example-value"}},
			"name":             "Health endpoint",
		}},
	{"create_monitor", "Keyword: the page must contain a text",
		map[string]any{
			"domain":       DOMAIN,
			"kind":         "keyword",
			"path":         "/status",
			"keyword":      "All systems operational",
			"keyword_mode": "contains",
		}},
	{"create_monitor", "Keyword: the page must not contain a text",
		map[string]any{
			"domain":       DOMAIN,
			"kind":         "keyword",
			"keyword":      "Fatal error",
			"keyword_mode": "absent",
			"method":       "GET",
			"timeout_s":    20,
			"interval_min": 30,
		}},
	{"create_monitor", "Heartbeat: your job calls the URL returned once in the reply (a domain is still required)",
		map[string]any{
			"domain":   DOMAIN,
			"kind":     "heartbeat",
			"name":     "Nightly backup job",
			"period_s": 86400,
			"grace_s":  3600,
		}},
	{"create_monitor", "TCP: one allowed port of a domain in your account",
		map[string]any{
			"domain":       DOMAIN,
			"kind":         "tcp",
			"port":         5432,
			"name":         "PostgreSQL port",
			"interval_min": 10,
		}},
	{"create_monitor", "DNS: alert when a record changes (dns_type: A, AAAA, CNAME, MX, NS, TXT or CAA)",
		map[string]any{
			"domain":       DOMAIN,
			"kind":         "dns",
			"dns_type":     "MX",
			"dns_expect":   "10 mail." + DOMAIN,
			"interval_min": 60,
		}},
	{"create_monitor", "Agency account: link the site to a client and alert the client's channel",
		map[string]any{"domain": DOMAIN, "label": LABEL, "channels": []any{"email", "label"}}},

	// pause_monitor
	{"pause_monitor", "Pause one monitor",
		map[string]any{"id": MONITOR}},
	{"pause_monitor", "Pause several at once",
		map[string]any{"ids": []any{MONITOR, MONITOR_2}, "paused": true}},
	{"pause_monitor", "Resume",
		map[string]any{"id": MONITOR, "paused": false}},

	// start_maintenance
	{"start_maintenance", "One hour of maintenance on one monitor, starting now",
		map[string]any{"id": MONITOR}},
	{"start_maintenance", "Several monitors, 30 minutes, shown on status pages with a note",
		map[string]any{
			"ids":     []any{MONITOR, MONITOR_2},
			"minutes": 30,
			"note":    "Database upgrade",
			"public":  true,
		}},
	{"start_maintenance", "A planned window for one client",
		map[string]any{
			"label":     LABEL,
			"minutes":   120,
			"starts_at": "2027-01-10T22:00:00Z",
			"note":      "Planned hosting migration",
			"public":    false,
		}},
	{"start_maintenance", "Every monitor in the account",
		map[string]any{"all": true, "minutes": 15}},
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func main() {
	pick := ""
	if len(os.Args) > 1 {
		pick = os.Args[1]
	}
	group := map[string]string{}
	for _, t := range tools {
		group[t.name] = t.group
	}
	want := map[string]string{"lookups": "lookup", "site": "site", "account": "account"}[pick]
	if group[pick] == "" && want == "" {
		for _, t := range tools {
			n := 0
			for _, e := range examples {
				if e.tool == t.name {
					n++
				}
			}
			fmt.Printf("%-24s %-8s examples: %d\n", t.name, t.group, n)
		}
		fmt.Println("\nRun: go run all_tools.go <tool> | lookups | site | account")
		return
	}
	var chosen []example
	for _, e := range examples {
		if e.tool == pick || group[e.tool] == want {
			chosen = append(chosen, e)
		}
	}
	for _, e := range chosen {
		_, set := os.LookupEnv("NOROXI_DOMAIN")
		if g := group[e.tool]; (g == "site" || g == "write") && !set {
			fmt.Fprintln(os.Stderr, "Set NOROXI_DOMAIN to a site you are allowed to check.")
			os.Exit(1)
		}
	}
	for _, e := range chosen {
		fmt.Printf("\n# %s: %s\n", e.tool, e.title)
		fmt.Println("  arguments:", clip(toJSON(e.arguments), 300))
		out, err := callTool(e.tool, e.arguments)
		if err != nil {
			fmt.Println("  refused:", err)
			continue
		}
		fmt.Println("  result:", clip(string(out), 500))
	}
}
