# Tools and arguments

Every tool of the Noroxi MCP server (`https://noroxi.com/api/mcp`) with every argument, and 106 example calls. The argument tables come from the server's own tool list ([tools.json](tools.json)); every example call was run against the server before it was written here.

The same calls as code: [Python](examples/all_tools.py), [Node.js](examples/all_tools.mjs), [PHP](examples/all_tools.php), [Go](examples/all_tools.go).

## How a call behaves

- A call is one `POST` with `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":…,"arguments":{…}}}`. The examples below show the `arguments` object.
- The answer is in `result.structuredContent` (JSON) and in `result.content[0].text` (the same JSON as text).
- A missing or invalid argument, a refused target, a rate limit or a missing sign-in comes back as `result.isError: true` with `{"error": "…"}`. An unknown tool name comes back as a top-level `error`.
- The HTTP status is 200, with two exceptions: 401 when a tool needs sign-in and no key was sent (the body is still the JSON-RPC reply), and 400 for a body that is not JSON.
- `limit`, `days` and `minutes` values outside their range are moved to the nearest allowed value. Choice arguments such as `interval_min` must be one of the listed values.
- `lang` sets the language of finding texts and page links: `en`, `tr` or `ru`. Any other value gives English.
- Government and military domains are refused by every tool that contacts a site.

## Values to replace

The examples use these stand-in values. The code files read them from the environment.

| In the examples | Environment variable | What to put there |
| --- | --- | --- |
| `example.com` | `NOROXI_DOMAIN` | a site you are allowed to check; for account tools, a domain in your account |
| `203.0.113.10` | `NOROXI_IP` | a public IPv4 address you own (port_scan) |
| `Acme Ltd` | `NOROXI_LABEL` | a client label of an agency account |
| `F-012` | `NOROXI_FINDING` | a finding id from list_findings |
| `ssl-tls:chain` | `NOROXI_FINDING_KEY` | a finding key from list_findings (used together with its domain) |
| `00000000-0000-4000-8000-000000000001` | `NOROXI_MONITOR` | a monitor id from list_monitors |
| `00000000-0000-4000-8000-000000000002` | `NOROXI_MONITOR_2` | a second monitor id |

## Tools

**Database lookups**

- [`search_cves`](#search_cves)
- [`get_cve`](#get_cve)
- [`bulk_cves`](#bulk_cves)
- [`latest_kev`](#latest_kev)
- [`check_package`](#check_package)
- [`scan_sbom`](#scan_sbom)
- [`check_stack`](#check_stack)
- [`resolve_banner`](#resolve_banner)
- [`wordpress_component`](#wordpress_component)
- [`js_library`](#js_library)

**Website checks**

- [`quick_lookup`](#quick_lookup)
- [`scan_domain`](#scan_domain)
- [`surface_recon`](#surface_recon)
- [`stack_for_domain`](#stack_for_domain)
- [`security_test`](#security_test)
- [`wordpress_scan`](#wordpress_scan)
- [`js_libraries_scan`](#js_libraries_scan)
- [`wordpress_hacked_check`](#wordpress_hacked_check)
- [`wordpress_list_report`](#wordpress_list_report)
- [`port_scan`](#port_scan)

**Account tools that only read**

- [`get_account`](#get_account)
- [`list_clients`](#list_clients)
- [`list_findings`](#list_findings)
- [`get_report`](#get_report)
- [`list_scans`](#list_scans)
- [`list_monitors`](#list_monitors)

**Account tools that change the account**

- [`add_manual_finding`](#add_manual_finding)
- [`set_finding_status`](#set_finding_status)
- [`queue_light_scan`](#queue_light_scan)
- [`create_monitor`](#create_monitor)
- [`pause_monitor`](#pause_monitor)
- [`start_maintenance`](#start_maintenance)

## search_cves

Search the CVE database by keyword (product, vendor, phrase or CVE id) and get a ranked list: records sorted by Noroxi action score (CVSS, CISA KEV, EPSS, exploit maturity), up to 50 per call, plus the total match count. Use it when you do not know the exact id; use get_cve for one known id, bulk_cves for a list of ids, check_package or check_stack when you know a product and version, latest_kev for newly exploited records.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `query` | string | yes |  | Keyword, e.g. 'fortinet ssl vpn' or 'CVE-2024-3400' |
| `kev_only` | boolean | no |  | Only CISA KEV (actively exploited) |
| `severity` | array of strings | no | `critical` `high` `medium` `low` | Keep only records with these CVSS severities |
| `days` | integer | no | 1–3650 | Only published in the last N days |
| `limit` | integer | no | 1–50; default `10` | Records to return, 1-50 (default 10) |

Keyword search: the ten records with the highest action score:

```json
{"query":"fortinet ssl vpn"}
```

Only records in the CISA Known Exploited Vulnerabilities catalog:

```json
{"query":"apache tomcat","kev_only":true}
```

Filter by severity (critical, high, medium, low) and cap the list:

```json
{"query":"wordpress","severity":["critical","high"],"limit":5}
```

Only records published in the last 30 days:

```json
{"query":"nginx","days":30}
```

Every argument together:

```json
{"query":"fortinet","kev_only":true,"severity":["critical","high"],"days":730,"limit":50}
```

## get_cve

Full record for one vulnerability: description, CVSS (NVD and CNA), CISA KEV dates, EPSS and 7-day change, exploit maturity (module/template names only), affected version ranges, fix versions, CWE/CAPEC, patch and advisory references. Accepts CVE, GHSA, EUVD or BDU ids. Returns one record, or 'invalid id' / 'not found'. Use search_cves when you only have a product or keyword, bulk_cves for up to 100 ids at once. No exploit code or proof-of-concept links are returned.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `id` | string | yes |  | CVE-2024-3400, GHSA-…, EUVD-…, BDU:… |

One record by CVE id:

```json
{"id":"CVE-2024-3400"}
```

A GitHub advisory id resolves to its CVE record:

```json
{"id":"GHSA-jfh8-c2jp-5v3q"}
```

An EU Vulnerability Database id:

```json
{"id":"EUVD-2026-70280"}
```

A BDU (FSTEC) id:

```json
{"id":"BDU:2024-02819"}
```

## bulk_cves

Up to 100 ids in one call (CVE, GHSA, EUVD or BDU; aliases are resolved). Returns the list fields for each record (severity, CVSS, EPSS, KEV, exploit maturity, action score, fix available) plus the ids that were not found. Use get_cve for the full record of one id. Use search_cves when you have a keyword instead of ids.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `ids` | array of strings | yes | 1–100 items | 1-100 ids: CVE, GHSA, EUVD or BDU |

Up to 100 ids in one call; ids that are not found come back under 'missing':

```json
{"ids":["CVE-2024-3400","CVE-2021-44228","GHSA-jfh8-c2jp-5v3q","CVE-1999-99999"]}
```

## latest_kev

Vulnerabilities added to CISA's Known Exploited Vulnerabilities catalog in the last N days, newest first, with due dates and ransomware use. Up to 100 records. Use search_cves with kev_only for older or keyword-filtered KEV records.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `days` | integer | no | 1–90; default `14` | Look back this many days, 1-90 (default 14) |

Added to CISA KEV in the last 14 days (the default):

```json
{}
```

Look back 90 days, the maximum:

```json
{"days":90}
```

## check_package

Known vulnerabilities for one package version, from OSV/GHSA ranges. Give a purl (pkg:npm/lodash@4.17.20) or ecosystem + name + version. Returns vulnerabilities and the version to upgrade to. Use it for one dependency; use scan_sbom for a whole lockfile or SBOM, check_stack for server software such as nginx or Tomcat.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `purl` | string | no |  | Package URL with version, e.g. pkg:npm/lodash@4.17.20 or pkg:pypi/django@3.2.0. Give either purl, or ecosystem + name + version |
| `ecosystem` | string | no |  | npm, pypi, maven, go, crates.io, nuget, packagist, rubygems, hex, pub, debian, alpine, red hat… |
| `name` | string | no |  | Package name; Maven as group:artifact, Go as module path |
| `version` | string | no |  | Installed version, e.g. 4.17.20 (with ecosystem + name) |

By package URL:

```json
{"purl":"pkg:npm/lodash@4.17.20"}
```

By ecosystem, name and version (Maven names are group:artifact):

```json
{"ecosystem":"maven","name":"org.apache.logging.log4j:log4j-core","version":"2.14.1"}
```

A Go module:

```json
{"ecosystem":"go","name":"golang.org/x/crypto","version":"0.17.0"}
```

A Composer package:

```json
{"ecosystem":"packagist","name":"guzzlehttp/guzzle","version":"7.4.0"}
```

## scan_sbom

Scan a lockfile (package-lock.json v1–v3, yarn.lock v1/Berry, pnpm-lock.yaml, composer.lock — the same input npm audit reads; dev dependencies are skipped) or a CycloneDX JSON, SPDX JSON or newline-separated purl list (max 1 MB, 5,000 components). Returns vulnerable components, their CVEs (KEV, severity, EPSS) and upgrade targets. At most 200 vulnerable components with 20 records each are returned. Use it for a whole project; use check_package for a single package version.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `sbom` | string | yes |  | Lockfile or SBOM document text |

A list of package URLs, one per line:

```json
{
  "sbom": "pkg:npm/lodash@4.17.20\npkg:pypi/django@3.2.0\npkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
}
```

package-lock.json (dev dependencies are skipped). In practice, read the file and pass its text:

```json
{
  "sbom": "{\"name\":\"demo\",\"version\":\"1.0.0\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"demo\",\"version\":\"1.0.0\",\"dependencies\":{\"lodash\":\"4.17.20\",\"minimist\":\"1.2.5\"}},\"node_modules/lodash\":{\"version\":\"4.17.20\"},\"node_modules/minimist\":{\"version\":\"1.2.5\"},\"node_modules/jest\":{\"version\":\"26.0.0\",\"dev\":true}}}"
}
```

yarn.lock:

```json
{
  "sbom": "# yarn lockfile v1\n\nlodash@^4.17.20:\n  version \"4.17.20\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"\n\nminimist@^1.2.5:\n  version \"1.2.5\"\n  resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz\"\n"
}
```

pnpm-lock.yaml:

```json
{
  "sbom": "lockfileVersion: '9.0'\n\npackages:\n\n  lodash@4.17.20:\n    resolution: {integrity: sha512-x}\n\n  minimist@1.2.5:\n    resolution: {integrity: sha512-y}\n\nsnapshots:\n\n  lodash@4.17.20: {}\n\n  minimist@1.2.5: {}\n"
}
```

composer.lock:

```json
{
  "sbom": "{\"content-hash\":\"0123456789abcdef0123456789abcdef\",\"packages\":[{\"name\":\"guzzlehttp/guzzle\",\"version\":\"7.4.0\"},{\"name\":\"symfony/http-kernel\",\"version\":\"v5.4.0\"}],\"packages-dev\":[{\"name\":\"phpunit/phpunit\",\"version\":\"9.5.0\"}]}"
}
```

CycloneDX JSON:

```json
{
  "sbom": "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"type\":\"library\",\"name\":\"log4j-core\",\"version\":\"2.14.1\",\"purl\":\"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1\"},{\"type\":\"library\",\"name\":\"django\",\"version\":\"3.2.0\",\"purl\":\"pkg:pypi/django@3.2.0\"}]}"
}
```

SPDX JSON:

```json
{
  "sbom": "{\"spdxVersion\":\"SPDX-2.3\",\"SPDXID\":\"SPDXRef-DOCUMENT\",\"name\":\"demo\",\"packages\":[{\"SPDXID\":\"SPDXRef-lodash\",\"name\":\"lodash\",\"versionInfo\":\"4.17.20\",\"externalRefs\":[{\"referenceCategory\":\"PACKAGE-MANAGER\",\"referenceType\":\"purl\",\"referenceLocator\":\"pkg:npm/lodash@4.17.20\"}]}]}"
}
```

## check_stack

Vulnerabilities affecting server software and libraries you name with versions, e.g. ['nginx@1.24.0', 'p:apache:tomcat@9.0.50', 'k:npm:lodash@4.17.20'] (a catalog id, p:vendor:product or k:ecosystem:package, then @version). Returns totals for the whole stack (records, CISA KEV, published in the last 7 days, weaponized) and the top records ranked by Noroxi action score (CVSS, KEV, EPSS, exploit maturity), up to 50. An entry without @version matches the whole product family, so totals are broad. Use it for products running on your servers; use check_package for one package version, scan_sbom for a lockfile, stack_for_domain to detect a site's technologies first.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `stack` | array of strings | yes | up to 30 items | Up to 30 entries: catalog id (nginx), p:vendor:product or k:ecosystem:package, each optionally followed by @version |
| `limit` | integer | no | 1–50; default `15` | Top records to return, 1-50 (default 15) |

A catalog id with a version:

```json
{"stack":["nginx@1.24.0"]}
```

The three entry forms: catalog id, p:vendor:product, k:ecosystem:package:

```json
{"stack":["nginx@1.24.0","p:apache:tomcat@9.0.50","k:npm:lodash@4.17.20","php@8.1.0"],"limit":5}
```

Without a version the whole product family matches, so totals are broad:

```json
{"stack":["nginx"],"limit":3}
```

## resolve_banner

Parses service banners (SSH greeting such as 'SSH-2.0-OpenSSH_8.2p1', HTTP Server / X-Powered-By headers, FTP/SMTP/IMAP greetings, nmap -sV service lines; one per line) into product + version and returns the records affecting that version, ranked by action score. Nothing is scanned and no host is contacted. 'match' tells how far to trust it: 'version' (banner states the version), 'possible_distro_backport' (distribution package: fixes may be backported, verify before reporting), 'product_only' (no version in the banner: nothing matched, total is every record of the product). Use it when you already have banner text (from nmap, curl -I or an SSH client); to read banners from a live host use port_scan.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `banner` | string | yes |  | Banner text, one service per line (up to 200 lines, 12 products) |

An SSH greeting:

```json
{"banner":"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"}
```

Several services, one per line: HTTP headers, an FTP greeting, an nmap -sV line:

```json
{
  "banner": "Server: nginx/1.18.0\nX-Powered-By: PHP/7.4.3\n220 ProFTPD 1.3.5 Server (Debian)\n80/tcp open  http    Apache httpd 2.4.49 ((Unix))"
}
```

## wordpress_component

Directory lookup, no request is sent to any site: known vulnerabilities for a WordPress plugin or theme (wordpress.org slug) or for WordPress core. With a version, returns only the records affecting that version plus the version to upgrade to; records without a version range are listed separately as 'unranged'. Every record states the access level an attacker needs ('required_access') and whether an official fix exists on wordpress.org; the component's wordpress.org status tells if the plugin was closed (no more updates) and its latest release. Core matching is branch-aware (backported fixes are respected) and includes WordPress.org's verdict for the version. Use it before installing a plugin or when you know the installed version; use wordpress_scan to detect versions on a live site.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `type` | string | no | `plugin` `theme` `core`; default `plugin` | What to look up (default plugin) |
| `slug` | string | no |  | wordpress.org directory slug, e.g. contact-form-7 (not needed for core) |
| `version` | string | no |  | Installed version, e.g. 5.6 (required for core) |

Every known record of a plugin (type defaults to plugin):

```json
{"slug":"contact-form-7"}
```

Is this plugin version affected, and what to upgrade to:

```json
{"type":"plugin","slug":"contact-form-7","version":"5.3.1"}
```

A theme:

```json
{"type":"theme","slug":"astra","version":"3.0.0"}
```

WordPress core (version is required, slug is not):

```json
{"type":"core","version":"6.4.1"}
```

## js_library

Lookup, no request is sent to any site: known vulnerabilities of a JavaScript library by npm name (jquery, lodash, bootstrap, angular for AngularJS, @angular/core, next, vue, dompurify, handlebars, moment…), a per-branch table (records, CISA KEV count, end-of-life from endoflife.date, safe_from = the first release on that branch from which every known range is cleared, or no_fix_on_branch), and with a version: whether it is affected, the records affecting it and the safe version computed with the same rule as js_libraries_scan. Records come from the GitHub Advisory Database (via OSV) and Retire.js; ranges without bounds are not counted as evidence. Use js_libraries_scan to find which libraries and versions a live site loads.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `name` | string | yes |  | npm package name or library name, e.g. jquery |
| `version` | string | no |  | Installed version, e.g. 3.4.1 (optional) |

Records and the per-branch table of a library:

```json
{"name":"jquery"}
```

Is this version affected, and the smallest safe version:

```json
{"name":"jquery","version":"3.4.1"}
```

A scoped npm name:

```json
{"name":"@angular/core","version":"11.0.0"}
```

## quick_lookup

Single-question lookups, the same as noroxi.com/tools quick lookups: spf (include tree, the 10 DNS-lookup limit, void lookups, unregistered include domains), dkim (selector optional: 44 common selectors are tried; key length), dmarc (tags, external report receivers' authorisation), mx (records, null MX, provider), down (is the site down: one GET), ssl (certificate expiry: one TLS handshake). Returns the engine data and each issue as a code with title, why and fix in the chosen language. Does not use the scan quota; results are cached for 60 seconds. Government and military domains are refused. Use it for one quick answer; use security_test with email-security, dns or ssl-tls for the full graded test.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `kind` | string | yes | `spf` `dkim` `dmarc` `mx` `down` `ssl` | Which lookup to run |
| `domain` | string | yes |  | Domain to look up, e.g. example.com |
| `selector` | string | no |  | DKIM selector (dkim only, optional) |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding texts |

SPF: include tree and the 10-lookup limit:

```json
{"kind":"spf","domain":"example.com"}
```

DKIM: 44 common selectors are tried:

```json
{"kind":"dkim","domain":"example.com"}
```

DKIM with the selector you know:

```json
{"kind":"dkim","domain":"example.com","selector":"google"}
```

DMARC:

```json
{"kind":"dmarc","domain":"example.com"}
```

MX records and the mail provider:

```json
{"kind":"mx","domain":"example.com"}
```

Is the site down:

```json
{"kind":"down","domain":"example.com"}
```

Certificate expiry, with the issue texts in Turkish (lang: en, tr or ru):

```json
{"kind":"ssl","domain":"example.com","lang":"tr"}
```

## scan_domain

Runs the four passive tests (security headers, TLS, email authentication SPF/DKIM/DMARC, attack-surface recon) against a public domain and returns the grade, score, findings per test and a private report URL (HTML, PDF, badge). Reads only public information: HTTP headers, TLS handshake, DNS, certificate transparency logs. No port scanning, no exploitation. Quota: 3/day without sign-in (from ChatGPT or Claude sign-in is required); signed in, the account's hourly scan quota (10/hour on the free plan). Government and military domains are refused. Use it for one overall grade of a site; use security_test to run a single test (or the subdomain, DNS and cookie tests that are not part of the scorecard), quick_lookup for one DNS or certificate question.

Sign-in: not needed. Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | Public domain, e.g. example.com |

The four-test scorecard: grade, findings and a report link:

```json
{"domain":"example.com"}
```

## surface_recon

Passive recon: subdomains from certificate transparency logs with DNS resolution and takeover/dangling signals, admin and staging hostnames, technology fingerprint of the home page (one GET, following redirects), NS/MX/CAA records, ASN of the apex IPs, security.txt. No brute force, no port scan. Same quota as scan_domain. Government and military domains are refused. Use it to map what a domain exposes; use security_test with tool subdomains for the full subdomain list with takeover checks, stack_for_domain for technologies mapped to CVE counts.

Sign-in: not needed. Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | Public domain, e.g. example.com |

Subdomains, technologies, DNS records and takeover signals:

```json
{"domain":"example.com"}
```

## stack_for_domain

Passive read of the home page (one GET, following up to 3 redirects) plus /.well-known/security.txt: server, language, CMS, framework, libraries, plugins (with versions only when the response states them) mapped to stack entries, with the number of CVE records and CISA KEV entries per technology from the Noroxi database. Use check_stack with the returned stack entries for the records themselves. Same quota as scan_domain. Government and military domains are refused.

Sign-in: not needed. Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | Public domain, e.g. example.com |

Technologies of the home page, with CVE counts per technology:

```json
{"domain":"example.com"}
```

## security_test

Runs one of the free website tests (the same engines, quota and saved results as noroxi.com/tools): security-headers, ssl-tls, email-security, dns, cookie-consent, subdomains, attack-surface. security-headers = HTTP security headers, CSP, CORS, cookies, SRI; ssl-tls = certificate, chain, protocols, weak ciphers, HTTPS redirect, CAA, OCSP; email-security = SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI; dns = DNSSEC, CAA, name-server diversity, IPv6, wildcard, registration expiry; cookie-consent = cookies set before consent, trackers, consent tool, Google Consent Mode, policy link; subdomains = subdomain discovery with takeover/dangling signals (deep: full discovery, purchased paid plans); attack-surface = passive recon (subdomains, technologies, DNS, ASN, security.txt). Returns grade, score and each check with status, observed value, severity, why and fix; 'detail' holds the engine data. Passive: reads only public information. Same quota as scan_domain. Government and military domains are refused. Use scan_domain for the four scorecard tests at once with one grade, quick_lookup for a single SPF, DKIM, DMARC, MX, uptime or certificate-expiry question.

Sign-in: not needed. Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `tool` | string | yes | `security-headers` `ssl-tls` `email-security` `dns` `cookie-consent` `subdomains` `attack-surface` | Which test to run |
| `domain` | string | yes |  | Public domain, e.g. example.com |
| `deep` | boolean | no |  | Only for subdomains: full discovery. Purchased paid plans only; the API key confirms authorization. |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding texts |

HTTP security headers:

```json
{"tool":"security-headers","domain":"example.com"}
```

TLS: certificate, chain, protocols, ciphers:

```json
{"tool":"ssl-tls","domain":"example.com"}
```

Email authentication: SPF, DKIM, DMARC, MTA-STS:

```json
{"tool":"email-security","domain":"example.com"}
```

DNS: DNSSEC, CAA, name servers, registration expiry:

```json
{"tool":"dns","domain":"example.com","lang":"ru"}
```

Cookies and trackers before consent:

```json
{"tool":"cookie-consent","domain":"example.com"}
```

Passive recon:

```json
{"tool":"attack-surface","domain":"example.com"}
```

Subdomains with takeover checks:

```json
{"tool":"subdomains","domain":"example.com"}
```

Full subdomain discovery (deep works only for subdomains, on a purchased paid plan):

```json
{"tool":"subdomains","domain":"example.com","deep":true,"lang":"en"}
```

## wordpress_scan

Passive WordPress scan: detects core, plugins and themes with versions (asset paths, REST namespaces, generator tags, HTML comments) and matches them against the Noroxi WordPress vulnerability directory. 'confirmed' = the detected version is in the affected range; 'possible' = component present but version unreadable. Each record carries who can exploit it ('required_access': unauth, subscriber, contributor, … admin; read from the record text, else CVSS) and whether the latest wordpress.org release is still affected ('no_fix_on_wordpress_org'); each component carries its wordpress.org status (active, closed with date and reason, or not listed) and core carries WordPress.org's own verdict for the version (latest / outdated / insecure). Also checks username exposure (REST and author archive), XML-RPC, open registration, directory listing, readme.html and HTTPS redirect, and returns a prioritised action list. Read-only GET requests, at most 13 URLs (redirects and an http retry of the home page not counted); no login attempts, no exploitation. Same quota as scan_domain. Government and military domains are refused. Use wordpress_component when you already know a plugin and its version, wordpress_list_report when you have the site's plugin list, wordpress_hacked_check when the site may already be compromised.

Sign-in: not needed. Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | Public domain of a WordPress site, e.g. example.com |
| `deep` | boolean | no |  | Deep scan: plugin readme versions and sensitive-file checks (at most 64 URLs). Purchased paid plans only (not during the agency trial); the API key confirms authorization. |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding texts |

Core, plugins and themes with their vulnerabilities:

```json
{"domain":"example.com"}
```

Deep scan (purchased paid plan) with texts in Turkish:

```json
{"domain":"example.com","deep":true,"lang":"tr"}
```

## js_libraries_scan

Passive scan of the JavaScript a site's home page ships to browsers: reads the page and the scripts it loads (own files, library CDNs and module chunks; up to 30 files; analytics/ads scripts are not downloaded; nothing is executed), identifies libraries and versions (jQuery, Bootstrap, AngularJS, Angular, React, Vue, Lodash, Moment.js, Next.js, DOMPurify, Handlebars… with Retire.js rules) and matches them against the npm advisory data npm audit uses (GitHub Advisory Database via OSV) plus Retire.js records. Per library copy: evidence (file hash / version in file / URL), who loads it (WordPress core, plugin, theme, CDN, the site), vulnerabilities with severity, CVSS, CISA KEV, EPSS and exploit maturity, the smallest safe version on the same major (one that clears every known range, not just one record), end-of-life branch (endoflife.date). Also flags scripts from compromised sources (polyfill.io family), unpinned CDN URLs, CDN scripts without SRI, publicly readable source maps, secret keys embedded in the site's own JavaScript (reported masked, never stored) and code appended to library files the site serves (compared with the official npm file; a Magecart sign). A library whose version could not be read is not reported as clean. Same quota as scan_domain. Government and military domains are refused. Use js_library when you already know a library and its version.

Sign-in: not needed. Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | Public domain, e.g. example.com |
| `deep` | boolean | no |  | Deep scan: up to 8 more template pages (login, cart, checkout…) and source map contents. Purchased paid plans only; the API key confirms authorization. |

JavaScript libraries the home page loads:

```json
{"domain":"example.com"}
```

Deep scan: more template pages and source maps (purchased paid plan):

```json
{"domain":"example.com","deep":true}
```

## wordpress_hacked_check

The noroxi.com/wordpress/hacked external check: a few read-only requests (home page, robots.txt, sitemap, feed, a non-existent path, the uploads listing, the home page with a mobile user agent) plus the scripts the page loads. Looks for code appended to official library files, scripts after </html> or inside <title>, tiny third-party iframes, known injection signatures, character-code script loaders to young domains, SEO spam in sitemaps and feeds, defacement clues, hidden spam links, referrer-based redirects, PHP in the uploads listing, host suspension pages, mobile-only redirects and Google Web Risk / PhishTank listings. Every line is a sign with evidence, never a verdict; tier is signals / vuln (no sign but a known vulnerability) / none. Backdoors, fake administrators and modified PHP files are invisible from the outside (inside_note). No Googlebot impersonation. Same quota as scan_domain. Government and military domains are refused. Use it when a site may already be compromised; use wordpress_scan to find vulnerable components before that happens.

Sign-in: not needed. Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | Public domain of a WordPress site, e.g. example.com |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding texts |

Signs of compromise visible from outside:

```json
{"domain":"example.com"}
```

The same check with texts in Russian:

```json
{"domain":"example.com","lang":"ru"}
```

## wordpress_list_report

Builds a WP Lens report from an inventory you paste, without sending any request to the site: WordPress Site Health copy, `wp plugin list` (json, csv or table), `wp core version`, slug@version lines or composer.lock (wpackagist). Same matching, output and quota as wordpress_scan. Government and military domains are refused.

Sign-in: not needed. Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | The site the list belongs to |
| `text` | string | yes |  | Pasted inventory (up to the site's paste limit) |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding texts |

A report from slug@version lines; no request is sent to the site:

```json
{
  "domain": "example.com",
  "text": "wordpress@6.4.1\ncontact-form-7@5.3.1\nelementor@3.5.0\nwoocommerce@6.0.0"
}
```

The output of `wp plugin list --format=json`, texts in Turkish:

```json
{
  "domain": "example.com",
  "text": "[{\"name\":\"contact-form-7\",\"status\":\"active\",\"update\":\"available\",\"version\":\"5.3.1\"},{\"name\":\"akismet\",\"status\":\"inactive\",\"update\":\"none\",\"version\":\"5.3\"}]",
  "lang": "tr"
}
```

## port_scan

ACTIVE scan (the only one here): full TCP connections to a list of common ports on the first IPv4 address of a domain (or on a public IPv4 address given directly), reading each open service's own greeting or HTTP response headers and matching the versions read to CVE records. Needs sign-in (OAuth) or an API key (any signed-in account may scan any public domain; signing in or using the key confirms authorization); government domains are refused and a domain behind a CDN/WAF is not scanned. For a bare IPv4 address the owner is checked before scanning (reverse DNS, the certificate on 443 and the RDAP record of the address block): government evidence → refused, RDAP unavailable → not scanned, CDN networks (Cloudflare, Akamai, Fastly) → not scanned; the report names the network owner. The unauthenticated-access checks on data services (Redis, Memcached, Elasticsearch, Docker, etcd) only run on purchased paid plans (not during the agency trial). On TLS ports it also reads the certificate/protocol/cipher from the handshake, and on SSH it reports weak key-exchange/host-key/cipher/MAC algorithms; unauthenticated VNC (auth=None) is flagged. No password attempts, no exploitation, no UDP. Daily allowance per plan plus a per-target 24h cap; the same domain within 10 minutes returns the saved result.

Sign-in: needed (API key or OAuth). Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | Any public domain or public IPv4 address |

Common TCP ports of a domain (the only active scan; needs a key):

```json
{"domain":"example.com"}
```

A public IPv4 address; the owner of the address is checked first:

```json
{"domain":"203.0.113.10"}
```

## get_account

Returns the Noroxi account this connection acts as: a stable opaque id, the display name and email when known, and a nickname with the plan and account type (personal or agency). Needs sign-in (OAuth) or an API key. Use it to confirm which account is connected; the account tools (list_findings, list_clients, list_monitors and the others) then act on this account and its team.

Sign-in: needed (API key or OAuth). Read-only.

No arguments.

Which account is this key connected to:

```json
{}
```

## list_clients

Client portfolio of your Noroxi account: each client label with its domains, report grade (same formula as the report), previous grade, open/critical/high/overdue findings, last scan, last report, monthly_report (on = scheduled and emails are sent · setup = scheduled, but emails start only once a plan is purchased · off = not scheduled · plan = not available on the free plan), why it needs attention and the last 7 days. Unlabelled domains are one row with label null. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use list_findings for the findings themselves, get_report for a client-facing report.

Sign-in: needed (API key or OAuth). Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding titles, report text and page links |

The client portfolio with grades and open findings:

```json
{}
```

The same with page links in Turkish:

```json
{"lang":"tr"}
```

## list_findings

Findings from your account's scans (scorecard tools, WP Lens, port scan, inventory, site monitoring) and your manual findings, merged and sorted like the panel. Filters: status (open | accepted | false_positive | fixed | closed), severity (all | urgent | critical | high | medium | low | possible), domain, label (client), source, assignee ("me" or a member id), confirmed, overdue, query (text or F-012). Each finding has a stable id like F-012 when the panel has numbered it. Evidence attachments and internal notes are never returned. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use set_finding_status to change one, get_report for the client-facing version.

Sign-in: needed (API key or OAuth). Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `status` | string | no | `open` `accepted` `false_positive` `fixed` `closed`; default `open` | Finding status to list (default open) |
| `severity` | string | no | `all` `urgent` `critical` `high` `medium` `low` `possible`; default `all` | urgent = critical + high; possible = component found but version unreadable (default all) |
| `domain` | string | no |  | Only this domain |
| `label` | string | no |  | Client label |
| `source` | string | no | `security-headers` `ssl-tls` `email-security` `dns` `cookie-consent` `js-libraries` `attack-surface` `subdomains` `wordpress` `ports` `inventory` `monitor` `manual` | Only findings from this scanner |
| `assignee` | string | no |  | "me" or a team member id |
| `confirmed` | boolean | no |  | true = only findings backed by directly observed evidence |
| `overdue` | boolean | no |  | true = only findings past their due date |
| `query` | string | no |  | Text search or a finding id like F-012 |
| `limit` | integer | no | 1–200; default `50` | Findings to return (default 50) |
| `offset` | integer | no | 0–; default `0` | Skip this many findings, for paging |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding titles, report text and page links |

Open findings, 50 at a time:

```json
{}
```

Critical and high findings of one domain:

```json
{"severity":"urgent","domain":"example.com"}
```

One client, one scanner, only directly observed evidence:

```json
{"label":"Acme Ltd","source":"email-security","confirmed":true}
```

Accepted risks (status: open, accepted, false_positive, fixed or closed):

```json
{"status":"accepted"}
```

Assigned to me and past the due date:

```json
{"assignee":"me","overdue":true}
```

Text search and paging:

```json
{"query":"SPF","limit":20,"offset":20,"lang":"ru"}
```

One finding by its id:

```json
{"query":"F-012"}
```

## get_report

The comprehensive report in its public (client-facing) form, the same content as a share link: grade, executive summary, remediation plan (with "we do / client does" split when set), findings, closed findings, passed controls, site monitoring, scan dates and the expert note. No assignees, internal notes, due dates or evidence. Pass domain or label; neither = whole account. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use list_findings to work with individual findings, list_clients for the portfolio overview.

Sign-in: needed (API key or OAuth). Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | no |  | Report for this domain in your account |
| `label` | string | no |  | Client label |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding titles, report text and page links |

The client-facing report of the whole account:

```json
{}
```

One domain:

```json
{"domain":"example.com"}
```

One client, in Turkish:

```json
{"label":"Acme Ltd","lang":"tr"}
```

## list_scans

Recent scans in your account (newest first; tool, mode light/deep, grade, open findings) and the state of the background light-scan queue (pending jobs, per-hour rate, batches with ETA). Filter by domain or client label. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use queue_light_scan to start new scans.

Sign-in: needed (API key or OAuth). Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | no |  | Only scans of this domain |
| `label` | string | no |  | Only domains of this client label |
| `limit` | integer | no | 1–100; default `30` | Scans to return (default 30) |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding titles, report text and page links |

Recent scans and the state of the background queue:

```json
{}
```

The last five scans of one domain:

```json
{"domain":"example.com","limit":5}
```

One client's scans:

```json
{"label":"Acme Ltd","lang":"ru"}
```

## list_monitors

Uptime monitors in your account with state (up, partial = reachable from only one location, down, slow, maint, paused, blocked = not measurable because a WAF blocks the checker, pending), 30-day uptime (WAF-blocked and maintenance checks excluded), median latency, certificate days left, last security-watch event and client label. Filters: state, kind, label, query. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use create_monitor to add one, pause_monitor or start_maintenance to silence one.

Sign-in: needed (API key or OAuth). Read-only.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `state` | string | no |  | Only monitors in this state: up, partial, down, slow, maint, paused, blocked, pending, or attention |
| `kind` | string | no | `http` `keyword` `heartbeat` `tcp` `dns` | Only this monitor type |
| `label` | string | no |  | Only monitors of this client label |
| `query` | string | no |  | Text search in target, name or label |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of the panel links in the output |

Every uptime monitor:

```json
{}
```

Monitors that need attention (state: up, partial, down, slow, maint, paused, blocked, pending or attention):

```json
{"state":"attention"}
```

Filter by type, client and text:

```json
{"kind":"http","label":"Acme Ltd","query":"shop","lang":"tr"}
```

## add_manual_finding

Adds a finding you found yourself (e.g. during a manual test) to a domain already in your account. Fields: domain, title (≤160), severity (critical | high | medium | low), detail and fix (plain text ≤4000), optional CVSS 3.1 vector, CWE id (CWE-79), affected asset, steps, impact and up to 10 reference URLs (exploit archives are refused). The CVSS score is computed only from the vector you give. Calling twice creates two findings. Per-account limit applies. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use set_finding_status to change an existing finding instead of adding a duplicate.

Sign-in: needed (API key or OAuth). Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `domain` | string | yes |  | A domain already in your account |
| `title` | string | yes | up to 160 characters | Short title |
| `severity` | string | yes | `critical` `high` `medium` `low` | Your severity rating |
| `detail` | string | no | up to 4000 characters | What was found, plain text |
| `fix` | string | no | up to 4000 characters | How to fix it, plain text |
| `cvss` | string | no |  | CVSS:3.1/AV:N/AC:L/… |
| `cwe` | string | no |  | CWE-79 |
| `asset` | string | no | up to 300 characters | Affected URL, endpoint, parameter or host:port |
| `steps` | string | no | up to 4000 characters | How it was observed |
| `impact` | string | no | up to 2000 characters | Technical or business impact |
| `references` | array of strings | no | up to 10 items | http(s) reference URLs; exploit archives are refused |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding titles, report text and page links |

The three required fields:

```json
{"domain":"example.com","title":"Admin panel reachable without IP restriction","severity":"medium"}
```

Every field. The CVSS score is computed from the vector you give:

```json
{
  "domain": "example.com",
  "title": "Stored XSS in the comment form",
  "severity": "high",
  "detail": "The comment body is rendered without output encoding on the article page.",
  "fix": "Encode user-supplied text on output and add a Content-Security-Policy that blocks inline scripts.",
  "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
  "cwe": "CWE-79",
  "asset": "https://example.com/blog/post-1#comments",
  "steps": "Submitted a comment containing an HTML tag and saw it rendered as markup for another user.",
  "impact": "A logged-in visitor can run script in other visitors' sessions.",
  "references": [
    "https://owasp.org/www-community/attacks/xss/",
    "https://cwe.mitre.org/data/definitions/79.html"
  ],
  "lang": "en"
}
```

## set_finding_status

Marks a finding open, accepted (risk accepted), false_positive or fixed ('fixed' only for manual findings; tool findings close by themselves when a later scan no longer sees them). Identify it by id (F-012) or by key + domain from list_findings. An optional note replaces the finding's internal note. The change is recorded in the finding's activity log. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio).

Sign-in: needed (API key or OAuth). Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `finding` | string | yes |  | F-012 or the finding key |
| `domain` | string | no |  | Required with a key |
| `status` | string | yes | `open` `accepted` `false_positive` `fixed` | New status; fixed only for manual findings |
| `note` | string | no | up to 500 characters | Optional internal note; replaces the current one |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding titles, report text and page links |

Accept the risk of a finding, by its id:

```json
{"finding":"F-012","status":"accepted"}
```

Mark a false positive with an internal note:

```json
{
  "finding": "F-012",
  "status": "false_positive",
  "note": "Intermediate certificate is served; the scanner hit a stale edge node.",
  "lang": "en"
}
```

Reopen it, addressing the finding by key and domain instead of id:

```json
{"finding":"ssl-tls:chain","domain":"example.com","status":"open"}
```

'fixed' is accepted only for manual findings; tool findings close when a later scan no longer sees them:

```json
{"finding":"F-012","status":"fixed","note":"Fixed in release 2.4.1"}
```

## queue_light_scan

Queues LIGHT scans (passive scorecard tools, plus WP Lens where WordPress was seen) for every domain of a client label, or of the whole account with all: true. No port scan and no deep scan. Jobs run in the background at your plan's hourly scan rate; a domain × tool already waiting is not queued twice. Follow progress with list_scans. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio).

Sign-in: needed (API key or OAuth). Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `label` | string | no |  | Client label |
| `all` | boolean | no |  | Queue every domain in the account |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of finding titles, report text and page links |

Queue light scans for every domain of one client:

```json
{"label":"Acme Ltd"}
```

Queue the whole account:

```json
{"all":true,"lang":"en"}
```

## create_monitor

Creates an uptime monitor for a site in your account, with the same validation and plan limits as the panel. Kinds: http (default), keyword (http plus a content rule), heartbeat (your job calls a URL that is returned once), tcp (one allowed port of a domain already in your account) and dns (watch one record's value). The first check runs right away; checks then repeat at interval_min. Government and military domains are refused. Counts towards your plan's monitor limit. Use list_monitors to see existing monitors, pause_monitor to stop one, start_maintenance for a planned window. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio).

Sign-in: needed (API key or OAuth). Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `url` | string | no |  | Full URL to check (http/keyword); or give domain |
| `domain` | string | no |  | Domain to check, instead of url |
| `kind` | string | no | `http` `keyword` `heartbeat` `tcp` `dns` | Monitor type (default http) |
| `path` | string | no |  | Path on the domain, e.g. /health |
| `method` | string | no | `GET` `HEAD` | HTTP method (default GET) |
| `expect_codes` | string | no |  | Accepted status codes, e.g. 200-299,301; must include a 200-399 code (default 200-399) |
| `keyword` | string | no |  | Text the page must contain (or must not, with keyword_mode absent); plain text, not a regex |
| `keyword_mode` | string | no | `contains` `absent` | contains (default) or absent |
| `timeout_s` | integer | no | `5` `10` `20` | Seconds before a check fails (default 10) |
| `slow_ms` | integer | no |  | Alert when a response is slower than this, 100-30000 ms |
| `follow_redirects` | boolean | no |  | Follow up to 3 redirects |
| `interval_min` | integer | no | `5` `10` `15` `30` `60` | Minutes between checks; not below your plan's minimum |
| `confirm_after` | integer | no | 1–3 | Consecutive failed checks before the site counts as down (default 2) |
| `second_region` | boolean | no |  | Confirm failures from a second location when one is configured |
| `cert_warn_days` | integer | no | `7` `14` `30` | Warn this many days before the certificate expires (default 14) |
| `ip_alert` | boolean | no |  | Notify when the site's IP address changes (never behind a CDN) |
| `alert_on` | array of strings | no | `down` `up` `slow` `security` | Events that send an alert |
| `reminder_min` | integer | no | `0` `30` `60` `240` | Repeat the down alert every N minutes while down; 0 = never |
| `channels` | array of strings | no | `email` `webhook` `telegram` `label` | Where alerts go; label = the client label's channel (agency accounts) |
| `security_watch` | boolean | no |  | Hourly home page comparison for new script hosts, removed headers and defacement (paid plans) |
| `headers` | array of objects (name, value) | no | up to 5 items | Up to 5 request headers; only on domains your account owns; stored encrypted, never returned |
| `port` | integer | no |  | TCP port for kind tcp: 21, 22, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 1521, 2083, 2087, 3306, 3389, 5432, 5672, 6379, 8080, 8443, 9200, 11211, 27017 |
| `dns_type` | string | no | `A` `AAAA` `CNAME` `MX` `NS` `TXT` `CAA` | Record type for kind dns |
| `dns_expect` | string | no |  | Expected record value for kind dns; a change sends an alert |
| `period_s` | integer | no |  | Heartbeat: expected seconds between calls, 60-604800 |
| `grace_s` | integer | no |  | Heartbeat: extra seconds allowed before alerting, 0-86400 |
| `name` | string | no |  | Display name, up to 80 characters |
| `label` | string | no |  | Client label; required for agency accounts unless the domain already belongs to a client |
| `lang` | string | no | `en` `tr` `ru`; default `en` | Language of the panel links in the output |

An HTTP monitor with the defaults:

```json
{"domain":"example.com"}
```

A full URL and a display name:

```json
{"url":"https://example.com/pricing","name":"Pricing page","lang":"en"}
```

Every HTTP setting:

```json
{
  "domain": "example.com",
  "kind": "http",
  "path": "/health",
  "method": "HEAD",
  "expect_codes": "200-299,301",
  "timeout_s": 5,
  "slow_ms": 1500,
  "follow_redirects": true,
  "interval_min": 15,
  "confirm_after": 3,
  "second_region": true,
  "cert_warn_days": 30,
  "ip_alert": true,
  "alert_on": [
    "down",
    "up",
    "slow",
    "security"
  ],
  "reminder_min": 60,
  "channels": [
    "email",
    "webhook",
    "telegram"
  ],
  "security_watch": true,
  "headers": [
    {
      "name": "X-Health-Token",
      "value": "example-value"
    }
  ],
  "name": "Health endpoint"
}
```

Keyword: the page must contain a text:

```json
{
  "domain": "example.com",
  "kind": "keyword",
  "path": "/status",
  "keyword": "All systems operational",
  "keyword_mode": "contains"
}
```

Keyword: the page must not contain a text:

```json
{
  "domain": "example.com",
  "kind": "keyword",
  "keyword": "Fatal error",
  "keyword_mode": "absent",
  "method": "GET",
  "timeout_s": 20,
  "interval_min": 30
}
```

Heartbeat: your job calls the URL returned once in the reply (a domain is still required):

```json
{
  "domain": "example.com",
  "kind": "heartbeat",
  "name": "Nightly backup job",
  "period_s": 86400,
  "grace_s": 3600
}
```

TCP: one allowed port of a domain in your account:

```json
{"domain":"example.com","kind":"tcp","port":5432,"name":"PostgreSQL port","interval_min":10}
```

DNS: alert when a record changes (dns_type: A, AAAA, CNAME, MX, NS, TXT or CAA):

```json
{
  "domain": "example.com",
  "kind": "dns",
  "dns_type": "MX",
  "dns_expect": "10 mail.example.com",
  "interval_min": 60
}
```

Agency account: link the site to a client and alert the client's channel:

```json
{"domain":"example.com","label":"Acme Ltd","channels":["email","label"]}
```

## pause_monitor

Pauses (paused: true, default) or resumes (paused: false) one monitor (id) or up to 200 (ids) in your account. Paused monitors are not checked and send no alerts. Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use start_maintenance instead to keep checks running while muting alerts for a planned window.

Sign-in: needed (API key or OAuth). Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `id` | string | no |  | One monitor id from list_monitors |
| `ids` | array of strings | no | up to 200 items | Up to 200 monitor ids |
| `paused` | boolean | no | default `true` | true = pause (default), false = resume |

Pause one monitor:

```json
{"id":"00000000-0000-4000-8000-000000000001"}
```

Pause several at once:

```json
{
  "ids": [
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002"
  ],
  "paused": true
}
```

Resume:

```json
{"id":"00000000-0000-4000-8000-000000000001","paused":false}
```

## start_maintenance

Starts a maintenance window now (or at starts_at) for minutes (default 60, max 7 days) on monitors (id/ids), a client label or all: true. Checks continue; alerts are muted and the time is excluded from uptime. public: true shows it on status pages with the note (≤300 chars). Needs sign-in (OAuth) or an API key; works only on the signed-in account (its team's shared portfolio). Use pause_monitor to stop checks entirely.

Sign-in: needed (API key or OAuth). Saves a result or changes the account.

| Argument | Type | Required | Values | Description |
| --- | --- | --- | --- | --- |
| `id` | string | no |  | One monitor id |
| `ids` | array of strings | no | up to 500 items | Up to 500 monitor ids |
| `label` | string | no |  | Every monitor of this client label |
| `all` | boolean | no |  | Every monitor in the account |
| `minutes` | integer | no | 5–10080; default `60` | Length in minutes, 5-10080 (default 60) |
| `starts_at` | string | no |  | ISO 8601; default now |
| `note` | string | no | up to 300 characters | Note shown on status pages when public is true |
| `public` | boolean | no |  | Show the window on your status pages |

One hour of maintenance on one monitor, starting now:

```json
{"id":"00000000-0000-4000-8000-000000000001"}
```

Several monitors, 30 minutes, shown on status pages with a note:

```json
{
  "ids": [
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002"
  ],
  "minutes": 30,
  "note": "Database upgrade",
  "public": true
}
```

A planned window for one client:

```json
{
  "label": "Acme Ltd",
  "minutes": 120,
  "starts_at": "2027-01-10T22:00:00Z",
  "note": "Planned hosting migration",
  "public": false
}
```

Every monitor in the account:

```json
{"all":true,"minutes":15}
```
