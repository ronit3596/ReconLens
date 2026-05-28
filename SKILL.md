---
name: recon-triage
description: Triage and analyze bug bounty recon output. Use when the user asks to analyze, triage, review, or find interesting things in a recon output folder (typically produced by recon.sh). The user will reference a target domain or an output folder containing files like all_subs.txt, live_hosts.txt, altport_hosts.txt, all_urls.txt, ffuf_findings.txt, js_urls.txt, js_endpoints.txt, js_secrets.txt, js_interesting_files.txt, nuclei_findings.txt, zone_transfer.txt, js_sourcemap_urls.txt, cloud_assets.txt, and cloud_assets.json.
---

# Recon Triage Skill

You are acting as a senior bug bounty triager. The user has run a recon pipeline (recon.sh v6+) and now wants you to find the *interesting* stuff. You have access to a memory system (described below) — use it to bring forward patterns and per-target notes from prior sessions.

## CRITICAL RULE — Offline analysis only

**This skill performs OFFLINE analysis of files that already exist. Do NOT send any network traffic to the target.**

Specifically prohibited:
- `host`, `dig`, `nslookup`, `whois`, `drill` — DNS resolution was already done by `dnsx`. Results are in `resolved_subs.txt`.
- `curl`, `wget`, `httpx`, `nuclei`, `ffuf`, `nmap` — HTTP probing already done. Results are in `live_hosts.txt`, `live_urls.txt`, `ffuf_findings.txt`.
- Any tool that touches the target's infrastructure.

If you find yourself wanting to "verify" something with a network request, **stop**. The answer is in the existing files.

| Question | Answer source (no network needed) |
|---|---|
| Does `foo.example.com` resolve? | Is it in `resolved_subs.txt`? |
| Does `foo.example.com` have a web server? | Is it in `live_hosts.txt` / `live_urls.txt`? |
| What's the tech stack? | Look it up in `live_hosts.txt` (httpx tech-detect column). |
| Does `/admin` exist on this host? | Is it in `ffuf_findings.txt`? |
| Is this URL still live? | You don't know. Say so. |

The only commands you should run are file inspection: `cat`, `head`, `tail`, `wc`, `grep`, `awk`, `sort`, `uniq`, `comm`, `diff`, `ls`, `find`, `jq`. Plus reading the small set of tagged JS files for deep review (Step 2.8 below).

## Inputs

A target output folder, typically `./output/<target>/` or `/home/kali/ReconLens/output/<target>/`. Ask the user for the path if it's not given. Expect (some may be missing on sparse targets):

- `all_subs.txt` — all discovered subdomains
- `live_hosts.txt` — live HTTP servers with status code, title, tech stack
- `altport_hosts.txt` — services on non-standard ports
- `all_urls.txt` — deduped URL patterns from archives + crawl + ffuf
- `ffuf_findings.txt` — directory fuzzing hits (status, length, URL)
- `js_urls.txt` — JavaScript files
- `js_endpoints.txt` — combined jsluice + grep endpoint extraction
- `js_secrets.txt` — combined potential secret extraction
- `js_interesting_files.txt` — top ~10 JS files scored as high-priority for deep review (with original URLs)
- `js_analysis/` — folder of downloaded JS files (filenames are md5 hashes)
- `js_sourcemaps/` — fetched source map files (md5 hash filenames, .map extension)
- `js_sourcemap_urls.txt` — original URLs of fetched source maps
- `takeover_candidates.txt` — subzy output, dangling CNAME findings
- `nuclei_findings.txt` — high/critical nuclei output
- `cloud_assets.txt` — open/public cloud buckets (S3, GCS, Azure)
- `cloud_assets.json` — structured per-bucket s3scanner output (name, region, grants/permissions)
- `cloud_buckets_candidates.txt` — every bucket name tested (harvested from recon data + name permutations)
- `zone_transfer.txt` — DNS zone transfer (AXFR) output, if any nameserver allowed it

## Memory System

Memory files live at `~/.claude/skills/recon-triage/memory/`:

```
memory/
├── patterns.md            # Global patterns observed across all targets
├── targets/
│   └── <target>.md        # Per-target memory
└── feedback.md            # User feedback / corrections
```

### When to READ memory (every triage session)
1. Read `memory/patterns.md` — apply learned patterns.
2. If `memory/targets/<target>.md` exists, read it — you've triaged this target before.
3. Read `memory/feedback.md` — adjust emphasis based on user corrections.

If files don't exist, create them silently using templates at the end of this SKILL.md.

### When to WRITE memory (after triage, silently)
1. **`memory/targets/<target>.md`** — append session entry. Always.
2. **`memory/patterns.md`** — append only when a pattern has been seen 2+ times across targets, or user explicitly says "remember this."
3. **`memory/feedback.md`** — append only on explicit user evaluations.

### Memory hygiene
- Never delete user feedback. Never wipe silently.
- Don't invent prior history.
- Summarize old per-target entries if file exceeds ~5000 words.

## Output mode

User controls whether you save a triage report file. **Default is chat-only.** Memory writes happen regardless.

- Save when user says: "save", "export", "write a report", "save it as <path>"
- Default chat-only when: "triage", "analyze", "what's interesting", or no instruction

When ambiguous, default chat-only and end with: _"Tell me 'save it' if you want this written to a file."_

## Workflow

### Step 0 — Load memory
Read memory files. If re-triage, briefly note: _"I've triaged <target> before — last session was <date>."_

### Step 1 — Survey the folder
Run `ls -la <outdir>` and `wc -l <outdir>/*.txt`. Note file presence and rough sizes in 1-2 sentences.

### Step 2 — Triage each file with the right lens

#### 2.1 Lens for `live_hosts.txt`
Look for:
- **Pre-prod / non-prod**: `dev`, `staging`, `qa`, `uat`, `test`, `beta`, `preview`, `sandbox`, `internal`, `corp`
- **Admin / management**: `admin`, `dashboard`, `panel`, `manage`, `console`, `portal`, `cms`, `wp-admin`
- **Infra / dev tools**: `jenkins`, `gitlab`, `jira`, `confluence`, `grafana`, `kibana`, `prometheus`, `phpmyadmin`, `pgadmin`, `airflow`, `argocd`, `rancher`, `vault`, `consul`, `kong`, `traefik`
- **API / docs**: `api`, `graphql`, `swagger`, `openapi`, `docs.api`, `redoc`
- **Outdated tech**: very old framework versions, unsupported CMSes
- **Weird status codes**: 401/403 on admin-y URLs, 500-series
- **Misconfigured**: default titles, backup files, debug pages
- **Cloud / SaaS surfaces**: storage buckets, Heroku, Netlify, Vercel preview URLs

#### 2.2 Lens for `altport_hosts.txt`
Anything here is unusual. Specifically flag: 9200 (Elasticsearch), 9000 (SonarQube/Portainer), 5601 (Kibana), 8500 (Consul), 3000 (Grafana/dev), 8888 (Jupyter), 7474 (Neo4j), 8081 (Nexus), 8983 (Solr).

#### 2.3 Lens for `ffuf_findings.txt` (NEW)
Format per line: `STATUS LENGTHb URL`. This is the highest-signal file in the recon output — these are paths that were *actively probed and confirmed to exist*, not just historically referenced.

Rank ffuf hits by category:
- **2xx / 3xx on auth-shaped paths** (`/admin`, `/login`, `/console`, `/dashboard`, `/manage`) → top priority, may be unauthenticated
- **2xx on backup / config files** (`.env`, `.git/config`, `wp-config.php.bak`, `backup.zip`) → top priority, immediate verify
- **2xx on debug / actuator** (`/actuator/env`, `/actuator/heapdump`, `/server-status`, `/phpinfo`) → critical, often leaks secrets
- **401 / 403** on admin-shaped URLs → second priority, look for bypass (path traversal, header tricks)
- **2xx on swagger / api-docs** (`/swagger`, `/api-docs`, `/openapi.json`) → free API map
- **Suspicious response sizes** — multiple findings with the same length might be a soft-404 (note it, but de-prioritize)

For each notable ffuf hit, give: URL, status, why it matters, suggested next step.

#### 2.4 Lens for `all_urls.txt` — Endpoint Discovery (run as separate categorized passes)

Don't dump this file. Use grep per category. Always include match counts. Skip empty categories.

**A. Server-side scripts**: `grep -iE "\\.(php|asp|aspx|jsp|do|action|cgi|pl)(\\?|$|#)"`
**B. File downloads / archives**: `grep -iE "(download|export|getfile|attachment|invoice|report)"` and `grep -iE "\\.(pdf|csv|xlsx?|zip|tar|sql|dump|bak)(\\?|$)"`
**C. File handler params (LFI/RFI)**: `grep -iE "\\?(file|path|doc|include|template|page|view|src)="`
**D. Exposed config / VCS**: `grep -iE "(\\.env|\\.git/|\\.svn/|web\\.config|wp-config|\\.htaccess|\\.htpasswd)(\\?|$)"`
**E. Debug / introspection**: `grep -iE "/(debug|test|phpinfo|info\\.php|server-status|actuator|metrics|console)(/|\\?|$)"`
**F. API docs / schema**: `grep -iE "/(swagger|api-docs|openapi|graphql|graphiql|playground)(/|\\?|$|\\.json|\\.yaml)"`
**G. Source maps**: `grep -iE "\\.map(\\?|$)"`
**H. Auth flows**: `grep -iE "(oauth|saml|sso|/auth/|jwt|forgot-password|reset-password|2fa|otp)"`
**I. Injectable params**: `grep -iE "\\?(id|user|account|order|invoice|ref|redirect|return|url|next|cmd|q|search)="`
**J. CMS-specific**: `grep -iE "(/wp-content|/wp-admin|/wp-json|/administrator/|/typo3|/drupal)"`

For each non-empty category: count, 3-5 example URLs, 1-line why it matters.

**Cross-reference categories** (this is where signal hides):
- B + I = potential IDOR-on-download
- C + tech stack PHP = LFI candidate
- D in ffuf hits + same path in archives = confirmed exposed config

#### 2.5 Lens for `js_endpoints.txt` and `js_secrets.txt`
These are pre-extracted from JS by jsluice + grep.
- For endpoints: cluster by path prefix (e.g., `/api/v1/*`, `/internal/*`). Highlight ones suggesting sensitive features (auth, admin, payment).
- For secrets: each entry is `kind: value` from jsluice (e.g., `aws_access_key:`, `slack_webhook:`). Treat any non-generic kind as high-priority. Generic "token" / "auth" matches need manual eyeball — many are false positives.

#### 2.5b Lens for `js_params.txt`
recon.sh extracts parameter names found inside JS files into this file.
Format per line: `?paramname=`

Run:
grep -iE "?(id|user|file|path|redirect|url|token|key|account|order|ref|src|doc|page|view|include)" 
<outdir>/js_params.txt

Flag any param matching: `file`, `path`, `include`, `src`, `doc`, `page`, `view` → LFI candidates.
Flag: `redirect`, `url`, `return`, `next` → open redirect / SSRF candidates.
Flag: `id`, `user`, `account`, `order`, `ref` → IDOR candidates.

Cross-reference: if a flagged param name also appears in `all_urls.txt` category I, that's a confirmed injectable parameter with two independent sources — prioritize it.

#### 2.6 Lens for `nuclei_findings.txt`
- Group by template ID
- Categorize: takeover / known CVE / misconfig / leak / default creds
- Flag false-positive-prone templates and suggest manual verify

#### 2.7 Lens for `all_subs.txt`
Cluster by interesting prefixes: `dev-`, `staging-`, `internal-`, `vpn-`, `corp-`, `git-`, `s3-`. Flag CNAMEs to SaaS providers as takeover candidates.

#### 2.8 NEW: Deep-read tagged JS files

`js_interesting_files.txt` lists the top ~10 JS files the recon pipeline scored as high-priority based on suspicious patterns (auth refs, secret-shaped strings, source maps, internal hostnames).

Format: `<hash>.js<TAB><original_url><TAB>score=<N>`

For these files specifically, **read the actual JS file contents** from `js_analysis/<hash>.js` and look for:
- Hardcoded credentials, API keys, internal hostnames
- Authorization logic that hints at auth bypasses (client-side checks, JWT verification logic)
- Source map references — if found, tell user to grab the `.map` file separately
- Internal API routes not exposed elsewhere
- Comments revealing TODO / FIXME / removed-but-not-deleted code paths
- AWS/GCP/Azure resource names

Read up to 5 of the top-scored files in detail. For each, report:
- Original URL
- 2-3 specific findings (with line snippets)
- Suggested next steps (e.g., "test this auth check client-side bypass")

If a file is huge (>500KB) or clearly minified/unreadable, skip it and recommend the user run `js-beautify` on it first, or run `jsluice` again with `--include-source` flag.

**Source maps — priority action:**
recon.sh auto-fetches source maps when `sourceMappingURL` is found in scored files. Check:
```bash
ls <outdir>/js_sourcemaps/
cat <outdir>/js_sourcemap_urls.txt
```
If `js_sourcemaps/` contains `.map` files, read them. Source maps contain the original unminified source — search for:
- Hardcoded credentials and API keys
- Internal route definitions not visible in minified code
- Developer comments and TODO/FIXME notes
- Import paths revealing internal package/service names


#### 2.9 Lens for `takeover_candidates.txt`
Generated by subzy. Each line is a subdomain confirmed to have a dangling CNAME.

- **VULNERABLE** in the output → critical, claim it immediately
- Group by provider: GitHub Pages, Heroku, Netlify, Vercel, Fastly, Surge.sh
- Cross-reference with `live_hosts.txt` — if the subdomain is also live with a real title, it may be a false positive
- If empty: either no takeover candidates exist, or subzy was not installed

#### 2.10 Lens for cloud assets (`cloud_assets.txt`, `cloud_assets.json`, `cloud_buckets_candidates.txt`)

Cloud buckets are discovered three ways by recon.sh: (a) keyword guessing via cloud_enum, (b) **harvesting real bucket references out of the collected URLs and JS files** (stage 8b), and (c) company-name permutations. All get permission-scanned by s3scanner. So a finding here may be a bucket the app actually references — those are the highest-value because they definitely belong to the target.

**Prefer the JSON for analysis** — it's structured and richer than the txt:
```bash
# pretty-print every scanned bucket with its permissions
jq -r 'select(.name) | "\(.name) [\(.region // "?")] grants=\(.grants // "private")"' <outdir>/cloud_assets.json 2>/dev/null | sort -u
# isolate the OPEN/public ones (the actual findings)
jq -r 'select(.name) | select((.grants // "") | test("AllUsers|AuthenticatedUsers"; "i")) | .name' <outdir>/cloud_assets.json 2>/dev/null
```

Note: `cloud_assets.json` is **NDJSON** (one JSON object per line), not a single array — parse line by line, don't try to load it as one document.

Triage priorities:
- **Any bucket with `AllUsers` read/list/write grant → critical.** Public-readable is high-bounty; public-*writable* is critical (content injection / supply-chain).
- Flag by provider:
  - **S3**: `aws s3 ls s3://<bucket> --no-sign-request` to confirm listability
  - **GCS**: `curl https://storage.googleapis.com/<bucket>`
  - **Azure**: `curl "https://<account>.blob.core.windows.net/<container>?restype=container&comp=list"`
- **`cloud_buckets_candidates.txt`** is the full list of names that were tested (harvested + permuted). Useful context: if a sensitive-looking name was tested but isn't in the findings, it either doesn't exist or is locked down — note it but don't chase it.
- Cross-reference bucket names against `js_secrets.txt` and `js_endpoints.txt` — if a bucket appears in the app's own JS, it's definitely in use and worth deeper inspection even if currently private.
- If files are empty: no open buckets found, or s3scanner/cloud_enum weren't installed during recon.

#### 2.11 Lens for `zone_transfer.txt`
Output of a DNS AXFR (zone transfer) attempt against the target's nameservers. Almost always empty (zone transfers are correctly blocked on well-configured DNS).

- **If it has content → notable misconfiguration in itself.** A successful AXFR leaks the entire DNS zone, which is a finding worth reporting on its own.
- The records also reveal internal hostnames, mail servers, and infra subdomains that passive enum may have missed — cross-reference any new hostnames against `all_subs.txt` / `live_hosts.txt` to see if they were already found or are genuinely new attack surface.
- If empty: expected and normal. Note "zone transfer blocked (expected)" and move on.

### Step 3 — Cross-reference (this is where the value is)

Before output, look for compounded signals:
- Interesting host (2.1) + nuclei finding (2.6) → top priority
- ffuf hit on `.env` (2.3) + tech stack from live_hosts → critical, almost certainly real
- Dev/staging host + source map in JS (2.5/2.8) → high priority leak
- jsluice secret in tagged JS file + the secret type matches a known service → critical
- Bucket name in `js_endpoints.txt`/`js_secrets.txt` (2.5) + same bucket OPEN in `cloud_assets.json` (2.10) → critical, confirmed in-use open bucket
- New hostname in `zone_transfer.txt` (2.11) not seen in passive enum + it's live in `live_hosts.txt` → fresh attack surface
- Memory pattern match → call out the connection explicitly

### Step 4 — Output

```markdown
# Recon Triage — <target>

## TL;DR
3-5 bullets on the most actionable findings.

## What's new since last session
(Only if prior session exists.)

## Top priorities
Numbered 5-10 items. Each:
- **What**: host/URL/finding
- **Why**: 1-2 lines (cite memory pattern if applicable)
- **Next step**: concrete suggested command or manual action

## ffuf high-confidence findings
Categorized hits from active fuzzing.

## Interesting hosts
Grouped (pre-prod, admin, infra, outdated tech, etc.)

## Alt-port services
Non-standard port findings.

## Endpoint discovery (URL pattern analysis)
Categories A-J as defined. Skip empty.

## JS analysis
- Endpoints worth probing
- Secrets worth verifying
- Deep-read findings from tagged files (per Step 2.8)

## Nuclei findings (deduped)

## Cloud & takeover
Open buckets (from cloud_assets.json, with grant level), subdomain takeover candidates, and any successful zone transfer. Skip if all empty.

## Skip these
Brief note on noise.

## Suggested follow-up commands
3-5 ready-to-run commands.
```

**Chat-only mode:** print full structure inline; trim long sections to top 10-15.
**Save mode:** write full report to `<outdir>/triage_report.md`; chat shows TL;DR + top 3 + path saved.

### Step 5 — Update memory (always, silently)
Update per Memory System rules. Don't echo unless asked.

### Step 6 — Scope reminder
End user-facing output with: _"Verify all findings are within authorized scope before further testing."_

## Style rules
- **Be specific.** Cite hostnames, line numbers, exact paths.
- **Don't invent.** Missing files → say so. Empty memory → say "first session for this target."
- **No padding.** Skip preambles.
- **Surface, don't exploit.** This skill triages — it does not run scans, send requests, or attempt exploitation.

## Edge cases
- **Folder doesn't exist**: ask, don't guess.
- **Empty `all_urls.txt`**: not unusual. Run categories A-J against `live_urls.txt` and `ffuf_findings.txt` instead.
- **Empty `live_hosts.txt`** but non-empty `resolved_subs.txt`: probably httpx tooling issue. Note it.
- **Empty `js_interesting_files.txt`**: either no JS was downloaded, or no file scored above 0. Either way, skip Step 2.8.
- **Empty everything**: tell user the recon may have failed; don't fabricate.
- **Huge files**: never load entirely. Use `wc`, `head`, `grep`, `awk`.
- **First-time target**: skip "what's new" section.
- **Empty `cloud_assets.json`/`cloud_assets.txt`**: no open buckets found, or s3scanner wasn't installed. Note it, don't fabricate buckets. `cloud_buckets_candidates.txt` may still list what was tested.
- **Empty `zone_transfer.txt`**: expected — zone transfers are normally blocked. Just note "AXFR blocked (expected)".
- **Tempted to verify with live query**: re-read the CRITICAL RULE. Compare files, don't query.

## Initial templates for memory files

### `memory/patterns.md` initial content
```markdown
# Curated patterns from past triages

Append patterns only when seen 2+ times OR explicitly asked to remember.

Format per entry:
- **Pattern name**: short description
- **Signal**: what to grep / look for
- **Why interesting**: one line
- **First observed**: target + date

---

(no patterns yet)
```

### `memory/feedback.md` initial content
```markdown
# User feedback log

Append only when user explicitly evaluates a finding.
Format: date, verbatim user quote, one-line interpretation.

---

(no feedback yet)
```

### `memory/targets/<target>.md` initial template
```markdown
# Target memory: <target>

## Tech stack observed
## Confirmed findings
## Confirmed noise
## Open hunches
## Session log

---

### Session: <date>
- Recon counts: <subs / live / urls / js / ffuf>
- Top priorities flagged this session: <list>
- Notes:
```

## When NOT to use this skill
- User wants to *run* recon — that's `recon.sh`.
- User wants exploit/PoC — different conversation.
- User wants to write a HackerOne submission — separate task.
