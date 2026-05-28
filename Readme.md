# Recon Pipeline

Automated Web application recon pipeline with:

* Subdomain enumeration
* DNS resolution
* HTTP probing
* JS analysis
* ffuf fuzzing
* Historical URL collection
* Cloud asset discovery
* Source map collection
* Nuclei scanning
* Claude AI triage skill
* Offline dashboard viewer

---

# Features

## Recon Pipeline (`recon.sh`)

Stages include:

* subfinder
* assetfinder
* crt.sh
* chaos
* github-subdomains
* dnsx
* httpx
* katana
* ffuf
* nuclei
* gau
* waybackurls
* subzy
* s3scanner
* cloud_enum
* JS endpoint extraction
* JS secret detection
* source map fetching
* cloud bucket brute force

Supports:

* single domain mode
* multi-target file mode
* IP-only scope mode
* mixed scope mode

Examples:

```bash
./recon.sh example.com

./recon.sh -f ips.txt                          #only scan a list of ips

./recon.sh example.com --no-ffuf              # skip directory fuzzing
./recon.sh example.com --no-nuclei            # skip vuln scanning
./recon.sh example.com --no-ffuf --no-nuclei  # skip both

```

---

## Offline Dashboard (`recon_dashboard.html`)

Features:

* Fully offline
* No backend
* Drag-and-drop recon output viewer
* Tabbed navigation
* Search/filter support
* Stats overview
* AI triage report rendering

Usage:

1. Open `recon_dashboard.html`
2. Drag `output/<target>/` folder into browser
3. Browse findings

---

## Claude Skill (`SKILL.md`)

AI-assisted offline recon triage skill for Claude Code.

Capabilities:

* Analyze recon output folders
* Prioritize interesting findings
* Cluster endpoints
* Review JS files
* Review source maps
* Detect high-value targets
* Generate triage reports
* Maintain memory across sessions

Installed automatically to:

```text
/home/kali/.claude/skills/recon-triage/
```

---

# Installation

## One-command install

```bash
chmod +x install.sh
./install.sh
```

The installer automatically:

* installs apt packages
* installs Go recon tools
* creates Python virtualenv
* installs Python dependencies
* installs nuclei templates
* installs s3scanner
* installs cloud_enum
* creates cloud_enum wrapper
* creates ffuf wordlist
* installs Claude skill
* makes recon.sh executable

---

# Installed Tools

## Go Tools

* subfinder
* httpx
* dnsx
* katana
* nuclei
* chaos-client
* assetfinder
* gau
* waybackurls
* subzy
* ffuf

## Python Tools

* cloud_enum
* s3scanner

---

# Repository Structure

```text
recon-pipeline/
├── recon.sh
├── install.sh
├── recon_dashboard.html
├── SKILL.md
├── README.md
├── .gitignore
│
├── wordlists/
│   └── quick_recon.txt
│
└── output/
```

---

# Usage

## Single target

```bash
./recon.sh example.com
```

## Multiple targets

```bash
./recon.sh -f targets.txt
```

## Custom output folder

```bash
./recon.sh -f targets.txt -n output
```

---

# Output Structure

```text
output/example.com/
├── all_subs.txt
├── resolved_subs.txt
├── live_hosts.txt
├── live_urls.txt
├── altport_hosts.txt
├── all_urls.txt
├── ffuf_findings.txt
├── js_urls.txt
├── js_endpoints.txt
├── js_secrets.txt
├── js_params.txt
├── js_interesting_files.txt
├── js_analysis/
├── js_sourcemaps/
├── js_sourcemap_urls.txt
├── nuclei_findings.txt
├── cloud_assets.txt
├── cloud_assets.json
├── takeover_candidates.txt
└── triage_report.md
```

---

# Dashboard Usage

Open:

```text
recon_dashboard.html
```

Then:

* drag output folder into browser
* browse findings offline

No data is uploaded anywhere.

---

# Claude Skill Usage

Example prompts:

```text
triage output/example.com
```

```text
analyze this recon folder
```

```text
save a triage report for example.com
```

The skill performs:

* offline-only analysis
* no target interaction
* no live requests

---

# Notes

## cloud_enum

Azure/GCP enumeration can be enabled or disabled in `recon.sh`.

## s3scanner

AWS S3 bucket brute-force and permission analysis are enabled by default.

## Source Maps

The pipeline auto-fetches source maps from interesting JS files.

## Wordlist

Default ffuf wordlist:

```text
wordlists/quick_recon.txt
```

---

# .gitignore

Recommended:

```gitignore
output/
venv/
.env
*.log
*.json
*.tmp
__pycache__/
tools/
```

---

# Disclaimer

This project is intended for:

* authorized security testing
* bug bounty programs
* educational research

Use responsibly.
