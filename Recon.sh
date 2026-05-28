#!/bin/bash
#
# recon.sh - Web Application pipeline (v7)
#
# New in v7:
#   - Accepts either a single domain OR a file of targets via -f
#   - Auto-detects IP vs domain lines in the file
#   - When the input is IPs only, domain-only stages are skipped automatically
#     (subdomain enum, zone transfer, DNS resolution, subzy takeover,
#      cloud asset discovery, wayback)
#   - Multiple targets run in one combined output folder
#
# Preserved from previous versions:
#   - All v6.2 fixes (ffuf flags, JS scoring arithmetic)
#   - All friend's additions (zone transfer 1b, subzy 2b, cloud_enum 3b,
#     source-map auto-fetch in stage 8, third-party JS filter)
#
# Usage:
#   ./recon.sh example.com           # single domain (classic mode)
#   ./recon.sh -f targets.txt        # file of targets (IPs and/or domains)
#   ./recon.sh -f ips.txt -n myrun   # custom output folder name
#

set -u

# --- Load .env ---
ENV_FILE="/home/kali/ReconLens/.env"
if [ -f "$ENV_FILE" ]; then
    set -a
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set +a
else
    echo -e "\033[0;31m[!] Warning: $ENV_FILE not found.\033[0m"
    CHAOS_API_KEY="${CHAOS_API_KEY:-}"
    GITHUB_TOKEN="${GITHUB_TOKEN:-}"
fi

# ============================================================
# Argument parsing
# Modes:
#   MODE=domain    single domain on the command line
#   MODE=file      a list file via -f
# Detected later:
#   INPUT_KIND=ips_only | domains_only | mixed
# ============================================================
MODE=""
INPUT_FILE=""
TARGET=""
CUSTOM_NAME=""
RUN_FFUF=1
RUN_NUCLEI=1

print_usage() {
    cat <<'USAGE'
Usage:
  ./recon.sh <domain>                 single-target mode
  ./recon.sh -f <file>                multi-target mode (one host per line)
  ./recon.sh -f <file> -n <name>      custom output folder name

Flags:
  --no-ffuf       skip the ffuf directory-fuzzing stage (stage 6)
  --no-nuclei     skip the nuclei vulnerability-scan stage (stage 9)

Examples:
  ./recon.sh example.com
  ./recon.sh example.com --no-ffuf
  ./recon.sh example.com --no-ffuf --no-nuclei
  ./recon.sh -f ips.txt --no-nuclei
  ./recon.sh -f scope.txt -n acme_corp
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        -f|--file)
            INPUT_FILE="$2"; MODE="file"; shift 2 ;;
        -n|--name)
            CUSTOM_NAME="$2"; shift 2 ;;
        --no-ffuf)
            RUN_FFUF=0; shift ;;
        --no-nuclei)
            RUN_NUCLEI=0; shift ;;
        -h|--help)
            print_usage; exit 0 ;;
        -*)
            echo "Unknown flag: $1"; print_usage; exit 1 ;;
        *)
            if [ -z "$TARGET" ]; then
                TARGET="$1"; MODE="${MODE:-domain}"
            fi
            shift ;;
    esac
done

if [ -z "$MODE" ]; then
    print_usage; exit 1
fi

# ============================================================
# Resolve targets + output dir + INPUT_KIND classification
# ============================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$MODE" = "domain" ]; then
    # Classic single-domain mode (unchanged behavior)
    TARGET=$(echo "$TARGET" | sed -E 's#https?://##' | sed 's#/.*##')
    OUTDIR="./output/$TARGET"
    INPUT_KIND="domains_only"
    mkdir -p "$OUTDIR"
    echo "$TARGET" > "$OUTDIR/_input_targets.txt"
else
    # File mode
    if [ ! -f "$INPUT_FILE" ]; then
        echo "Input file not found: $INPUT_FILE"; exit 1
    fi
    if [ -n "$CUSTOM_NAME" ]; then
        FOLDER="$CUSTOM_NAME"
    else
        FOLDER=$(basename "$INPUT_FILE" | sed -E 's/\.[^.]+$//')
        FOLDER="multi_${FOLDER}"
    fi
    OUTDIR="./output/$FOLDER"
    mkdir -p "$OUTDIR"

    # Normalize: strip schema/paths, lowercase, dedupe, drop blanks/comments
    grep -vE '^\s*(#|$)' "$INPUT_FILE" \
        | sed -E 's#https?://##; s#/.*##' \
        | tr '[:upper:]' '[:lower:]' \
        | sort -u > "$OUTDIR/_input_targets.txt"

    NUM_TARGETS=$(wc -l < "$OUTDIR/_input_targets.txt" | tr -d ' ')
    if [ "$NUM_TARGETS" -eq 0 ]; then
        echo "Input file has no usable lines."; exit 1
    fi

    IP_RE='^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
    NUM_IPS=$(grep -cE "$IP_RE" "$OUTDIR/_input_targets.txt" || true)
    NUM_DOMS=$((NUM_TARGETS - NUM_IPS))

    if [ "$NUM_IPS" -gt 0 ] && [ "$NUM_DOMS" -eq 0 ]; then
        INPUT_KIND="ips_only"
    elif [ "$NUM_DOMS" -gt 0 ] && [ "$NUM_IPS" -eq 0 ]; then
        INPUT_KIND="domains_only"
    else
        INPUT_KIND="mixed"
    fi

    TARGET="$FOLDER ($NUM_TARGETS targets: ${NUM_IPS}ip/${NUM_DOMS}dom)"
fi

# --- Colors ---
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

# --- Helpers ---
STAGE_START=$(date +%s)

stage() {
    echo ""
    echo -e "${YELLOW}[$1] $2${NC}"
    STAGE_START=$(date +%s)
}

stage_done() {
    local now elapsed
    now=$(date +%s)
    elapsed=$((now - STAGE_START))
    echo -e "${BLUE}    (${elapsed}s)${NC}"
}

stage_skipped() {
    echo ""
    echo -e "${YELLOW}[$1] $2${NC}"
    echo -e "${BLUE}    skipped: $3${NC}"
}

count() {
    if [ -f "$1" ]; then
        wc -l < "$1" | tr -d ' '
    else
        echo 0
    fi
}

safe_count() {
    local pattern="$1"
    local file="$2"
    local n
    n=$(grep -ciE "$pattern" "$file" 2>/dev/null | head -1 | tr -cd '0-9')
    echo "${n:-0}"
}

should_run_domain_stages() {
    [ "$INPUT_KIND" != "ips_only" ]
}

# --- Config ---
EXTRA_PORTS="80,443,8080,8081"

WAYBACK_LIMIT=50000
WAYBACK_TIMEOUT=300
UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

FFUF_HOST_CAP=30
FFUF_RATE=50
FFUF_TIMEOUT=10
FFUF_WORDLIST="${FFUF_WORDLIST:-$SCRIPT_DIR/wordlists/quick_recon.txt}"

# Initialize all counts so the summary works even if a stage is skipped
SUB_COUNT=0
RESOLVED_COUNT=0
LIVE_COUNT=0
ALTPORT_COUNT=0
ARCHIVE_COUNT=0
CRAWL_COUNT=0
FFUF_FINDINGS=0
URL_COUNT=0
JS_COUNT=0
ENDPOINTS_COUNT=0
SECRETS_COUNT=0
PARAMS_COUNT=0
TAGGED_COUNT=0
FINDINGS_COUNT=0
TAKEOVER_COUNT=0
MAPS_FETCHED=0
CLOUD_COUNT=0
ZONE_COUNT=0
CAND_COUNT=0

PIPELINE_START=$(date +%s)
echo -e "${BLUE}[*] Mode: $MODE${NC}"
echo -e "${BLUE}[*] Target: $TARGET${NC}"
echo -e "${BLUE}[*] Input kind: $INPUT_KIND${NC}"
echo -e "${BLUE}[*] Output: $OUTDIR${NC}"

# ============================================================
# STAGE 1 — Subdomain enumeration (DOMAIN-ONLY)
# ============================================================
if should_run_domain_stages; then
    stage "1/10" "Subdomain enumeration (parallel)"

    for f in _subfinder _assetfinder _crtsh _chaos _github_subs; do
        : > "$OUTDIR/${f}.txt"
    done

    # Pull just domain lines (skips any IPs in a mixed list)
    grep -vE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "$OUTDIR/_input_targets.txt" \
        > "$OUTDIR/_domains.txt"
    NUM_DOMS_TO_ENUM=$(wc -l < "$OUTDIR/_domains.txt" | tr -d ' ')
    echo "    -> enumerating $NUM_DOMS_TO_ENUM domain(s)"

    while IFS= read -r dom; do
        [ -z "$dom" ] && continue
        echo "    -> $dom"

        (subfinder -d "$dom" -all -silent 2>/dev/null >> "$OUTDIR/_subfinder.txt") &
        (assetfinder --subs-only "$dom" 2>/dev/null >> "$OUTDIR/_assetfinder.txt") &
        (curl -s --max-time 60 "https://crt.sh/?q=%25.${dom}&output=json" \
            | jq -r '.[].name_value' 2>/dev/null \
            | sed 's/\\n/\n/g' \
            | sed 's/^\*\.//' \
            | grep -E "\.${dom}$|^${dom}$" \
            >> "$OUTDIR/_crtsh.txt") 2>/dev/null &

        if [ -n "${CHAOS_API_KEY:-}" ]; then
            (PDCP_API_KEY="$CHAOS_API_KEY" chaos-client -d "$dom" -silent 2>/dev/null \
                >> "$OUTDIR/_chaos.txt") &
        fi
        if [ -n "${GITHUB_TOKEN:-}" ]; then
            (github-subdomains -d "$dom" -t "$GITHUB_TOKEN" -o "$OUTDIR/_gh_${dom}.txt" 2>/dev/null \
                && cat "$OUTDIR/_gh_${dom}.txt" >> "$OUTDIR/_github_subs.txt" \
                && rm -f "$OUTDIR/_gh_${dom}.txt") &
        fi
        wait
    done < "$OUTDIR/_domains.txt"

    cat "$OUTDIR"/_subfinder.txt \
        "$OUTDIR"/_assetfinder.txt \
        "$OUTDIR"/_crtsh.txt \
        "$OUTDIR"/_chaos.txt \
        "$OUTDIR"/_github_subs.txt 2>/dev/null \
        | grep -v '^$' \
        | tr '[:upper:]' '[:lower:]' \
        | sort -u > "$OUTDIR/all_subs.txt"

    SUB_COUNT=$(count "$OUTDIR/all_subs.txt")
    echo -e "${GREEN}    => $SUB_COUNT unique subdomains${NC}"
    stage_done
else
    stage_skipped "1/10" "Subdomain enumeration" "input is IPs only"
    : > "$OUTDIR/all_subs.txt"
fi

# ============================================================
# STAGE 1b — DNS zone transfer attempt (DOMAIN-ONLY)
# ============================================================
if should_run_domain_stages; then
    stage "1b/10" "DNS zone transfer attempt"

    : > "$OUTDIR/zone_transfer.txt"
    while IFS= read -r dom; do
        [ -z "$dom" ] && continue
        NS_LIST=$(dig +short NS "$dom" 2>/dev/null | sed 's/\.$//')
        if [ -n "$NS_LIST" ]; then
            while IFS= read -r ns; do
                [ -z "$ns" ] && continue
                echo "    -> trying axfr on $ns ($dom)"
                dig axfr "@${ns}" "$dom" 2>/dev/null \
                    | grep -vE "^(;|$)" \
                    >> "$OUTDIR/zone_transfer.txt" || true
            done <<< "$NS_LIST"
        fi
    done < "$OUTDIR/_domains.txt"

    ZONE_COUNT=$(count "$OUTDIR/zone_transfer.txt")
    if [ "$ZONE_COUNT" -gt 0 ]; then
        echo -e "${GREEN}    => zone transfer SUCCESS — $ZONE_COUNT records${NC}"
        while IFS= read -r dom; do
            [ -z "$dom" ] && continue
            grep -oE "[a-zA-Z0-9._-]+\.${dom}" "$OUTDIR/zone_transfer.txt" \
                | tr '[:upper:]' '[:lower:]' >> "$OUTDIR/all_subs.txt"
        done < "$OUTDIR/_domains.txt"
        sort -u "$OUTDIR/all_subs.txt" -o "$OUTDIR/all_subs.txt"
        SUB_COUNT=$(count "$OUTDIR/all_subs.txt")
    else
        echo -e "    ${YELLOW}-> zone transfer blocked (expected)${NC}"
    fi
    stage_done
else
    stage_skipped "1b/10" "DNS zone transfer" "input is IPs only"
fi

# ============================================================
# STAGE 2 — DNS resolution (DOMAIN-ONLY)
# For ip-only mode, IPs go straight to stage 3.
# ============================================================
if should_run_domain_stages; then
    stage "2/10" "DNS resolution"

    if [ "$SUB_COUNT" -gt 0 ]; then
        dnsx -l "$OUTDIR/all_subs.txt" -silent -o "$OUTDIR/resolved_subs.txt" 2>/dev/null || true
    else
        : > "$OUTDIR/resolved_subs.txt"
    fi
    # Also include any raw IPs from a mixed input file
    if [ "$INPUT_KIND" = "mixed" ]; then
        grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "$OUTDIR/_input_targets.txt" \
            >> "$OUTDIR/resolved_subs.txt"
        sort -u "$OUTDIR/resolved_subs.txt" -o "$OUTDIR/resolved_subs.txt"
    fi
    RESOLVED_COUNT=$(count "$OUTDIR/resolved_subs.txt")
    echo -e "${GREEN}    => $RESOLVED_COUNT resolved${NC}"
    stage_done
else
    stage_skipped "2/10" "DNS resolution" "input is IPs only — using IPs directly"
    cp "$OUTDIR/_input_targets.txt" "$OUTDIR/resolved_subs.txt"
    RESOLVED_COUNT=$(count "$OUTDIR/resolved_subs.txt")
fi

# ============================================================
# STAGE 2b — Subdomain takeover (DOMAIN-ONLY)
# ============================================================
if should_run_domain_stages; then
    stage "2b/10" "Subdomain takeover detection (subzy)"

    if command -v subzy >/dev/null 2>&1 && [ "$RESOLVED_COUNT" -gt 0 ]; then
        # subzy prints a banner + config block to stdout alongside results.
        # Capture raw output, then keep only lines that contain a real host
        # AND a result marker, dropping the "Loaded N targets" / flag-help noise.
        subzy run \
            --targets "$OUTDIR/all_subs.txt" \
            --concurrency 50 \
            --hide_fails \
            2>/dev/null \
            > "$OUTDIR/_subzy_raw.txt" || true

        # A real result line has a dotted host or URL and isn't a config/banner line.
        grep -iE "vulnerable|takeover|can be taken" "$OUTDIR/_subzy_raw.txt" 2>/dev/null \
            | grep -E "https?://|([a-z0-9-]+\.){1,}[a-z]{2,}" \
            | grep -viE "loaded [0-9]+|fingerprints?|--(https|concurrency|verify_ssl|timeout|hide_fails|targets|output|vuln)|by default|concurrent requests|request timeout|checking integrity" \
            | grep -viE "not[[:space:]]+vulnerable" \
            > "$OUTDIR/takeover_candidates.txt" || true

        TAKEOVER_COUNT=$(count "$OUTDIR/takeover_candidates.txt")
        echo -e "${GREEN}    => $TAKEOVER_COUNT takeover candidates${NC}"
    else
        : > "$OUTDIR/takeover_candidates.txt"
        echo -e "    ${RED}-> subzy not installed or no resolved subs${NC}"
    fi
    stage_done
else
    stage_skipped "2b/10" "Subdomain takeover" "input is IPs only — takeovers are DNS-based"
    : > "$OUTDIR/takeover_candidates.txt"
fi

# ============================================================
# STAGE 3 — HTTP probing (ALL MODES)
# ============================================================
stage "3/10" "HTTP probing (default + alt ports)"

if [ "$RESOLVED_COUNT" -gt 0 ]; then
    httpx -l "$OUTDIR/resolved_subs.txt" \
          -ports "$EXTRA_PORTS" \
          -silent \
          -status-code -title -tech-detect \
          -o "$OUTDIR/live_hosts.txt" 2>/dev/null || true
else
    : > "$OUTDIR/live_hosts.txt"
fi

awk '{print $1}' "$OUTDIR/live_hosts.txt" 2>/dev/null \
    | sort -u > "$OUTDIR/live_urls.txt"

grep -E ":[0-9]+/?$|:[0-9]+/" "$OUTDIR/live_urls.txt" 2>/dev/null \
    | grep -vE ":80/?$|:443/?$|:80/|:443/" \
    > "$OUTDIR/altport_hosts.txt" || true

LIVE_COUNT=$(count "$OUTDIR/live_urls.txt")
ALTPORT_COUNT=$(count "$OUTDIR/altport_hosts.txt")
echo -e "${GREEN}    => $LIVE_COUNT live web servers ($ALTPORT_COUNT on alt ports)${NC}"
stage_done

# ============================================================
# STAGE 3b — Cloud asset discovery (DOMAIN-ONLY)
# ============================================================
if should_run_domain_stages; then
    stage "3b/10" "Cloud asset discovery (enhanced S3 brute-force)"

    # FIXED: Clear these at the start of Stage 3b
    : > "$OUTDIR/cloud_assets.txt"
    : > "$OUTDIR/cloud_assets.json"
    : > "$OUTDIR/_cloud_s3.txt"
    : > "$OUTDIR/_cloud_azure.txt"
    : > "$OUTDIR/_cloud_gcs.txt"
    : > "$OUTDIR/_s3_brute_candidates.txt"

    while IFS= read -r dom; do
        [ -z "$dom" ] && continue
        
        # Extract company name from domain (first label before first dot)
        COMPANY=$(echo "$dom" | awk -F'.' '{print $1}')
        
        echo "    -> processing $dom (company: $COMPANY)"

        # ========== ENHANCED S3 BRUTE-FORCE ==========
        # Generate common S3 bucket naming patterns for this domain
        # This catches buckets like: cwl-metatech-prod, cwlmetatech-prod, etc.
        
        # Create a list of bucket name candidates for THIS domain
        BUCKET_CANDIDATES="$OUTDIR/_s3_candidates_${COMPANY}.txt"
        : > "$BUCKET_CANDIDATES"
        
        # Base variations
        echo "$COMPANY" >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-prod" >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-production" >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-dev" >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-development" >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-staging" >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-test" >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-qa" >> "$BUCKET_CANDIDATES"
        
        # Remove dashes variants (some orgs use cwlmetatechprod instead of cwl-metatech-prod)
        echo "$COMPANY" | tr -d '-' >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-prod" | tr -d '-' >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-production" | tr -d '-' >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-dev" | tr -d '-' >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-development" | tr -d '-' >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-staging" | tr -d '-' >> "$BUCKET_CANDIDATES"
        echo "$COMPANY-test" | tr -d '-' >> "$BUCKET_CANDIDATES"
        
        # Domain-based variations (try full domain as bucket name)
        echo "${dom//./-}" >> "$BUCKET_CANDIDATES"
        echo "${dom//./-}-prod" >> "$BUCKET_CANDIDATES"
        echo "${dom//./-}-dev" >> "$BUCKET_CANDIDATES"
        
        # Additional common patterns
        echo "${COMPANY}-assets" >> "$BUCKET_CANDIDATES"
        echo "${COMPANY}-public" >> "$BUCKET_CANDIDATES"
        echo "${COMPANY}-data" >> "$BUCKET_CANDIDATES"
        echo "${COMPANY}-backup" >> "$BUCKET_CANDIDATES"
        echo "${COMPANY}-static" >> "$BUCKET_CANDIDATES"
        echo "${COMPANY}-images" >> "$BUCKET_CANDIDATES"
        
        # Dedupe and lowercase
        sort -u "$BUCKET_CANDIDATES" | tr '[:upper:]' '[:lower:]' > "${BUCKET_CANDIDATES}.tmp"
        mv "${BUCKET_CANDIDATES}.tmp" "$BUCKET_CANDIDATES"
        
        # Test each candidate with s3scanner if available
        if command -v s3scanner >/dev/null 2>&1; then
            echo "    -> testing S3 bucket candidates for $COMPANY..."
            while IFS= read -r bucket; do
                [ -z "$bucket" ] && continue
                # Use s3scanner to test access
                result=$(s3scanner --bucket "$bucket" -json 2>/dev/null || true)
                if [ -n "$result" ]; then
                    echo "$result" >> "$OUTDIR/_cloud_s3.txt"
                fi
            done < "$BUCKET_CANDIDATES"
        else
            echo -e "    ${YELLOW}-> s3scanner not installed, skipping S3 brute-force${NC}"
        fi
        
        # ========== ORIGINAL cloud_enum METHODS ==========
        #if command -v cloud_enum >/dev/null 2>&1; then
         #   echo "    -> cloud_enum (Azure/GCP) for $dom..."
          #  
           # cloud_enum -k "$COMPANY" \
            #    --disable-gcp --disable-aws \
             #   -t 20 -l "$OUTDIR/_cloud_azure.txt" 2>/dev/null || true
#
 #           cloud_enum -k "$COMPANY" \
  #              --disable-aws --disable-azure \
   #             -t 20 -l "$OUTDIR/_cloud_gcs.txt" 2>/dev/null || true
   #     fi
    done < "$OUTDIR/_domains.txt"

     #Process cloud_enum S3 output - FIXED: Only existing buckets
   echo "    -> S3 brute-force complete"
  
     #Cleanup temp files
    rm -f "$OUTDIR"/_s3_candidates_*.txt 2>/dev/null || true
    
    stage_done
else
    stage_skipped "3b/10" "Cloud asset discovery" "input is IPs only — needs a company keyword"
    : > "$OUTDIR/cloud_assets.txt"
fi
# ============================================================
# STAGE 4 — Historical URLs (DOMAIN-ONLY)
# ============================================================
if should_run_domain_stages; then
    stage "4/10" "Historical URLs (Wayback CDX API)"

    fetch_wayback() {
        local url="$1"
        local outfile="$2"
        local label="$3"

        echo "    -> wayback ($label, limit=$WAYBACK_LIMIT, timeout=${WAYBACK_TIMEOUT}s)"

        curl -s \
            --connect-timeout 30 \
            --max-time $WAYBACK_TIMEOUT \
            -A "$UA" \
            -H "Accept: text/plain" \
            "$url" \
            -o "$outfile" 2>/dev/null

        local exit_code=$?
        local size=0
        [ -f "$outfile" ] && size=$(wc -c < "$outfile")

        if [ "$size" -lt 50 ]; then
            echo "    -> $label returned $size bytes (failure)"
            : > "$outfile"
            return 1
        fi

        if head -1 "$outfile" 2>/dev/null | grep -qiE "<html|<!DOCTYPE|<title.*error"; then
            echo "    -> $label returned HTML error page"
            : > "$outfile"
            return 1
        fi

        local lines
        lines=$(wc -l < "$outfile")
        if [ $exit_code -ne 0 ]; then
            echo "    -> $label timed out, kept partial data ($lines lines)"
        else
            echo "    -> $label got $lines lines"
        fi
        return 0
    }

    : > "$OUTDIR/_wayback.txt"
    while IFS= read -r dom; do
        [ -z "$dom" ] && continue
        fetch_wayback \
            "https://web.archive.org/cdx/search/cdx?url=${dom}/%2A&output=text&fl=original&collapse=urlkey&limit=${WAYBACK_LIMIT}" \
            "$OUTDIR/_wayback_root_${dom}.txt" "root($dom)"
        fetch_wayback \
            "https://web.archive.org/cdx/search/cdx?url=%2A.${dom}/%2A&output=text&fl=original&collapse=urlkey&limit=${WAYBACK_LIMIT}" \
            "$OUTDIR/_wayback_subs_${dom}.txt" "subs($dom)"

        if command -v waybackurls >/dev/null 2>&1; then
            echo "$dom" | waybackurls >> "$OUTDIR/_wayback.txt" 2>/dev/null || true
        fi
        if command -v gau >/dev/null 2>&1; then
            echo "$dom" | gau --threads 5 --subs >> "$OUTDIR/_wayback.txt" 2>/dev/null || true
        fi
    done < "$OUTDIR/_domains.txt"

    cat "$OUTDIR"/_wayback_root_*.txt "$OUTDIR"/_wayback_subs_*.txt "$OUTDIR/_wayback.txt" 2>/dev/null \
        | grep -v '^$' \
        | grep -vE '^<|^DOCTYPE|^error' \
        | grep -vE '%22|%27' \
        | awk 'length($0) <= 500' \
        | sort -u > "$OUTDIR/_wayback_merged.txt"
    mv "$OUTDIR/_wayback_merged.txt" "$OUTDIR/_wayback.txt"
    rm -f "$OUTDIR"/_wayback_root_*.txt "$OUTDIR"/_wayback_subs_*.txt

    ARCHIVE_COUNT=$(count "$OUTDIR/_wayback.txt")
    echo -e "${GREEN}    => $ARCHIVE_COUNT URLs from archives${NC}"
    stage_done
else
    stage_skipped "4/10" "Historical URLs (Wayback)" "input is IPs only — archives are domain-indexed"
    : > "$OUTDIR/_wayback.txt"
fi

# ============================================================
# STAGE 5 — Active crawling (ALL MODES)
# ============================================================
stage "5/10" "Active crawling (katana)"

if [ "$LIVE_COUNT" -gt 0 ]; then
    katana -list "$OUTDIR/live_urls.txt" \
           -d 2 -jc -silent \
           -o "$OUTDIR/_crawl_urls.txt" 2>/dev/null || true
else
    : > "$OUTDIR/_crawl_urls.txt"
fi

CRAWL_COUNT=$(count "$OUTDIR/_crawl_urls.txt")
echo -e "${GREEN}    => $CRAWL_COUNT URLs from live crawl${NC}"
stage_done

# ============================================================
# STAGE 6 — ffuf (ALL MODES, skippable with --no-ffuf)
# ============================================================
stage "6/10" "Directory fuzzing (ffuf, :80/:443, top $FFUF_HOST_CAP hosts)"

if [ "$RUN_FFUF" -eq 0 ]; then
    echo -e "${BLUE}    skipped: --no-ffuf flag set${NC}"
    : > "$OUTDIR/ffuf_findings.txt"
    : > "$OUTDIR/_ffuf_urls.txt"
    FFUF_FINDINGS=0
else

grep -E '^https?://[^/]+/?$' "$OUTDIR/live_urls.txt" 2>/dev/null \
    | grep -vE ':[0-9]+/?$' \
    | head -n "$FFUF_HOST_CAP" \
    > "$OUTDIR/_ffuf_targets.txt"

FFUF_TARGET_COUNT=$(count "$OUTDIR/_ffuf_targets.txt")
echo "    -> $FFUF_TARGET_COUNT hosts will be fuzzed"

if [ ! -f "$FFUF_WORDLIST" ]; then
    echo "    -> wordlist not found at $FFUF_WORDLIST, using embedded fallback"
    mkdir -p "$(dirname "$FFUF_WORDLIST")"
    cat > "$FFUF_WORDLIST" << 'WORDLIST_EOF'
admin
administrator
api
api/v1
api/v2
api/v3
backup
backups
config
config.json
config.yml
config.yaml
.env
.git
.git/config
.gitignore
.svn
.htaccess
.htpasswd
debug
dev
development
docs
graphql
graphiql
internal
login
logout
logs
old
panel
phpmyadmin
phpinfo
phpinfo.php
robots.txt
server-status
server-info
sitemap.xml
staging
swagger
swagger.json
swagger-ui
test
tests
upload
uploads
wp-admin
wp-admin/admin-ajax.php
wp-config.php
wp-config.php.bak
wp-content
wp-includes
wp-json
wp-login.php
.well-known
.well-known/security.txt
console
manager
management
dashboard
status
health
healthz
metrics
actuator
actuator/env
actuator/health
actuator/heapdump
actuator/mappings
actuator/trace
actuator/loggers
api-docs
v1/api-docs
v2/api-docs
v3/api-docs
openapi.json
openapi.yaml
.DS_Store
web.config
web.config.bak
backup.zip
backup.tar.gz
backup.sql
db.sql
dump.sql
database.sql
.env.local
.env.production
.env.development
.env.staging
.npmrc
.dockerignore
docker-compose.yml
Dockerfile
package.json
composer.json
requirements.txt
README.md
CHANGELOG.md
.travis.yml
.github
.circleci
config.bak
settings.json
settings.py
local_settings.py
secrets
secrets.json
credentials
credentials.json
private
internal-api
v1/users
v2/users
users
accounts
billing
invoices
payments
orders
admin/login
admin/users
admin/config
manage
adminpanel
admin-panel
WORDLIST_EOF
fi

: > "$OUTDIR/ffuf_findings.txt"

if [ "$FFUF_TARGET_COUNT" -gt 0 ] && command -v ffuf >/dev/null 2>&1; then
    mkdir -p "$OUTDIR/ffuf_raw"
    host_idx=0

    while IFS= read -r host; do
        [ -z "$host" ] && continue
        host_idx=$((host_idx + 1))
        host_clean=$(echo "$host" | sed 's:/$::')
        host_safe=$(echo "$host_clean" | sed 's#https\?://##' | tr '/:' '__')

        echo "    -> [$host_idx/$FFUF_TARGET_COUNT] fuzzing $host_clean"

        ffuf -u "${host_clean}/FUZZ" \
             -w "$FFUF_WORDLIST" \
             -mc 200,201,204,301,302,307,308,401,403,405 \
             -ac -ach \
             -rate "$FFUF_RATE" \
             -timeout "$FFUF_TIMEOUT" \
             -H "User-Agent: $UA" \
             -o "$OUTDIR/ffuf_raw/${host_safe}.json" \
             -of json \
             -noninteractive \
             -s 2>/dev/null || true

        if [ -s "$OUTDIR/ffuf_raw/${host_safe}.json" ]; then
            jq -r '.results[]? | "\(.status) \(.length)b \(.url)"' \
                "$OUTDIR/ffuf_raw/${host_safe}.json" 2>/dev/null \
                >> "$OUTDIR/ffuf_findings.txt" || true
        fi
    done < "$OUTDIR/_ffuf_targets.txt"
else
    if ! command -v ffuf >/dev/null 2>&1; then
        echo -e "    ${RED}-> ffuf not installed, stage skipped${NC}"
    fi
fi

awk '{print $NF}' "$OUTDIR/ffuf_findings.txt" 2>/dev/null \
    | sort -u > "$OUTDIR/_ffuf_urls.txt"

FFUF_FINDINGS=$(count "$OUTDIR/ffuf_findings.txt")
echo -e "${GREEN}    => $FFUF_FINDINGS hits${NC}"
fi
stage_done

# ============================================================
# STAGE 7 — URL merge + dedup
# ============================================================
stage "7/10" "URL merge + dedup"

cat "$OUTDIR/_wayback.txt" \
    "$OUTDIR/_crawl_urls.txt" \
    "$OUTDIR/_ffuf_urls.txt" 2>/dev/null \
    | grep -v '^$' \
    | sort -u \
    | uro 2>/dev/null > "$OUTDIR/all_urls.txt" || true

if [ ! -s "$OUTDIR/all_urls.txt" ]; then
    echo -e "    ${YELLOW}uro produced no output, falling back to plain dedup${NC}"
    cat "$OUTDIR/_wayback.txt" "$OUTDIR/_crawl_urls.txt" "$OUTDIR/_ffuf_urls.txt" 2>/dev/null \
        | grep -v '^$' | sort -u > "$OUTDIR/all_urls.txt"
fi

URL_COUNT=$(count "$OUTDIR/all_urls.txt")
echo -e "${GREEN}    => $URL_COUNT unique URL patterns${NC}"
stage_done

# ============================================================
# STAGE 8 — JS discovery + analysis
# In-scope filter built dynamically from input targets so it works
# for any combination of domains and IPs.
# ============================================================
stage "8/10" "JS discovery + analysis (jsluice + tagging)"

SCOPE_RE=$(awk '{ gsub(/\./,"\\."); print }' "$OUTDIR/_input_targets.txt" \
    | paste -sd'|' -)
if [ -z "$SCOPE_RE" ]; then SCOPE_RE='.'; fi

grep -E "\.js(\?|$)" "$OUTDIR/all_urls.txt" 2>/dev/null \
    | grep -iE "^https?://[^/]*(${SCOPE_RE})" \
    | grep -viE \
    "(jquery|bootstrap|angular|react|vue|lodash|moment|d3\.min|\
chart\.js|font-awesome|fontawesome|modernizr|backbone|ember|\
google-analytics|gtag|fbevents|hotjar|intercom|segment\.min|\
mixpanel|clarity|newrelic|datadog|sentry|cdn\.jsdelivr|\
cdnjs\.cloudflare|unpkg\.com|ajax\.googleapis|stackpath|\
bootstrapcdn|cloudflare\.com/ajax)" \
    | sort -u > "$OUTDIR/js_urls.txt" || : > "$OUTDIR/js_urls.txt"

if [ "$LIVE_COUNT" -gt 0 ]; then
    subjs < "$OUTDIR/live_urls.txt" 2>/dev/null \
        | anew "$OUTDIR/js_urls.txt" > /dev/null || true
fi

JS_COUNT=$(count "$OUTDIR/js_urls.txt")
echo -e "${GREEN}    => $JS_COUNT JS files found${NC}"

if [ "$JS_COUNT" -gt 0 ]; then
    echo "    -> downloading JS files (max 500)"
    mkdir -p "$OUTDIR/js_analysis"

    head -n 500 "$OUTDIR/js_urls.txt" > "$OUTDIR/_js_to_download.txt"
    : > "$OUTDIR/_js_url_map.txt"

    MAX_JOBS=20
    job_count=0
    while IFS= read -r url; do
        [ -z "$url" ] && continue
        filename=$(printf '%s' "$url" | md5sum | cut -d' ' -f1)
        echo "${filename} ${url}" >> "$OUTDIR/_js_url_map.txt"
        (curl -sf --max-time 15 -L -A "$UA" "$url" -o "$OUTDIR/js_analysis/${filename}.js" 2>/dev/null \
            || rm -f "$OUTDIR/js_analysis/${filename}.js") &
        job_count=$((job_count + 1))
        if [ "$job_count" -ge "$MAX_JOBS" ]; then
            wait
            job_count=0
        fi
    done < "$OUTDIR/_js_to_download.txt"
    wait

    DOWNLOADED=$(find "$OUTDIR/js_analysis" -type f -name "*.js" 2>/dev/null | wc -l | tr -d ' ')
    echo "    -> downloaded $DOWNLOADED files"

    if [ "$DOWNLOADED" -gt 0 ]; then
        if command -v jsluice >/dev/null 2>&1; then
            echo "    -> running jsluice (urls + secrets)"
            find "$OUTDIR/js_analysis" -type f -name "*.js" -print0 \
                | xargs -0 -P 4 jsluice urls 2>/dev/null \
                > "$OUTDIR/_jsluice_urls.json" || true
            find "$OUTDIR/js_analysis" -type f -name "*.js" -print0 \
                | xargs -0 -P 4 jsluice secrets 2>/dev/null \
                > "$OUTDIR/_jsluice_secrets.json" || true

            jq -r '.url // empty' "$OUTDIR/_jsluice_urls.json" 2>/dev/null \
                | sort -u > "$OUTDIR/js_endpoints_jsluice.txt" || true
            jq -r '"\(.kind // "unknown"): \(.data // .raw // "")"' \
                "$OUTDIR/_jsluice_secrets.json" 2>/dev/null \
                | sort -u > "$OUTDIR/js_secrets_jsluice.txt" || true

            JSLUICE_ENDPOINTS=$(count "$OUTDIR/js_endpoints_jsluice.txt")
            JSLUICE_SECRETS=$(count "$OUTDIR/js_secrets_jsluice.txt")
            echo "    -> jsluice: $JSLUICE_ENDPOINTS endpoints, $JSLUICE_SECRETS secrets"
        else
            echo -e "    ${YELLOW}-> jsluice not installed, skipping${NC}"
            : > "$OUTDIR/js_endpoints_jsluice.txt"
            : > "$OUTDIR/js_secrets_jsluice.txt"
        fi

        echo "    -> grep extraction (backup)"
        grep -rhoE "(https?://[^\"'\''<> ]+|/[a-zA-Z0-9_/\-]{3,}[a-zA-Z0-9_\-](\?[a-zA-Z0-9_=&]+)?)" \
            "$OUTDIR/js_analysis/" 2>/dev/null \
            | sort -u > "$OUTDIR/js_endpoints_grep.txt" || true

        grep -rhoEi "(api[_-]?key|token|secret|password|auth|bearer)[\"'\''=:   ]+[a-zA-Z0-9_\-\.=]{8,}" \
            "$OUTDIR/js_analysis/" 2>/dev/null \
            | sort -u > "$OUTDIR/js_secrets_grep.txt" || true

        grep -rhoE "\?[a-zA-Z0-9_]+=?" \
            "$OUTDIR/js_analysis/" 2>/dev/null \
            | sort -u > "$OUTDIR/js_params.txt" || true

        cat "$OUTDIR/js_endpoints_jsluice.txt" "$OUTDIR/js_endpoints_grep.txt" 2>/dev/null \
            | sort -u > "$OUTDIR/js_endpoints.txt"
        cat "$OUTDIR/js_secrets_jsluice.txt" "$OUTDIR/js_secrets_grep.txt" 2>/dev/null \
            | sort -u > "$OUTDIR/js_secrets.txt"

        echo "    -> scoring JS files for manual review"
        : > "$OUTDIR/_js_scores.txt"

        for f in "$OUTDIR"/js_analysis/*.js; do
            [ ! -f "$f" ] && continue
            hash=$(basename "$f" .js)
            url=$(grep "^${hash} " "$OUTDIR/_js_url_map.txt" 2>/dev/null \
                | head -1 | cut -d' ' -f2-)
            [ -z "$url" ] && url="$hash"

            score=0
            n=$(safe_count "(authorization|bearer|jwt|oauth|admin|internal|backend)" "$f")
            score=$((score + n * 3))
            n=$(safe_count "(api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key)" "$f")
            score=$((score + n * 5))
            n=$(safe_count "(amazonaws|s3\.amazonaws|googleapis|azure|firebase|cloudfront)" "$f")
            score=$((score + n * 4))
            n=$(grep -c "sourceMappingURL" "$f" 2>/dev/null | head -1 | tr -cd '0-9')
            n="${n:-0}"
            score=$((score + n * 10))
            n=$(safe_count "(staging|dev\.|qa\.|test\.|internal\.|corp\.|localhost|127\.0\.0\.1|192\.168\.|10\.[0-9]+\.)" "$f")
            score=$((score + n * 4))

            size=$(wc -c < "$f" 2>/dev/null | tr -cd '0-9')
            size="${size:-0}"
            if [ "$size" -lt 1024 ]; then
                score=0
            fi

            if [ "$score" -gt 0 ]; then
                echo "${score} ${hash}.js ${url}" >> "$OUTDIR/_js_scores.txt"
            fi
        done

        sort -rn "$OUTDIR/_js_scores.txt" 2>/dev/null \
            | head -10 \
            | awk '{print $2 "\t" $3 "\tscore=" $1}' \
            > "$OUTDIR/js_interesting_files.txt"

        TAGGED_COUNT=$(count "$OUTDIR/js_interesting_files.txt")
        echo "    -> tagged $TAGGED_COUNT files as high-priority for manual review"

        # Source map auto-fetch
        echo "    -> checking scored JS files for source maps"
        mkdir -p "$OUTDIR/js_sourcemaps"
        : > "$OUTDIR/js_sourcemap_urls.txt"

        while IFS=$'\t' read -r hashfile origurl score; do
            hash=$(echo "$hashfile" | sed 's/\.js$//')
            jsfile="$OUTDIR/js_analysis/${hash}.js"
            [ -f "$jsfile" ] || continue

            mapref=$(grep -oE "sourceMappingURL=\S+" "$jsfile" 2>/dev/null \
                | head -1 | sed 's/sourceMappingURL=//')
            [ -z "$mapref" ] && continue

            if echo "$mapref" | grep -qE "^https?://"; then
                mapurl="$mapref"
            else
                base=$(echo "$origurl" | sed 's|[^/]*$||')
                mapurl="${base}${mapref}"
            fi

            echo "$mapurl" >> "$OUTDIR/js_sourcemap_urls.txt"
            mapfile_out="$OUTDIR/js_sourcemaps/${hash}.map"
            curl -sf --max-time 15 -L -A "$UA" \
                "$mapurl" -o "$mapfile_out" 2>/dev/null \
                || rm -f "$mapfile_out"
        done < "$OUTDIR/js_interesting_files.txt"

        MAPS_FETCHED=$(find "$OUTDIR/js_sourcemaps" -type f -name "*.map" 2>/dev/null | wc -l | tr -d ' ')
        echo -e "${GREEN}    => $MAPS_FETCHED source maps fetched${NC}"
    else
        for f in js_endpoints js_secrets js_params js_endpoints_jsluice js_endpoints_grep js_secrets_jsluice js_secrets_grep js_interesting_files; do
            : > "$OUTDIR/${f}.txt"
        done
    fi
else
    for f in js_endpoints js_secrets js_params js_endpoints_jsluice js_endpoints_grep js_secrets_jsluice js_secrets_grep js_interesting_files; do
        : > "$OUTDIR/${f}.txt"
    done
fi

ENDPOINTS_COUNT=$(count "$OUTDIR/js_endpoints.txt")
SECRETS_COUNT=$(count "$OUTDIR/js_secrets.txt")
PARAMS_COUNT=$(count "$OUTDIR/js_params.txt")
echo -e "${GREEN}    => $ENDPOINTS_COUNT endpoints | $SECRETS_COUNT potential secrets | $PARAMS_COUNT params | $TAGGED_COUNT tagged for review${NC}"
stage_done

# ============================================================
# STAGE 8b — Cloud bucket harvest + scan (NEW)
# Runs AFTER JS/URL collection so the data exists.
# Three sources of candidate buckets, all merged + scanned:
#   (a) real bucket refs harvested from collected URLs + JS
#   (b) cloud_enum findings from stage 3b (if any)
#   (c) company-name permutations (dashed + undashed variants)
# Then s3scanner checks permissions on the whole deduped list.
# ============================================================
stage "8b/10" "Cloud bucket harvest + scan"

HARVEST_BUCKETS="$OUTDIR/_harvest_buckets.txt"
: > "$HARVEST_BUCKETS"

# ---- (a) Harvest real bucket references from collected recon data ----
# Search everything we gathered: archived URLs, crawled URLs, JS endpoints,
# JS links, and the raw downloaded JS files themselves.
HARVEST_SOURCES=(
    "$OUTDIR/all_urls.txt"
    "$OUTDIR/js_endpoints.txt"
    "$OUTDIR/js_endpoints_grep.txt"
    "$OUTDIR/js_endpoints_jsluice.txt"
    "$OUTDIR/js_links.txt"
)

# AWS S3 — virtual-hosted style: <bucket>.s3[.-region].amazonaws.com
grep -rhoE "[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3[.-][a-z0-9.-]*amazonaws\.com" \
    "${HARVEST_SOURCES[@]}" "$OUTDIR/js_analysis/" 2>/dev/null \
    | sed -E 's#\.s3[.-].*##' \
    | sort -u >> "$HARVEST_BUCKETS" || true

# AWS S3 — path style: s3.amazonaws.com/<bucket> (anchored to avoid
# grabbing path segments that follow a virtual-hosted bucket hostname)
grep -rhoE "(^|[^.a-z0-9-])s3[.-][a-z0-9-]*\.amazonaws\.com/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]" \
    "${HARVEST_SOURCES[@]}" "$OUTDIR/js_analysis/" 2>/dev/null \
    | sed -E 's#.*amazonaws\.com/##' \
    | sort -u >> "$HARVEST_BUCKETS" || true

# AWS S3 — s3:// scheme
grep -rhoE "s3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]" \
    "${HARVEST_SOURCES[@]}" "$OUTDIR/js_analysis/" 2>/dev/null \
    | sed -E 's#s3://##' \
    | sort -u >> "$HARVEST_BUCKETS" || true

HARVEST_RAW=$(count "$HARVEST_BUCKETS")
echo "    -> harvested $HARVEST_RAW S3 references from recon data"

# Also capture GCS + Azure references (for reporting, not s3scanner)
grep -rhoE "[a-z0-9_-]+\.storage\.googleapis\.com" \
    "${HARVEST_SOURCES[@]}" "$OUTDIR/js_analysis/" 2>/dev/null \
    | sort -u > "$OUTDIR/_harvest_gcs.txt" || true
grep -rhoE "[a-z0-9-]+\.blob\.core\.windows\.net" \
    "${HARVEST_SOURCES[@]}" "$OUTDIR/js_analysis/" 2>/dev/null \
    | sort -u > "$OUTDIR/_harvest_azure.txt" || true
GCS_REFS=$(count "$OUTDIR/_harvest_gcs.txt")
AZURE_REFS=$(count "$OUTDIR/_harvest_azure.txt")
[ "$GCS_REFS" -gt 0 ] && echo "    -> $GCS_REFS GCS references found"
[ "$AZURE_REFS" -gt 0 ] && echo "    -> $AZURE_REFS Azure references found"

# ---- (b) Pull bucket names out of stage 3b's cloud_enum S3 output ----
if [ -f "$OUTDIR/_cloud_s3.txt" ]; then
    grep -oE "[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3[.-][a-z0-9.-]*amazonaws\.com" \
        "$OUTDIR/_cloud_s3.txt" 2>/dev/null \
        | sed -E 's#\.s3[.-].*##' \
        | sort -u >> "$HARVEST_BUCKETS" || true
fi

# ---- (c) Company-name permutations (dashed + undashed) ----
# Build seeds from each input target's first label, e.g. cwlmetatech.com -> cwlmetatech
# Also generate a dashed variant by splitting camel/word boundaries is hard in bash,
# so we cover common manual splits via a suffix list applied to each seed.
: > "$OUTDIR/_bucket_seeds.txt"
while IFS= read -r t; do
    [ -z "$t" ] && continue
    # skip IPs
    echo "$t" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' && continue
    seed=$(echo "$t" | awk -F'.' '{print $1}')
    echo "$seed" >> "$OUTDIR/_bucket_seeds.txt"
done < "$OUTDIR/_input_targets.txt"
sort -u "$OUTDIR/_bucket_seeds.txt" -o "$OUTDIR/_bucket_seeds.txt"

SUFFIXES="-prod -production -dev -development -staging -stage -test -qa -uat \
-backup -backups -bak -assets -static -media -images -img -uploads -upload \
-data -files -public -private -internal -logs -log -db -database -dump -archive \
-cdn -web -www -app -api -config -secrets -temp -tmp"

while IFS= read -r seed; do
    [ -z "$seed" ] && continue
    # bare seed
    echo "$seed"
    # seed with each suffix (both dash and no-dash joining)
    for suf in $SUFFIXES; do
        echo "${seed}${suf}"                 # cwlmetatech-prod
        echo "${seed}${suf//-/}"             # cwlmetatechprod
        echo "${seed}_${suf#-}"              # cwlmetatech_prod
    done
done < "$OUTDIR/_bucket_seeds.txt" \
    | sort -u >> "$HARVEST_BUCKETS"

# ---- Final candidate list: dedupe, lowercase, sanity-filter ----
# Valid S3 bucket names: 3-63 chars, lowercase letters/digits/dots/hyphens.
sort -u "$HARVEST_BUCKETS" \
    | tr '[:upper:]' '[:lower:]' \
    | grep -E '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$' \
    | sort -u > "$OUTDIR/cloud_buckets_candidates.txt"

CAND_COUNT=$(count "$OUTDIR/cloud_buckets_candidates.txt")
echo "    -> $CAND_COUNT total candidate buckets to scan (harvested + cloud_enum + permutations)"

# ---- Scan each candidate with s3scanner, append JSON ----
# Appends to the SAME cloud_assets.json the colleague's stage 3b created,
# so the dashboard sees harvested buckets too.
if command -v s3scanner >/dev/null 2>&1 && [ "$CAND_COUNT" -gt 0 ]; then
    touch "$OUTDIR/cloud_assets.json"
    SCANNED=0
    while IFS= read -r bucket; do
        [ -z "$bucket" ] && continue
        SCANNED=$((SCANNED + 1))
        # Progress every 25 buckets to avoid log spam
        if [ $((SCANNED % 25)) -eq 0 ]; then
            echo "      -> scanned $SCANNED/$CAND_COUNT..."
        fi
        s3scanner --bucket "$bucket" -json 2>/dev/null \
            >> "$OUTDIR/cloud_assets.json" || true
    done < "$OUTDIR/cloud_buckets_candidates.txt"
    echo "    -> scanned $SCANNED candidates with s3scanner"

    # Refresh the human-readable summary from the (now larger) JSON.
    # Only keep buckets that actually exist (have a name) and dedupe.
    jq -r 'select(.name) | "[\(.grants // "private")] \(.name) [\(.region // "unknown")]"' \
        "$OUTDIR/cloud_assets.json" 2>/dev/null \
        | sort -u >> "$OUTDIR/cloud_assets.txt" || true
    sort -u "$OUTDIR/cloud_assets.txt" -o "$OUTDIR/cloud_assets.txt"
else
    if ! command -v s3scanner >/dev/null 2>&1; then
        echo -e "    ${YELLOW}-> s3scanner not installed, candidates saved but not scanned${NC}"
    fi
fi

CLOUD_COUNT=$(count "$OUTDIR/cloud_assets.txt")
echo -e "${GREEN}    => $CLOUD_COUNT cloud assets total (after harvest + scan)${NC}"
stage_done

# ============================================================
# STAGE 9 — Nuclei (skippable with --no-nuclei)
# ============================================================
stage "9/10" "Nuclei scan (high+critical+medium only)"

if [ "$RUN_NUCLEI" -eq 0 ]; then
    echo -e "${BLUE}    skipped: --no-nuclei flag set${NC}"
    : > "$OUTDIR/nuclei_findings.txt"
    FINDINGS_COUNT=0
elif [ "$LIVE_COUNT" -gt 0 ]; then
    nuclei -l "$OUTDIR/live_urls.txt" \
           -severity high,critical,medium \
           -silent \
           -o "$OUTDIR/nuclei_findings.txt" 2>/dev/null || true
    FINDINGS_COUNT=$(count "$OUTDIR/nuclei_findings.txt")
    echo -e "${GREEN}    => $FINDINGS_COUNT findings${NC}"
else
    : > "$OUTDIR/nuclei_findings.txt"
    FINDINGS_COUNT=0
    echo -e "${GREEN}    => $FINDINGS_COUNT findings${NC}"
fi
stage_done

# ============================================================
# STAGE 10 — AI JS Analysis (optional)
# ============================================================
stage "10/10" "AI JS Analysis (optional)"

if [ -f "$SCRIPT_DIR/ai_js_analyzer.py" ]; then
    if python3 "$SCRIPT_DIR/ai_js_analyzer.py" "$OUTDIR" 2>"$OUTDIR/_ai_error.log"; then
        echo -e "${GREEN}    => AI report saved${NC}"
    else
        echo -e "${RED}    AI analysis failed — see _ai_error.log${NC}"
    fi
else
    echo -e "${YELLOW}    skipped (ai_js_analyzer.py not present)${NC}"
fi
stage_done

# ============================================================
# Cleanup
# ============================================================
rm -f "$OUTDIR"/_*.txt 2>/dev/null || true

# ============================================================
# Summary
# ============================================================
PIPELINE_END=$(date +%s)
TOTAL_TIME=$((PIPELINE_END - PIPELINE_START))

echo ""
echo -e "${BLUE}=== Recon complete: $TARGET (${TOTAL_TIME}s total) ===${NC}"
printf "%-22s %s\n" "Mode:"                  "$MODE ($INPUT_KIND)"
printf "%-22s %s\n" "Subdomains:"            "$SUB_COUNT"
printf "%-22s %s\n" "Resolved:"              "$RESOLVED_COUNT"
printf "%-22s %s\n" "Live web servers:"      "$LIVE_COUNT"
printf "%-22s %s\n" "  on alt ports:"        "$ALTPORT_COUNT"
printf "%-22s %s\n" "Archive URLs:"          "$ARCHIVE_COUNT"
printf "%-22s %s\n" "Crawled URLs:"          "$CRAWL_COUNT"
printf "%-22s %s\n" "ffuf hits:"             "$FFUF_FINDINGS"
printf "%-22s %s\n" "Unique URL patterns:"   "$URL_COUNT"
printf "%-22s %s\n" "JS files:"              "$JS_COUNT"
printf "%-22s %s\n" "JS endpoints:"          "$ENDPOINTS_COUNT"
printf "%-22s %s\n" "JS potential secrets:"  "$SECRETS_COUNT"
printf "%-22s %s\n" "JS files tagged:"       "$TAGGED_COUNT"
printf "%-22s %s\n" "Nuclei findings:"       "$FINDINGS_COUNT"
printf "%-22s %s\n" "Takeover candidates:"   "$TAKEOVER_COUNT"
printf "%-22s %s\n" "Source maps fetched:"   "$MAPS_FETCHED"
printf "%-22s %s\n" "Bucket candidates:"     "${CAND_COUNT:-0}"
printf "%-22s %s\n" "Cloud assets found:"    "$CLOUD_COUNT"

echo ""
echo "Output saved in: $OUTDIR"
echo ""
echo "Files for triage:"
echo "  - live_hosts.txt           (titles, tech, status)"
echo "  - altport_hosts.txt        (non-standard ports)"
echo "  - all_urls.txt             (deduped URL patterns)"
echo "  - ffuf_findings.txt        (directory fuzzing results)"
echo "  - js_endpoints.txt         (combined jsluice + grep)"
echo "  - js_secrets.txt           (combined jsluice + grep)"
echo "  - js_interesting_files.txt (top 10 JS files for deep review)"
echo "  - nuclei_findings.txt      (high/critical vulns)"
echo "  - cloud_assets.txt         (open/public cloud buckets)"
echo "  - cloud_assets.json        (s3scanner JSON for dashboard)"
echo "  - cloud_buckets_candidates.txt (all buckets tested: harvested+permuted)"