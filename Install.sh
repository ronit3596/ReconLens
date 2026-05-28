```bash
#!/bin/bash

set -e

ROOT_DIR="$(pwd)"

echo "[*] Updating system..."

sudo apt update

# ============================================================
# APT PACKAGES
# ============================================================

echo "[*] Installing apt packages..."

sudo apt install -y \
    git \
    curl \
    wget \
    unzip \
    jq \
    python3 \
    python3-pip \
    python3-venv \
    golang-go \
    chromium \
    chromium-driver \
    dnsutils \
    whois \
    nmap \
    build-essential

# ============================================================
# CREATE FOLDERS
# ============================================================

echo "[*] Creating folders..."

mkdir -p tools
mkdir -p wordlists
mkdir -p output

# ============================================================
# INSTALL CLAUDE SKILL
# ============================================================

echo "[*] Installing Claude skill..."

mkdir -p /home/kali/.claude/skills/recon-triage

if [ -f "SKILL.md" ]; then
    cp SKILL.md /home/kali/.claude/skills/recon-triage/SKILL.md
    echo "    -> SKILL.md installed"
else
    echo "    -> WARNING: SKILL.md not found in repo root"
fi

# ============================================================
# PYTHON VENV
# ============================================================

echo "[*] Creating Python virtualenv..."

python3 -m venv venv

source venv/bin/activate

pip install --upgrade pip wheel setuptools

# ============================================================
# PYTHON PACKAGES
# ============================================================

echo "[*] Installing Python packages..."

pip install \
    requests \
    beautifulsoup4 \
    lxml \
    selenium \
    aiohttp \
    pyyaml \
    tldextract \
    colorama \
    rich \
    boto3 \
    dnspython \
    urllib3 \
    jsbeautifier

# ============================================================
# GO TOOLS
# ============================================================

echo "[*] Installing Go recon tools..."

export PATH=$PATH:$(go env GOPATH)/bin

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/PentestPad/subzy@latest
go install github.com/ffuf/ffuf/v2@latest

# ============================================================
# NUCLEI TEMPLATES
# ============================================================

echo "[*] Updating nuclei templates..."

nuclei -update-templates || true

# ============================================================
# S3SCANNER
# ============================================================

echo "[*] Installing s3scanner..."

if [ ! -d "tools/S3Scanner" ]; then
    git clone https://github.com/sa7mon/S3Scanner.git tools/S3Scanner
fi

cd tools/S3Scanner

pip install .

cd "$ROOT_DIR"

# ============================================================
# CLOUD_ENUM
# ============================================================

echo "[*] Installing cloud_enum..."

if [ ! -d "tools/cloud_enum" ]; then
    git clone https://github.com/initstring/cloud_enum.git tools/cloud_enum
fi

cd tools/cloud_enum

pip install .

cd "$ROOT_DIR"

# ============================================================
# CREATE cloud_enum WRAPPER
# ============================================================

echo "[*] Creating cloud_enum wrapper..."

sudo tee /usr/local/bin/cloud_enum > /dev/null << EOF
#!/bin/bash
source $ROOT_DIR/venv/bin/activate
python3 $ROOT_DIR/tools/cloud_enum/cloud_enum.py "\$@"
EOF

sudo chmod +x /usr/local/bin/cloud_enum

# ============================================================
# CREATE WORDLIST
# ============================================================

echo "[*] Creating ffuf wordlist..."

cat > wordlists/quick_recon.txt << 'EOF'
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
EOF

# ============================================================
# ADD GOPATH TO PATH
# ============================================================

echo "[*] Adding Go bin to PATH..."

if ! grep -q "GOPATH/bin" ~/.bashrc; then
    echo 'export PATH=$PATH:$(go env GOPATH)/bin' >> ~/.bashrc
fi

# ============================================================
# MAKE recon.sh EXECUTABLE
# ============================================================

if [ -f "recon.sh" ]; then
    chmod +x recon.sh
fi

# ============================================================
# DONE
# ============================================================

echo ""
echo "[+] Installation complete!"
echo ""
echo "Run:"
echo "    source ~/.bashrc"
echo ""
echo "Then verify:"
echo "    subfinder -h"
echo "    cloud_enum -h"
echo "    nuclei -h"
echo ""
echo "Start recon:"
echo "    ./recon.sh example.com"
```
