#!/usr/bin/env bash
# Install the open-source scanning tool belt on a DEDICATED, AUTHORIZED scanning host.
#
# ⚠  Only run this on infrastructure you control and intend to use for authorized
#    testing. These are real network/web scanners. See docs/responsible-use.md.
#
# Without these tools, Vektor workers run in simulation mode automatically.
set -euo pipefail

echo "Installing Vektor AI scanner tool belt (Debian/Ubuntu)..."

sudo apt-get update
sudo apt-get install -y nmap

# ProjectDiscovery + recon tooling via Go.
if ! command -v go >/dev/null 2>&1; then
  echo "Go toolchain required for subfinder/httpx/nuclei. Install Go and re-run." >&2
  exit 1
fi

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# amass + theHarvester
sudo apt-get install -y amass theharvester || pipx install theHarvester || true

# Update nuclei templates.
nuclei -update-templates || true

echo "Done. Ensure \$HOME/go/bin is on PATH, then set VEKTOR_SCAN_SIMULATION=auto."
echo "Installed tools:"
for t in nmap subfinder httpx nuclei amass; do
  printf "  %-12s %s\n" "$t" "$(command -v "$t" 2>/dev/null || echo 'MISSING (will simulate)')"
done
