# CyberGhost Netscan (`netscan`)

A terminal-based LAN & SSH probe recon tool written in Python.

## Features
- Probes target IPv4 ranges on port `22` (or custom port) with a configurable placeholder username.
- Classifies responses (`SSH OPEN`, `CONN REFUSED`, `ARP ACTIVE`, `THIS DEVICE`).
- Resolves local interfaces, MAC vendors (with optional local prefix files and randomized MAC detection), and available hostnames.
- Responsive block output designed to stay readable across terminal zoom levels.

## Installation (Kali / Debian)
```bash
git clone [https://github.com/](https://github.com/)<your-username>/netscan.git
cd netscan
sudo cp netscan.py /usr/local/bin/netscan
sudo chmod +x /usr/local/bin/netscan

"


'''


```


cat <<'EOF' > README.md
# CyberGhost Netscan (netscan)

A terminal-based LAN and SSH probe recon tool written in Python.

## Features
- Probes target IPv4 ranges on port 22 (or custom port) with a placeholder username.
- Classifies responses (`SSH OPEN`, `CONN REFUSED`, `ARP ACTIVE`, `THIS DEVICE`).
- Resolves local interfaces, MAC vendors, and available hostnames.
- Block output formatted to stay readable across terminal zoom levels.

## Installation (Kali / Debian)
    git clone https://github.com/<your-username>/netscan.git
    cd netscan
    sudo cp netscan.py /usr/local/bin/netscan
    sudo chmod +x /usr/local/bin/netscan

## Usage
    netscan

## Disclaimer
Use this tool only on networks and systems that you own or have explicit authorization to test.
