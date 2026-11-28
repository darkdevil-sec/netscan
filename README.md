# CyberGhost Netscan (`netscan`)

A terminal-based LAN and SSH probe recon tool written in Python.

## Features

- Probes target IPv4 ranges on port `22` (or a custom port) with a configurable placeholder username.
- Classifies responses: `SSH OPEN`, `CONN REFUSED`, `ARP ACTIVE`, `THIS DEVICE`.
- Resolves local interfaces, MAC vendors (with optional local prefix files and randomized MAC detection), and available hostnames.
- Responsive block output designed to stay readable across terminal zoom levels.

## Requirements

- Linux (tested on Kali / Debian)
- Python 3
- Root privileges (`sudo`) may be needed for ARP-based detection

## Installation (Kali / Debian)

```bash
git clone https://github.com/darkdevil-sec/netscan.git
cd netscan
sudo cp netscan.py /usr/local/bin/netscan
sudo chmod +x /usr/local/bin/netscan
```

## Usage

```bash
netscan
```

Run it from any terminal and follow the prompts to choose the target range and port.

## Output Status Guide

| Status | Meaning |
|---|---|
| `SSH OPEN` | The port accepted a connection and responded as SSH |
| `CONN REFUSED` | The host is up, but the port is closed |
| `ARP ACTIVE` | The host answered on the local network via ARP |
| `THIS DEVICE` | The address belongs to your own machine |

## Disclaimer

Use this tool only on networks and systems that you own or have explicit authorization to test. The author is not responsible for misuse.

## License

MIT
