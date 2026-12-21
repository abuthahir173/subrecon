A Python-based passive and active subdomain enumeration tool built for authorized bug bounty reconnaissance and web security practice.

## Features
- **Passive Discovery:** Queries `crt.sh` (Certificate Transparency logs) and `HackerTarget` API.
- **Active Brute-Forcing:** Resolves candidates using custom or SecLists DNS wordlists.
- **Concurrency:** Multi-threaded DNS resolution with configurable thread count and timeout.
- **Wildcard Filtering:** Automatically detects wildcard DNS records to reduce false positives.
- **Output Formats:** Saves live subdomains to plain text (`.txt`) and optional JSON (`.json`).

## Requirements
- Python 3.8+
- `dnspython`
- `requests`

## Installation
```bash
git clone https://github.com/abuthahir173/subrecon.git
cd subrecon
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
