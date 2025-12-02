# PayBuddy Hybrid Hacking Toolkit

A modular Python toolkit for authorized security testing of PayBuddy's APIs and wallet services.

## Installation

1. Create virtualenv: `python -m venv venv`
2. Activate: `source venv/bin/activate` (Linux/Mac) or `venv\Scripts\activate` (Windows)
3. Install deps: `pip install -r requirements.txt`

## Usage

All commands require identity and consent verification. Global flags like --identity-file, --consent-file, --dry-run must come before the module name.

### Port Scanner

```bash
python run.py --identity-file identity.txt --consent-file consent.txt scan --target 192.168.56.101 --ports 1-1024
```

### Password Assessment

```bash
python run.py --identity-file identity.txt --consent-file consent.txt auth_test --passwords-file data/passwords.txt
```

### Load Stress Test

```bash
python run.py --identity-file identity.txt --consent-file consent.txt stress --target-url http://example.com --clients 20 --duration 60
```

### Web Footprint

```bash
python run.py --identity-file identity.txt --consent-file consent.txt footprint --target-url http://example.com
```

### Packet Capture

```bash
python run.py --identity-file identity.txt --consent-file consent.txt pcap --iface eth0 --duration 60
```

### Generate Report

```bash
python run.py --identity-file identity.txt --consent-file consent.txt report
```

## Safety

- Always use `--dry-run` first.
- Only test on authorized lab networks.
- Respect rate limits and client limits.