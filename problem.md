# PayBuddy Hybrid Hacking Toolkit — Implementation Plan

> Detailed step-by-step plan you can run from the console. Meant for safe, offline, authorized testing in a lab environment.

---

## Table of Contents

1. Project overview
2. Goals & safety rules
3. Prerequisites (software + files)
4. Project layout (directory structure)
5. How to run (CLI and safety flags)
6. Module-by-module implementation steps

   * Identity & Safety
   * Port Scanner (scan)
   * Password Assessment (auth_test)
   * Load/DOS simulator (stress)
   * Web Discovery (footprint)
   * Packet Capture & Analysis (pcap)
   * Logging & Reporting (report)
7. Testing checklist and lab setup
8. Example `identity.txt` and `consent.txt`
9. Logging format and hashing integrity
10. Deliverables and suggested future improvements

---

## 1) Project overview

A modular Python toolkit for *authorized* security testing of PayBuddy's APIs and wallet services. All modules must be implemented in Python (no external Kali tool calls). Tools must be rate-limited, safe-by-default, and require identity and consent files to run.

This document describes how to implement each component from the console, what files to create, and how to test safely.

---

## 2) Goals & safety rules

* **Never run against external, production systems**. Use a local VM or lab network.
* The toolkit must **abort** immediately if identity or consent files are missing or invalid.
* Enforce CLI flags `--identity` and `--consent` and provide a `--dry-run` mode for every module.
* No online brute-force; offline simulations only.
* Rate-limit network requests; limit client load for DOS to <= 200 simultaneous clients.
* All logs must be append-only and integrity-protected using SHA-256.

---

## 3) Prerequisites

Install required Python packages (create a virtualenv first):

```bash
python -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install scapy pyshark requests aiohttp python-docx reportlab matplotlib pandas tqdm
```

> Note: `pyshark` requires `tshark` installed on the system. If you want a pure-Python option, prefer `scapy` for capture/analysis.

Create two files in project root: `identity.txt` and `consent.txt` (see examples section).

---

## 4) Project layout (recommended)

```
paybuddy-toolkit/
├─ modules/
│  ├─ identity.py
│  ├─ scanner.py
│  ├─ auth_test.py
│  ├─ stress.py
│  ├─ footprint.py
│  ├─ pcap.py
│  └─ report.py
├─ tools/
│  └─ word_report_template.docx
├─ data/
│  ├─ wordlists/
│  └─ pcaps/
├─ logs/
├─ outputs/
│  ├─ reports/
│  └─ html/
├─ requirements.txt
├─ run.py
├─ identity.txt
├─ consent.txt
└─ README.md
```

`run.py` is the main CLI entrypoint that dispatches to modules.

---

## 5) How to run (CLI and safety flags)

All commands **require** either the two file flags or the explicit CLI flags. Example usage:

```bash
# Dry run of the port scanner
python run.py scan --target 192.168.56.101 --ports 1-1024 --dry-run --identity-file identity.txt --consent-file consent.txt

# Real run (lab only)
python run.py scan --target 192.168.56.101 --ports 1-1024 --threads 50 --output outputs/scan.json --identity-file identity.txt --consent-file consent.txt
```

Common flags (implement these in `argparse`):

* `--identity-file` (path) or `--identity` (string)
* `--consent-file` (path) or `--consent` (string)
* `--dry-run` (bool) — perform checks without sending network traffic
* `--verbose` (bool)
* module-specific flags (e.g., `--target`, `--ports`, `--max-clients`)

**Behavior:** if `identity` or `consent` is missing or empty, script prints a clear error and exits with non-zero code.

---

## 6) Module-by-module implementation steps

Below are concrete step-by-step instructions for each module. Each step gives a minimal implementation approach.

### A) Identity & Safety (`modules/identity.py`)

**Purpose:** Verify `identity.txt` and `consent.txt` before any action.

**Steps:**

1. Implement a function `check_identity_and_consent(identity_path, consent_path)` that:

   * Reads both files.
   * Ensures they are non-empty and contain at least a name and an authorization statement.
   * Optionally validate a regex for an email or contact number.
2. Implement `--identity` and `--consent` CLI flags. The CLI should call this function before dispatching to any module.
3. If files are missing or invalid, `print()` a helpful message (show name & registration from file if present) and `sys.exit(1)`.
4. Support a `--dry-run` mode that only checks safety files and prints what would have been run.

**Example minimal content** (do not copy into production):

```
Name: Haris Muttayab
Reg: QA-PayBuddy-001
Auth: I authorize PayBuddy internal testing on lab network only.
```

---

### B) Port Scanner (`modules/scanner.py`)

**Purpose:** TCP port scanning and banner grabbing in pure Python.

**High level approach:** Use `asyncio` with a semaphore to control concurrency, or threads with `socket`.

**Steps:**

1. Provide options: `--target`, `--ports` (range like `1-1024` or comma list `22,80,443`), `--threads` or `--concurrency`.
2. Use `asyncio.open_connection` (Python 3.7+) for async TCP connect attempts.
3. For each open port, attempt a small banner read (`sock.recv(1024)` or `reader.read(1024)`) with a short timeout.
4. Record results to a JSON structure and optionally save an HTML table for easier viewing.
5. Export: `outputs/scan.json` and `outputs/scan.html`.
6. Respect `--dry-run` and `--identity` checks.
7. Limit maximum concurrency default to a safe value (e.g., 100).

**Additional:** implement `--banner-probe` to send a simple probe like `HEAD / HTTP/1.0\r\n\r\n` to port 80/443 to elicit banners.

---

### C) Password Assessment (`modules/auth_test.py`)

**Purpose:** Policy checks and offline hash testing (simulation only). No online credential stuffing.

**Steps:**

1. Implement a policy checker function: checks length, character classes, dictionary words, entropy estimate.

   * Entropy: simple estimate `entropy = sum(log2(pool_size) for each char)` or use `zxcvbn` if allowed.
2. Hash simulation: show what a password would look like hashed with `sha256`, `bcrypt` (if bcrypt available), or `pbkdf2_hmac`.
3. Offline check against a small local common-password list in `data/wordlists/common.txt` (do not ship large leaked lists).
4. Provide `--simulate` mode to check multiple candidate passwords read from a file but **never** attempt online login.
5. Output JSON with fields: `password`, `policy_passed`, `entropy_bits`, `hash_sha256`, `notes`

**Safety:** Clearly warn in UI that this is only offline simulation.

---

### D) Load / DOS Simulator (`modules/stress.py`)

**Purpose:** Controlled client load testing to observe latency and failure modes. Strict client limit (default <= 200).

**Steps:**

1. Implement using `aiohttp` or `asyncio` TCP connections.
2. CLI flags: `--target-url`, `--clients` (default 20, max 200), `--duration` (seconds), `--rate` (requests/sec per client), `--auto-throttle`.
3. For each virtual client, measure request latency and success/failure counts.
4. Record time-series of latency; after test generate a matplotlib plot and save as PNG in `outputs/`.
5. Implement `auto-throttle` that reduces client rate by X% upon repeated 5xx responses or rising latencies.
6. Write results into JSON for the report and a short CSV for plotting.

**Important limits:** Refuse if `--clients > 200` unless `--force` provided and `--consent` explicitly contains a higher allowance.

---

### E) Web Discovery / Footprinting (`modules/footprint.py`)

**Purpose:** Directory brute-force and subdomain probing — safe and rate-limited.

**Steps:**

1. CLI flags: `--target-url`, `--wordlist` (path), `--subdomains-file`, `--concurrency`, `--rate-limit` (requests/sec), `--timeout`.
2. Implement directory discovery using `aiohttp` with a small delay between requests controlled by a token-bucket or simple `asyncio.sleep()`.
3. Record responses of interest: 200, 301/302 (with location), 401/403 (potential restricted pages), 500+.
4. For subdomains, perform DNS lookups (using `asyncio.getaddrinfo`) or simple HTTP probes.
5. Save results to `outputs/footprint.json` and a short HTML summary.

**Safety:** default rate-limit should be very conservative (e.g., 2 req/s) and `--dry-run` must be supported.

---

### F) Packet Capture & Analysis (`modules/pcap.py`)

**Purpose:** Capture and analyze lab traffic using `scapy` or `pyshark` and save `.pcap` files and a parsed summary.

**Steps:**

1. Provide simple CLI: `--iface`, `--duration`, `--filter` (BPF), `--save pcap path`.
2. Use `scapy.sniff()` with count or timeout to capture traffic.
3. Save raw pcap to `data/pcaps/<timestamp>.pcap` using scapy's `wrpcap` or pyshark's capture object.
4. Parse capture to extract summary metrics: top talkers (IP pairs), protocols distribution, suspicious flags, TCP retransmits, average packet size.
5. Produce a small JSON summary file and a human-readable text or HTML summary.

**Note:** Capturing on interfaces may require elevated privileges. Document that in README and require user to run with appropriate privileges in the lab.

---

### G) Logging & Reporting (`modules/report.py`)

**Purpose:** Centralized append-only logs, SHA-256 checksums, and auto-generation of PDF/DOCX + JSON summary.

**Steps:**

1. Implement a logging wrapper `safe_logger.append_log(event_dict)` that:

   * Appends a timestamped JSON line to `logs/master.log` (append-only open('a')).
   * After each append, compute SHA-256 of the file and write the digest to `logs/master.log.sha256`.
   * Optionally maintain per-module logs in `logs/module_name.log`.
2. At the end of a run, `report.py` collects outputs from `outputs/` and `logs/` and generates a summary JSON and a human report.

   * Use `python-docx` to produce a Word document and `reportlab` to produce a PDF (or convert docx -> pdf if desired).
   * Include small embedded plots (from stress test), tables of open ports, and top findings.
3. Store final artifacts under `outputs/reports/` with timestamps and SHA checksums for each artifact.

**Integrity:** Generate SHA-256 for each generated file and store in the report JSON.

---

## 7) Testing checklist and lab setup

1. Create an isolated VM that exposes simple test services (e.g., SSH on 2222, HTTP on 8080 with a test banner, an API returning JSON). Use tools like `python -m http.server --bind 0.0.0.0 8080` for HTTP and `nc -l 2222` to simulate services.
2. Verify identity & consent check blocks runs when files are missing.
3. Test `scan` module with `--dry-run` first, then real runs against your VM.
4. Test `auth_test` with a sample list of weak and strong passwords.
5. Test `stress` with very small clients (10), confirm graphs are generated.
6. Test `footprint` pointing to local webserver and small wordlist.
7. Test `pcap` capturing loopback traffic (e.g., generate traffic by curling the test server).
8. Generate full `report` and verify the presence of JSON and docx/pdf.

---

## 8) Example `identity.txt` and `consent.txt`

**identity.txt**

```
Name: Haris Muttayab
Role: QA Engineer
Reg: QA-PAYBUDDY-001
Contact: haris@example.local
```

**consent.txt**

```
I, Haris Muttayab, confirm I am authorized to run security tests on PayBuddy lab systems under registration QA-PAYBUDDY-001.
Scope: 192.168.56.0/24 (lab network only)
Max Clients: 200
Date: 2025-11-27
```

---

## 9) Logging format and hashing integrity

* Use newline-delimited JSON (NDJSON) for append-only logs: one JSON object per line.
* Each write should be atomic: open file in append mode, write JSON + "\n", flush and fsync.
* After each log update, recompute SHA-256 for the file and save to `logs/master.log.sha256`.
* Example NDJSON line:

```json
{"ts": "2025-11-27T12:00:00Z", "module": "scan", "event": "port_open", "target": "192.168.56.101", "port": 22}
```

---

## 10) Deliverables and suggested future improvements

**Minimum deliverables:**

* Working Python modules as defined above
* README.md with usage examples
* Example `identity.txt` and `consent.txt`
* At least one lab test run with generated `outputs/reports/*` including docx/pdf and JSON

**Nice-to-have improvements:**

* Web UI dashboard (Flask/FastAPI) to display results
* Use `sqlite` to store results for complex queries
* Add unit tests and CI pipeline to validate `--dry-run` behavior
* Add plugin architecture so new checks can be added easily

---

If you want, I can now:

* Generate a runnable `run.py` CLI skeleton wired to each module.
* Create minimal starter code for one module (suggest starting with `identity.py` or `scanner.py`).

Tell me which file I should produce first and I will create it in the project canvas.
