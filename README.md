# CampusGuard NIDS

A **signature-based Network Intrusion Detection System** for a university campus network.
Suricata does the packet capture and signature matching. CampusGuard NIDS adds everything a
campus ICT team needs around it: campus signatures, safe rule updates, alert collection
with campus context, a triage dashboard, e-mail alerts and an installer.

```
 Internet ─ Border router ─ Firewall ──TAP──► [S1 Edge sensor]
                               │
                          Core switches
        ┌──────────┬──────────┼───────────┬────────────┐
     Data centre  Academic   Admin     Residence    Wireless controller
      SPAN/TAP►S2  SPAN►S3   SPAN►S3   (optional S5)  SPAN►S4

 Each sensor:  NIC ─► Suricata (decode ► stream ► app-layer ► signature match) ─► eve.json
                                                    │
                     campusguard-nids agent (tails eve.json, HTTPS, retries) ──┐
                     campusguard-nids rules sync (every 15 min) ◄── policy ─┐  │
                                                                       │  ▼
 Central server:  nginx (HTTPS) ─► campusguard-nids server ─► SQLite ─► dashboard / e-mail
```

## What is in the box

| Part | File(s) | What it does |
|---|---|---|
| Campus signatures | `policy/campus-local.rules` | 24 campus rules plus one pass rule: brute force, scans, SQLi/XSS/traversal against the portal and LMS, Log4j, Shellshock, phishing domains, P2P, crypto-mining, cleartext passwords |
| Tuning files | `policy/disable.conf`, `enable.conf`, `modify.conf`, `threshold.config` | Standard suricata-update and Suricata tuning files |
| Suricata settings | `suricata/campusguard-nids.yaml` | Campus address groups (`$HOME_NET`, `$WEB_SERVERS`, …), AF_PACKET capture, EVE JSON output, alert-only PCAP |
| Rule linter | `campusguard_nids/rulelint.py` | Parses Snort/Suricata rule syntax and blocks broken rules before they reach a sensor |
| Rule manager | `campusguard_nids/rulemgr.py` | Pull policy → lint → `suricata-update` → `suricata -T` → archive → install → live reload; rollback |
| Sensor agent | `campusguard_nids/agent.py` | Follows `eve.json` (survives log rotation), ships alerts and stats, never loses events during outages |
| Enrichment | `campusguard_nids/enrich.py` | Maps IPs to campus zones and named hosts; raises priority for attacks on critical zones |
| Central server | `campusguard_nids/web/` | Sensor API (token-authenticated) and the SOC dashboard: overview, alert triage, notes, suppression, rule editing, sensor health, users, audit log |
| Notifications | `campusguard_nids/notifier.py` | E-mail for high-priority alerts, at most one per signature and source every 30 minutes |
| Deployment | `deploy/` | Ubuntu installer, systemd services and timers, nginx HTTPS, NIC tuning |
| Detection tests | `tools/make_test_pcaps.py`, `tests/pcaps/`, `deploy/verify-rules.sh` | One attack capture per campus signature, replayed through Suricata to prove each rule fires |

## Try it on a laptop (no Suricata needed)

Windows:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-demo.ps1
```

The script creates the database and an `admin` account (the password is written to
`var\demo-credentials.txt`) and loads 72 hours of synthetic alerts. It then starts the
dashboard at http://127.0.0.1:5000, plus the agent and a live feed of new alerts. The
synthetic events use the real campus signatures and only documentation IP ranges.

Run the automated tests:

```powershell
.venv\Scripts\python.exe -m pytest
```

## Deploy on the campus network

Requirements: Ubuntu Server 22.04/24.04 LTS. Sizing:

- **Edge sensor:** 16+ cores, 64–128 GB RAM, Intel X710/E810 capture NIC.
- **Distribution sensors:** smaller boxes are fine.
- **Central server:** 4 vCPU, 8 GB RAM, SSD.

**1. Central server**

```bash
sudo ./deploy/install.sh server
```

This installs nginx with HTTPS, the dashboard service and a daily retention clean-up. It
generates a secret key and one token per sensor in `/etc/campusguard-nids/campusguard-nids.yaml`, and
asks for the first admin account. Then edit `zones:` and `assets:` to match the campus IP
plan, plus `notify.email` (keep the SMTP password in `/etc/campusguard-nids/secrets.env` as
`CAMPUSGUARD_NIDS_SMTP_PASSWORD=...`).

**2. Each sensor**

Cable the capture NIC to a TAP or SPAN port. The NIC has no IP address. The management
NIC sits on the management VLAN.

```bash
sudo SENSOR_NAME=S2-DATACENTRE SERVER_URL=https://nids.campus.local \
     API_TOKEN=<that sensor's token from the server config> \
     SERVER_CA=/path/to/server.crt ./deploy/install.sh sensor ens1f0
```

This installs Suricata from the OISF stable repository, applies `campusguard-nids.yaml`, turns
off NIC offloads, downloads ET Open plus the campus rules, and starts the agent and the
15-minute rule sync.

For a small campus or a lab, run both roles on one machine:
`sudo ./deploy/install.sh all ens1f0`.

**3. Prove detection works**

```bash
sudo /opt/campusguard-nids/verify-rules.sh
```

Each campus signature is tested against its attack capture, and each one should report
PASS.

**4. Tune (first 2–4 weeks)**

Review *Dashboard → Top signatures*. For noisy rules, use *Suppress* (one host) or
*Disable signature* (everywhere) on the alert page. Every change is written to the policy
files with the user, date and reason, recorded in the audit log, and picked up by all
sensors within 15 minutes.

### Sensor placement

| Sensor | Where | How |
|---|---|---|
| S1 Edge | Between the firewall's inside interface and the core (sees real internal IPs) | Passive fibre TAP |
| S2 Data centre | DC aggregation uplink (SIS, LMS, mail, DNS, AD) | TAP or SPAN |
| S3 Academic/Admin | Distribution uplinks | SPAN / RSPAN |
| S4 Wireless | Wired distribution side of the wireless controller (after CAPWAP decapsulation) | SPAN |

### Day-to-day commands

```bash
campusguard-nids rules sync --force     # on a sensor: rebuild now (also re-downloads ET rules)
campusguard-nids rules rollback         # on a sensor: go back to the previous ruleset
campusguard-nids rules lint --file /etc/campusguard-nids/policy/campus-local.rules
campusguard-nids create-user jdoe --role analyst
journalctl -u campusguard-nids-agent -u campusguard-nids-rules -u suricata -f
```

## Security of the system itself

- Sensors capture passively. If one fails, the network keeps running; only visibility is lost.
- Each sensor has its own API token, compared in constant time. Dashboard traffic is HTTPS only.
- Passwords are stored as salted hashes. After 5 failed logins the client is locked out for 5 minutes. Sessions expire after 8 hours.
- Every form is CSRF-protected. Pages are served with a strict Content-Security-Policy and no inline scripts. CSV exports are protected against formula injection.
- There are two roles: **analyst** (triage) and **admin** (tuning, rule editing, users). Every action goes into the audit log.
- Services run under systemd sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`).

## Limits of the signature-based approach

A signature system detects **known** attacks precisely and explains every alert. It does
not detect:

- zero-day attacks that have no signature yet;
- heavily obfuscated payloads;
- the contents of encrypted traffic (only TLS metadata such as SNI is visible);
- misuse of valid accounts.

These limits are inherent to the method and should be stated in any evaluation.

See [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) for a full walk-through of the system, [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for putting it on a real campus network, and [docs/TEST-RESULTS.md](docs/TEST-RESULTS.md) for what has been tested.
