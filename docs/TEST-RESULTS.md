# CampusGuard NIDS - detection test results

**Date:** 25 October 2026 (replay tests); 26 October 2026 (live test, below)
**Engine:** Suricata 7.0.3 (Ubuntu 24.04 LTS package)
**Test bed:** Ubuntu 24.04 on WSL1, Windows 11 Pro
**Rule set:** `policy/campus-local.rules`, 25 campus rules
**Configuration:** `suricata/campusguard-nids.yaml`, included into the packaged `suricata.yaml`
**Method:** `deploy/verify-rules.sh` replays each capture in `tests/pcaps/` through Suricata
(`suricata -r <pcap> -k none --runmode single`). For each attack capture, the test checks
that the expected signature ID fired. For the normal-traffic capture, it checks that **no**
campus signature fired.

## Results

| # | Capture (traffic replayed) | Expected | Result |
|---|---|---|---|
| 0 | Normal campus traffic: portal results lookup, news page containing the words "union" and "select", web search, one Moodle login, course page, DNS lookups, Office 365 TLS, 2 SSH connections, 4 pings | no alert | **PASS** - 0 alerts |
| 1 | 12 SSH connection attempts in 6 s from an Internet host | 1000001 | **PASS** |
| 2 | 16 RDP connection attempts in 8 s from an Internet host | 1000002 | **PASS** |
| 3 | Nmap XMAS scan packet (FIN+PSH+URG) | 1000003 | **PASS** |
| 4 | TCP NULL scan packet (no flags) | 1000004 | **PASS** |
| 5 | 39 ICMP echo requests from one student host to the server subnet | 1000005 | **PASS** |
| 6 | SQL injection `UNION SELECT` (URL-encoded) against the student portal | 1000010 | **PASS** |
| 7 | SQL injection `' or '1'='1` against the portal login | 1000011 | **PASS** |
| 8 | Directory traversal `../../../../etc/passwd` | 1000012 | **PASS** |
| 9 | Reflected XSS `<script>` (URL-encoded) | 1000013 | **PASS** |
| 10 | 22 Moodle login POSTs from one Internet host within 22 s | 1000014 | **PASS** |
| 11 | Web request with sqlmap User-Agent | 1000015 | **PASS** |
| 12 | Webshell command `?cmd=whoami` | 1000016 | **PASS** |
| 13 | Log4Shell `${jndi:ldap://…}` against Moodle | 1000020 | **PASS** |
| 14 | Shellshock `() { :; };` in an HTTP header | 1000021 | **PASS** |
| 15 | DNS lookup of fake university SSO domain | 1000030 | **PASS** |
| 16 | TLS connection to credential-harvesting site (SNI) | 1000031 | **PASS** |
| 17 | Windows .exe downloaded over plain HTTP | 1000032 | **PASS** |
| 18 | DNS lookup of a Tor `.onion` address | 1000033 | **PASS** |
| 19 | BitTorrent peer handshake from a hostel | 1000040 | **PASS** |
| 20 | Crypto-mining Stratum `mining.subscribe` from a lab PC | 1000041 | **PASS** |
| 21 | Inbound SMB (port 445) from the Internet | 1000042 | **PASS** |
| 22 | Cleartext FTP password sent to the administration network | 1000043 | **PASS** |
| 23 | Password POSTed over plain HTTP to an external site | 1000044 | **PASS** |
| 24 | Inbound Telnet from the Internet | 1000045 | **PASS** |

**Summary: 25 of 25 passed. Detection rate on the test set is 100%, with 0 false alarms on
normal traffic.**

## Issues found and fixed during testing

| Issue | Found by | Fix |
|---|---|---|
| Suricata refused the configuration: `No output module named eve-log.fileinfo` | `suricata -T` on the real engine | The EVE output type is `files` (it writes `event_type: fileinfo`). Corrected in `suricata/campusguard-nids.yaml`. |
| sid 1000014 (credential stuffing) raised one alert for **every** login after the 20th, so 22 logins gave 2 alerts and 1,000 logins would give 980 | Counting alerts per SID in the replay | Replaced `detection_filter` with `threshold: type both`: one alert per source per minute once 20 logins are reached (rev 2). |
| sid 1000043 (cleartext FTP) alerted twice for one password: once on the packet and once on the reassembled stream | Counting alerts per SID in the replay | Added `threshold: type limit, 1 per source per 5 minutes` (rev 2). |

After the fixes, the 24 attack captures produce exactly **24 alerts**, one per attack.

## End-to-end pipeline test

1. Suricata replayed all captures with current timestamps and wrote `eve.json`: 129 events, of which 26 were alerts before the duplicate fixes. The rest were HTTP, DNS, fileinfo and stats records.
2. The CampusGuard agent, configured as sensor **S4-WIRELESS**, read `eve.json` and sent it to the central server over the token-authenticated API: `sent 51 events (26 alerts stored)`.
3. The dashboard showed every alert with its campus zone, named host and campus priority. For example, *Cleartext FTP password sent to administrative network* (10.20.8.14 Academic Buildings → 10.40.1.20 **Administration**) was raised from Medium to **High** because the target zone is high-criticality.

## Live (real-time) capture test

**Date:** 26 October 2026
**Engine:** Suricata 8.0.7 for Windows, with Npcap 1.90 (WinPcap-compatible mode)
**Sensor:** a laptop's Wi-Fi adapter (Intel Dual Band Wireless-AC 8260, 10.224.211.176), listening to live traffic
**Rules:** `policy/campus-local.rules`, with the campus network variables from `suricata/campusguard-nids.yaml`
**Pipeline:** Suricata (live) → `eve.json` → CampusGuard agent (sensor S1-EDGE, polling every 1 s) → central server API → database and dashboard

Three harmless actions were performed on the laptop while Suricata listened. The time of
each action was recorded and compared with Suricata's detection time and the time the
alert was stored by the central server.

| Action on the laptop | Rule | Action (UTC) | Detected by Suricata | Stored in CampusGuard | Action → dashboard |
|---|---|---|---|---|---|
| DNS lookup of `univ-sso-login.example` (fake university SSO phishing domain) | 1000030 | 00:05:15.205 | 00:05:15.684 (+0.48 s) | 00:05:16.224 | **1.02 s** |
| DNS lookup of `campusguardtest.onion` (Tor hidden service) | 1000033 | 00:05:18.064 | 00:05:18.160 (+0.10 s) | 00:05:18.398 | **0.33 s** |
| HTTP POST with `password=` to `example.com` over plain HTTP | 1000044 | 00:05:20.553 | 00:05:21.579 (+1.03 s, includes the TCP connection) | 00:05:22.599 | **2.05 s** |

**Result:** live detection works. Every action was detected as it crossed the network
interface and appeared in the CampusGuard dashboard **within about 2 seconds**. Sensor
health statistics also reached the server every 10 seconds.

### Issue found and fixed during the live test

One phishing lookup produced **4 alerts**, because Windows retries a DNS lookup that
fails and asks for both IPv4 and IPv6 addresses. On a campus, one student clicking a
phishing link would flood the team with duplicates. Rules 1000030 and 1000031 now use
`threshold: type limit, track by_src, count 1, seconds 600` (rev 2). Re-tested live: two
lookups (about 8 DNS queries) gave **1 alert**. The 25 replay tests still pass after the
change.

## Software tests

`pytest` runs 43 automated tests: rule parser and linter, enrichment and database, eve.json
tailing with log rotation, the rule build/test/install/rollback pipeline, and the web
application (sensor authentication, login lockout, CSRF protection, role permissions, triage
flow, CSV injection protection), plus administrator pages, own-password change, per-sensor tokens and e-mail delivery. All 43 pass.

## How to repeat this test

On any Ubuntu machine with Suricata installed:

```bash
sudo install -m 0644 suricata/campusguard-nids.yaml /etc/suricata/
echo "include: /etc/suricata/campusguard-nids.yaml" | sudo tee -a /etc/suricata/suricata.yaml
sudo ./deploy/verify-rules.sh
```


## Real Emerging Threats rules, rule manager and multi-sensor tests

**Date:** 20 November 2026 | **Engine:** Suricata 7.0.3 (WSL1) | **Server:** the dashboard on Windows

| Test | Result |
|---|---|
| `suricata-update` downloaded the real Emerging Threats Open ruleset | 69,492 rules loaded, 53,519 enabled, `suricata -T` passed |
| `campusguard-nids rules sync --force` on a sensor: pull campus policy from the server, download ET Open, build, test, archive, install | Installed 69,517 rules (the 25 campus rules plus ET). Second run reported *unchanged*. Reload reported a clear message because no Suricata daemon was running in this test |
| Normal-traffic capture with ET Open and the campus rules together | **0 alerts** |
| Three attack captures (sqli tautology, directory traversal, XSS) with ET Open loaded | Each campus signature fired. ET added its own alert for traversal and XSS as a second layer |
| Agent shipped the real Suricata `eve.json` to the server | `sent 32 events (31 alerts stored)`; the dashboard showed 31 alerts, the sensor *Healthy*, 53,544 rules loaded |
| Two sensor tokens: each token works only for its own sensor name | A token used with another sensor's name gets 401 (automated test) |
| E-mail: real SMTP conversation against a local test mail server | Test message delivered; five identical attacks produced one e-mail |
| Administrator pages: add and disable users, audit log, rule editor, change own password | Pass (automated tests and checked in the browser) |

**Defect found and fixed:** `suricata-update` refuses a bare `suricata` name, so the rule
manager failed when the configuration used a short program name. The manager now converts
program names to full paths. A test covers this.

**Note on method:** replaying all 24 captures in one folder shares flow state between files,
so 6 HTTP signatures did not fire in that batch. Replayed one at a time (as `verify-rules.sh`
does) they fire. Batch replay is therefore not used as evidence.

**Not covered:** a physical TAP on a production network, several sensors on separate hardware,
and delivery through a real institutional mail server.

Automated tests: 43 pass (`pytest`).
