# CampusGuard NIDS - detection test results

**Date:** 25 October 2026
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

## Software tests

`pytest` runs 26 automated tests: rule parser and linter, enrichment and database, eve.json
tailing with log rotation, the rule build/test/install/rollback pipeline, and the web
application (sensor authentication, login lockout, CSRF protection, role permissions, triage
flow, CSV injection protection). All 26 pass.

## How to repeat this test

On any Ubuntu machine with Suricata installed:

```bash
sudo install -m 0644 suricata/campusguard-nids.yaml /etc/suricata/
echo "include: /etc/suricata/campusguard-nids.yaml" | sudo tee -a /etc/suricata/suricata.yaml
sudo ./deploy/verify-rules.sh
```
