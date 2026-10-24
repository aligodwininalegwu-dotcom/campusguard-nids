# How CampusGuard NIDS works

The clearest way to understand the system is to follow one attack from the moment it
reaches the campus to the moment an ICT officer closes the case.

## The story of one attack

**The attack.** It is 10:14 at night. Someone on the Internet, at 198.51.100.12, types
this into the student results portal:

```
https://portal.campus.example/results.php?matric=1' UNION SELECT username,password FROM users--
```

They are trying SQL injection: tricking the database into returning every username and
password.

### 1. The packet is copied off the wire (the TAP)

The request passes through the border firewall, which allows it because it is ordinary web
traffic on port 80/443 to a public server. Between the firewall and the core switch sits a
**network TAP**. A TAP is a small passive box that copies every packet onto a second cable
without touching the original. The student portal never knows it is being watched. If the
sensor crashed, the network would not notice.

That second cable goes into the **capture NIC** of sensor **S1-EDGE**. The NIC has no IP
address, so nobody can attack it over the network. It only listens.

### 2. Suricata receives and decodes it

The Linux kernel hands the packet to Suricata through **AF_PACKET**, a fast zero-copy
interface. The NIC hashes each connection to one CPU worker thread, so both directions of
the conversation land on the same thread.

The **decoder** peels the packet like an onion:

```
Ethernet → VLAN → IPv4 (198.51.100.12 → 192.0.2.10) → TCP (port 41822 → 80) → payload
```

### 3. The stream is reassembled and the HTTP is understood

An attacker might split `UNION SELECT` across two packets, or send the packets out of order,
to slip past a naive scanner. Suricata's **stream engine** puts the TCP conversation back
together in the right order, exactly as the web server will see it.

The **HTTP parser** then understands the request. It pulls out the method, host, URI and
user-agent, and **normalises** the URI: `%20` becomes a space, and `%27` becomes `'`.
Encoding tricks are undone before matching.

### 4. The signature matches (the heart of the system)

Suricata has about 40,000 signatures loaded: Emerging Threats Open plus our campus rules.
It does not try all 40,000 against every packet. Each rule has one "fast pattern", and all
the fast patterns are compiled into one automaton (Aho-Corasick or Hyperscan) that scans
the data once. Only rules whose pattern was seen are checked in full.

Our campus rule `sid:1000010` lives in `policy/campus-local.rules`:

```
alert http $EXTERNAL_NET any -> $WEB_SERVERS any (
    msg:"CAMPUS WEB SQL injection UNION SELECT in URI";
    flow:established,to_server;          # only real, connected client→server traffic
    http.uri;                            # look only inside the normalised URI
    content:"union"; nocase;             # the cheap fast-pattern check
    content:"select"; nocase; distance:0;   # "select" must come after "union"
    pcre:"/union\s+(all\s+)?select/i";   # the precise final check
    classtype:web-application-attack;    # => severity 1 (High)
    sid:1000010; rev:1;)
```

Read left to right:

- **alert**: raise an alarm. A passive IDS never drops traffic.
- **http**: an HTTP rule.
- **$EXTERNAL_NET any -> $WEB_SERVERS any**: from anywhere outside the campus to one of
  our web servers. Those variables are defined once in `suricata/campusguard-nids.yaml`, so the
  rule cannot fire on random traffic between two student laptops.
- The **options** in brackets are checked one by one. All of them must match.

They all match, so Suricata writes one line of JSON into `/var/log/suricata/eve.json`:

```json
{"timestamp":"2026-10-24T22:14:03.512+0100","event_type":"alert","src_ip":"198.51.100.12",
 "dest_ip":"192.0.2.10","dest_port":80,"proto":"TCP","app_proto":"http",
 "alert":{"signature_id":1000010,"signature":"CAMPUS WEB SQL injection UNION SELECT in URI",
          "category":"Web Application Attack","severity":1},
 "http":{"hostname":"portal.campus.example","url":"/results.php?matric=1' UNION SELECT ..."}}
```

Because `pcap-log` runs in `conditional: alerts` mode, the actual packets of this
conversation are also saved. That is the evidence.

### 5. The agent ships it to the central server

On the same sensor, `campusguard-nids agent` is reading `eve.json` the way `tail -f` would. It
picks up the new line, waits until the line is complete, and sends it with other recent
events to the central server over HTTPS. The request carries the sensor's own secret token.

Only after the server replies "stored" does the agent remember its new position in the
file. If the server or the network is down, the agent keeps retrying from the last
confirmed position, waiting longer between attempts up to one minute. **No alert is lost.**
If the log is rotated at midnight, the agent notices that the file changed and starts on the
new one.

### 6. The server adds campus context (enrichment)

The API (`/api/ingest`) checks the token, then `enrich.py` looks the addresses up in the
campus map in `campusguard-nids.yaml`:

| Address | Zone | Host |
|---|---|---|
| 198.51.100.12 | External | – |
| 192.0.2.10 | Public DMZ (criticality **high**) | student-portal |

Suricata said severity 1, and the target is a high-criticality zone, so the **campus
priority** is **High**. The rule is simple: an attack on the data centre, administration or
DMZ is raised one level, because those systems hold student records and finances.

The time is converted to UTC so alerts from all sensors sort correctly. The alert is saved
in the database with status **new**.

### 7. People are told

The alert is High priority, so `notifier.py` e-mails `security@campus.local`. If the
attacker fires 500 more injection attempts in the next minute, there is still only one
e-mail per signature and source every 30 minutes, so the inbox does not flood.

### 8. An analyst triages it

The ICT security officer opens the dashboard. The red **Open high-priority** tile has gone
up by one. They click it, then click the alert, and see:

- what happened, from where, to which named server;
- the HTTP request and the raw payload;
- **related alerts** from the same attacker. Did they also scan SSH? Try Log4j on Moodle?

They answer three questions:

1. **Is it real?** The URI clearly contains an injection.
2. **Did it work?** They check the portal's web logs and the HTTP response size.
3. **What next?** They block 198.51.100.12 on the firewall and ask the web team to check
   that the page uses parameterised queries.

They set the status to *investigating*, then *resolved*, and leave a note:
"Blocked at FW, web team confirmed page safe, ticket #4471". Each step is recorded in the
audit log.

### 9. The system gets better (tuning)

Suppose next week the alert list fills with SSH brute-force alerts from the university's
own authorised vulnerability scanner. The admin opens one of those alerts and clicks
**Suppress sid 1000001 for source 10.10.99.10**, with the reason "Authorised scanner,
ICT-SEC". That writes a line to `threshold.config`, stamped with the user, date and reason.

Within 15 minutes, every sensor's `campusguard-nids rules sync` notices that the policy version
changed and runs this pipeline:

```
download policy ─► lint campus rules ─► suricata-update (ET Open + campus rules)
      ─► suricata -T (test the whole ruleset)  ─► archive current rules
      ─► install new rules ─► "reload-rules" (no restart, no packets missed)
      ─► report "ok" to the server (shown on the Sensors page)
```

If anything fails (a typo in a rule, a bad download), the old rules stay live, the sensor
reports "failed", and the Sensors page turns red. `campusguard-nids rules rollback` goes back one
version. Once a day the same pipeline also downloads fresh Emerging Threats rules, so new
public threats are covered without anyone lifting a finger.

## The parts at a glance

| Classic NIDS component | Where it is in this system |
|---|---|
| Packet acquisition | TAP/SPAN → capture NIC → AF_PACKET (`suricata/campusguard-nids.yaml`, `campusguard-nids-nic@.service`) |
| Packet decoder | Suricata decoder (Ethernet, VLAN, IPv4/6, TCP/UDP, tunnels) |
| Preprocessors | Suricata defragmentation, stream reassembly, HTTP/DNS/TLS parsers and normalisation |
| Detection engine | Suricata multi-pattern + rule matching against ET Open + `policy/campus-local.rules` |
| Logging / alerting | EVE JSON + conditional PCAP → `agent.py` → `/api/ingest` → database, `notifier.py` |
| Rule management | `rulelint.py` + `rulemgr.py` + `policy.py` + systemd timer |
| Management console | `campusguard_nids/web/`: dashboard, alerts, sensors, rules, users, audit |
| SIEM integration (optional) | Point Filebeat at the same `eve.json`, or export CSV |

## Questions a defence panel will probably ask

**"Did you write the detection engine?"**
No, deliberately. Suricata is the industry-standard open-source engine, tested on
multi-gigabit links by thousands of organisations. A hand-written engine would miss traffic
on a real campus uplink within seconds. The original work is the campus system built around
it: the signatures, the rule linter, the safe update and rollback pipeline, the agent's
lossless delivery, campus-aware prioritisation, and the triage console. Senior engineers
build production systems this way.

**"How do you know your signatures work?"**
`tools/make_test_pcaps.py` builds a real packet capture of each attack, such as a SQL
injection or a BitTorrent handshake. `deploy/verify-rules.sh` replays every capture through
Suricata on the sensor and checks that the expected SID fires. There are also 26 automated
tests (`pytest`) covering the linter, the agent, the rule pipeline and the web application.

**"What about false positives?"**
Several measures keep them down:

- Rules are scoped with variables: web rules only fire against `$WEB_SERVERS`.
- `flow:established` stops alerts on half-open junk traffic.
- `threshold`/`detection_filter` turn 1,000 identical events into one.
- Policy rules carry lower priorities.
- Analysts suppress per host from the alert page, and every suppression carries a reason.
- The plan includes a 2–4 week tuning period in which the top-10 noisiest signatures are
  reviewed each week.

**"What if a sensor dies?"**
The network is unaffected, because capture is passive and the TAP fails open. Within 5
minutes the Sensors page marks that sensor "not reporting", and the dashboard tile turns
red. Alerts already in `eve.json` are delivered when it comes back.

**"Can an attacker hide from it?"**
Sometimes, and that is the honest limit of signature detection. Brand-new exploits with no
signature, heavily obfuscated payloads, and anything inside encrypted TLS (only the server
name is visible) can pass unseen. Daily ET updates shrink the first gap. Stream reassembly
and normalisation defeat the classic evasion tricks.

**"Why SQLite?"**
The database holds alerts, not every packet. After tuning, a campus sensor grid produces
hundreds to a few thousand alerts per hour, which SQLite in WAL mode handles easily with
zero administration. Bulk protocol logs stay in `eve.json`, or in an optional SIEM. Moving
to PostgreSQL later would only touch `db.py`.

**"Is monitoring students legal?"**
Monitoring has to be disclosed in the university's Acceptable Use Policy and approved by
the data protection officer. The system supports this:

- It stores alerts, not browsing history.
- It keeps packets only for alerting flows.
- It deletes alerts after the retention period (`alert_retention_days`).
- It restricts access by role.
- It logs every search and change in the audit log.
