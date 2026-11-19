# Deploying CampusGuard NIDS on a campus network

This guide takes the system from a test laptop to a real campus. Do the steps in order and
do not skip the checklist at the end.

## 1. Plan where the sensors go

A sensor must see a **copy** of the traffic. It must never sit in the path of live traffic.

| Sensor | Where it listens | What it sees |
|---|---|---|
| S1-EDGE | TAP between the border firewall and the core switch | everything entering and leaving the campus |
| S2-DATACENTRE | SPAN (mirror) port of the data-centre switch | traffic to and from the servers (Moodle, student portal, databases) |
| S3-ACADEMIC | SPAN port of the academic and administration switches | traffic inside the buildings |
| S4-WIRELESS | SPAN port of the wireless controller uplink | traffic of students' own devices |

Start with **S1-EDGE only**. It gives the most value, and you can add the others later.

Use a hardware **network TAP** where you can. A SPAN port is cheaper but the switch may drop
mirrored packets when it is busy. The sensor's *Drops* figure on the Sensors page tells
you if that is happening (keep it under 1 %).

Each sensor needs two network cards: one **capture card** with no IP address plugged into the
TAP or SPAN port, and one **management card** with an IP address for the agent to reach
the central server.

## 2. Central server

1. Ubuntu 24.04 LTS, 4 GB RAM, 50 GB disk.
2. Run `sudo ./deploy/install.sh server`. It installs the package, nginx and the systemd service.
3. Edit `/etc/campusguard-nids/campusguard-nids.yaml`:
   - `server.secret_key`: run `campusguard-nids gen-token` and paste the result.
   - `server.sensor_tokens`: one token per sensor, each from `campusguard-nids gen-token`.
     The server refuses to start while a token is still a `CHANGE-` placeholder or shorter
     than 16 characters.
   - `server.secure_cookies: true` once HTTPS is working.
   - `zones` and `assets`: replace the example address ranges with the real campus ranges.
4. Put a real HTTPS certificate on nginx (`deploy/nginx`). Do not expose port 5000 directly.
5. Create the first administrator: `campusguard-nids create-user <name> --role admin`.
6. Sign in and change the password on the **My account** page.

## 3. Sensors

1. Ubuntu 24.04 LTS, 8 GB RAM, two network cards.
2. Run the installer with the capture card's name and that sensor's own values:

   ```bash
   SENSOR_NAME=S1-EDGE SERVER_URL=https://nids.campus.local API_TOKEN=<token from the server file> \n   SERVER_CA=/path/server.crt sudo -E ./deploy/install.sh sensor <capture-card>
   ```
3. Download the vendor rules and install the campus rules:

   ```bash
   sudo campusguard-nids rules setup
   sudo campusguard-nids rules sync --force
   ```

   This was tested against the real Emerging Threats Open ruleset (about 69,500 rules, 53,500
   enabled). The manager tests every new ruleset with `suricata -T` before installing it,
   keeps an archive, and `campusguard-nids rules rollback` restores the previous one.
4. Check it: `sudo ./deploy/verify-rules.sh` must report every capture passed.
5. Open the dashboard. The sensor should appear under **Sensors** within a minute and show
   *Healthy*.

## 4. E-mail alerts

Set `notify.email` in the configuration: `enabled: true`, your SMTP host and port, the
sender, the recipients, and put the SMTP password in the environment variable named by
`password_env` (never in the file). Then prove it works:

```bash
sudo campusguard-nids test-email
```

or sign in as an administrator and press **Send test e-mail** on the Users page. A failure is shown
on screen and recorded in the audit log.

## 5. The first two weeks (tuning)

A new NIDS is noisy. Expect alerts from normal activity (for example a vulnerability scanner
run by ICT, or students using BitTorrent). Each week:

1. Open **Alerts**, sort by signature, and look at the top five.
2. If a signature is a false alarm from one trusted address, use *suppress*. If a rule is
   wrong for your campus, use *disable*. Both are recorded in the audit log.
3. Never disable a high-severity rule only because it is noisy. Narrow it first.

## 6. Before going live: checklist

- [ ] The capture card has no IP address and is connected to a TAP or SPAN port only.
- [ ] `secret_key` and every sensor token were generated, not copied from the examples.
- [ ] HTTPS works and `secure_cookies: true` is set.
- [ ] The first administrator's password was changed on the **My account** page.
- [ ] `campusguard-nids test-email` succeeded.
- [ ] `deploy/verify-rules.sh` passed on every sensor.
- [ ] Sensors show *Healthy* with drops under 1 %.
- [ ] The campus zones and server names in the configuration match the real network.
- [ ] ICT management has authorised monitoring, and the staff who can see alerts are named.
      Alerts can contain addresses and fragments of web requests, so treat them as confidential.
- [ ] Backups of `/var/lib/campusguard-nids/nids.db` are scheduled.

## What has and has not been tested

Tested: the detection rules on real Suricata (replay and live), the real Emerging Threats
download and installation, sensor to server delivery, the dashboard pages for analysts and
administrators, and e-mail delivery against a real SMTP conversation. See `TEST-RESULTS.md`.

Not yet tested: a physical TAP on a production campus network, several sensors on separate
hardware under real campus load, and delivery through your institution's real mail
server. Do these in the pilot and record the results.
