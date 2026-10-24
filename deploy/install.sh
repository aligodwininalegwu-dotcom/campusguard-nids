#!/usr/bin/env bash
# CampusGuard NIDS installer for Ubuntu Server 22.04 / 24.04 LTS.
#
#   sudo ./deploy/install.sh server            # central dashboard + API (one machine)
#   sudo ./deploy/install.sh sensor <iface>    # Suricata sensor on a capture NIC
#   sudo ./deploy/install.sh all <iface>       # both on one box (small campus / lab)
#
# Safe to run again: it never overwrites an existing config or database.
set -euo pipefail

ROLE="${1:-}"; IFACE="${2:-}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
PREFIX=/opt/campus-nids
ETC=/etc/campus-nids
VAR=/var/lib/campus-nids
CONF="$ETC/campus-nids.yaml"

die() { echo "ERROR: $*" >&2; exit 1; }
say() { echo -e "\n==> $*"; }
[ "$(id -u)" -eq 0 ] || die "run with sudo"
case "$ROLE" in server|sensor|all) ;; *) die "usage: $0 server | sensor <iface> | all <iface>";; esac
if [ "$ROLE" != server ]; then
  [ -n "$IFACE" ] || die "give the capture interface, e.g. $0 sensor ens1f0"
  ip link show "$IFACE" >/dev/null 2>&1 || die "interface $IFACE not found"
fi

say "Installing base packages"
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip ca-certificates jq

say "Creating service account and folders"
id campus-nids >/dev/null 2>&1 || useradd --system --home "$VAR" --shell /usr/sbin/nologin campus-nids
install -d -m 0755 "$PREFIX" "$ETC"
install -d -m 0750 -o campus-nids -g campus-nids "$VAR"

say "Installing the CampusGuard NIDS application into $PREFIX"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip
"$PREFIX/venv/bin/pip" install -q "$SRC"
ln -sf "$PREFIX/venv/bin/campus-nids" /usr/local/bin/campus-nids
cp -r "$SRC/tests/pcaps" "$SRC/deploy/verify-rules.sh" "$PREFIX/" 2>/dev/null || true

if [ ! -f "$CONF" ]; then
  say "Writing $CONF (edit zones, assets, e-mail before going live)"
  install -m 0640 -o root -g campus-nids "$SRC/config/campus-nids.yaml" "$CONF"
  secret="$("$PREFIX/venv/bin/campus-nids" gen-token)"
  sed -i "s|CHANGE-ME-to-a-long-random-string|$secret|" "$CONF"
  for s in edge dc academic wireless; do
    sed -i "s|CHANGE-token-$s|$("$PREFIX/venv/bin/campus-nids" gen-token)|g" "$CONF"
  done
  # the agent token placeholder was replaced together with the S1-EDGE one above
fi

# A sensor on its own machine must use the name/token the SERVER issued:
#   sudo SENSOR_NAME=S2-DATACENTRE SERVER_URL=https://nids.campus.local \
#        API_TOKEN=<token from server config> SERVER_CA=/path/server.crt \
#        ./deploy/install.sh sensor ens1f0
[ -n "${SENSOR_NAME:-}" ] && sed -i "s|^  sensor_name: .*|  sensor_name: $SENSOR_NAME|" "$CONF"
[ -n "${SERVER_URL:-}" ]  && sed -i "s|^  server_url: .*|  server_url: $SERVER_URL|" "$CONF"
[ -n "${API_TOKEN:-}" ]   && sed -i "s|^  api_token: .*|  api_token: $API_TOKEN|" "$CONF"
[ -n "${SERVER_CA:-}" ]   && install -m 0644 "$SERVER_CA" "$ETC/server-ca.crt"

# ------------------------------------------------------------------ server --
if [ "$ROLE" = server ] || [ "$ROLE" = all ]; then
  say "Server: nginx, policy, database"
  apt-get install -y -qq nginx openssl
  if [ ! -d "$ETC/policy" ]; then
    install -d -m 0750 -o campus-nids -g campus-nids "$ETC/policy"
    install -m 0640 -o campus-nids -g campus-nids "$SRC"/policy/* "$ETC/policy/"
  fi
  sed -i "s|database: .*|database: $VAR/nids.db|; s|policy_dir: .*|policy_dir: $ETC/policy|" "$CONF"
  sudo -u campus-nids CAMPUS_NIDS_CONFIG="$CONF" "$PREFIX/venv/bin/campus-nids" init-db

  if [ ! -f /etc/ssl/campus-nids/server.crt ]; then
    install -d -m 0750 /etc/ssl/campus-nids
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$(hostname -f)" \
      -addext "subjectAltName=DNS:$(hostname -f),DNS:$(hostname -s),DNS:localhost,IP:127.0.0.1" \
      -keyout /etc/ssl/campus-nids/server.key -out /etc/ssl/campus-nids/server.crt 2>/dev/null
    echo "    self-signed certificate created - replace with the university certificate"
  fi
  install -m 0644 "$SRC/deploy/nginx/campus-nids.conf" /etc/nginx/sites-available/campus-nids.conf
  ln -sf /etc/nginx/sites-available/campus-nids.conf /etc/nginx/sites-enabled/campus-nids.conf
  rm -f /etc/nginx/sites-enabled/default
  nginx -t && systemctl reload nginx

  install -m 0644 "$SRC"/deploy/systemd/campus-nids-server.service "$SRC"/deploy/systemd/campus-nids-purge.* /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now campus-nids-server.service campus-nids-purge.timer

  cp /etc/ssl/campus-nids/server.crt "$ETC/server-ca.crt"   # local agent (role "all") trusts it
  if ! "$PREFIX/venv/bin/python" -c "import sqlite3,sys; c=sqlite3.connect('$VAR/nids.db'); \
       sys.exit(0 if c.execute('select count(*) from users').fetchone()[0] else 1)"; then
    say "Create the first dashboard administrator"
    read -rp "    admin username: " ADMIN_USER
    CAMPUS_NIDS_CONFIG="$CONF" "$PREFIX/venv/bin/campus-nids" create-user "$ADMIN_USER" --role admin
    chown campus-nids:campus-nids "$VAR"/nids.db*
  fi
fi

# ------------------------------------------------------------------ sensor --
if [ "$ROLE" = sensor ] || [ "$ROLE" = all ]; then
  say "Sensor: Suricata from the OISF stable repository"
  apt-get install -y -qq software-properties-common ethtool
  add-apt-repository -y ppa:oisf/suricata-stable >/dev/null
  apt-get update -qq
  apt-get install -y -qq suricata

  install -m 0644 "$SRC/suricata/campus-nids.yaml" /etc/suricata/campus-nids.yaml
  sed -i "s|interface: ens1f0|interface: $IFACE|" /etc/suricata/campus-nids.yaml
  grep -q "include: /etc/suricata/campus-nids.yaml" /etc/suricata/suricata.yaml || \
    printf '\n# CampusGuard NIDS overrides (must stay last)\ninclude: /etc/suricata/campus-nids.yaml\n' >> /etc/suricata/suricata.yaml
  # The packaged unit starts Suricata with af-packet on the interface in /etc/default/suricata
  sed -i "s|^IFACE=.*|IFACE=$IFACE|" /etc/default/suricata 2>/dev/null || true

  say "Capture NIC $IFACE: promiscuous, no IP, offloads off"
  install -m 0644 "$SRC/deploy/systemd/campus-nids-nic@.service" /etc/systemd/system/
  install -m 0644 "$SRC"/deploy/systemd/campus-nids-agent.service "$SRC"/deploy/systemd/campus-nids-rules.* /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now "campus-nids-nic@$IFACE.service"

  if [ "$ROLE" = all ]; then
    sed -i "s|server_url: .*|server_url: http://127.0.0.1:5000|" "$CONF"
  fi
  install -d -m 0750 "$VAR/policy" "$VAR/rule-archive"

  say "Rule sources and first rule build"
  CAMPUS_NIDS_CONFIG="$CONF" campus-nids rules setup
  systemctl enable --now suricata.service
  sleep 5
  CAMPUS_NIDS_CONFIG="$CONF" campus-nids rules sync --force || \
    echo "    first sync failed - check server_url / api_token in $CONF, then: campus-nids rules sync --force"
  systemctl enable --now campus-nids-agent.service campus-nids-rules.timer
fi

say "Done."
[ "$ROLE" != sensor ] && echo "    Dashboard: https://$(hostname -f)/"
[ "$ROLE" != server ] && echo "    Check detection with: sudo $PREFIX/verify-rules.sh"
echo "    Edit $CONF for zones, assets and e-mail, then: systemctl restart campus-nids-*"
