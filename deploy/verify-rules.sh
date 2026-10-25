#!/usr/bin/env bash
# Replays every capture in tests/pcaps through Suricata with the campus rules
# and checks that the expected signature fired. Run on a sensor:
#     sudo ./deploy/verify-rules.sh
# File names start with the SID they must trigger: 1000010_sqli_union.pcap
set -uo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
PCAPS="${PCAPS:-$HERE/tests/pcaps}"
RULES="${RULES:-/etc/campusguard-nids/policy/campus-local.rules}"
[ -f "$RULES" ] || RULES="$HERE/policy/campus-local.rules"
CONF="${CONF:-/etc/suricata/suricata.yaml}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass=0; fail=0
printf "%-34s %-8s %s\n" "CAPTURE" "RESULT" "DETAIL"
for pcap in "$PCAPS"/*.pcap; do
  name="$(basename "$pcap" .pcap)"
  sid="${name%%_*}"
  out="$WORK/$name"; mkdir -p "$out"
  # -k none: ignore checksums; --runmode single keeps flows deterministic.
  suricata -c "$CONF" -S "$RULES" -r "$pcap" -l "$out" -k none --runmode single \
           --set threshold-file=/dev/null --set outputs.0.fast.enabled=yes >"$out/run.log" 2>&1
  if [ "$sid" = "0000000" ]; then
    # normal traffic: passes only when no campus signature fired at all
    fired="$(grep -o '\[1:1[0-9]*:' "$out/fast.log" 2>/dev/null | sort -u | tr '\n' ' ')"
    if [ -z "$fired" ]; then
      printf "%-34s \e[32m%-8s\e[0m %s\n" "$name" "PASS" "no alerts on normal traffic"; pass=$((pass+1))
    else
      printf "%-34s \e[31m%-8s\e[0m %s\n" "$name" "FAIL" "false alarm(s): $fired"; fail=$((fail+1)); trap - EXIT
    fi
    continue
  fi
  if grep -q "\"signature_id\":$sid," "$out/eve.json" 2>/dev/null || grep -q "\[1:$sid:" "$out/fast.log" 2>/dev/null; then
    printf "%-34s \e[32m%-8s\e[0m %s\n" "$name" "PASS" "sid $sid fired"; pass=$((pass+1))
  else
    fired="$(grep -o '\[1:[0-9]*:' "$out/fast.log" 2>/dev/null | sort -u | tr '\n' ' ')"
    printf "%-34s \e[31m%-8s\e[0m %s\n" "$name" "FAIL" "expected sid $sid; fired: ${fired:-nothing} (log: $out/run.log)"
    fail=$((fail+1)); trap - EXIT        # keep logs for inspection
  fi
done
echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
