#!/usr/bin/env bash
set -uo pipefail
CONFIG=/opt/wazuh-monitor/config/monitor.conf; errors=0; warnings=0
fail(){ printf 'ERROR: %s\n' "$1" >&2; errors=$((errors+1)); }
warn(){ printf 'WARN: %s\n' "$1"; warnings=$((warnings+1)); }
[[ -r "$CONFIG" ]] || fail 'monitor.conf missing or unreadable'
for c in bash python3 systemctl journalctl curl awk df free flock sha256sum; do command -v "$c" >/dev/null 2>&1 || fail "missing command: $c"; done
for p in /opt/wazuh-monitor/health-check.sh /opt/wazuh-monitor/scripts/collect-metrics.sh /opt/wazuh-monitor/scripts/run-log-collectors.sh /opt/wazuh-monitor/scripts/generate-daily-report.py; do [[ -f "$p" ]] || fail "missing file: $p"; done
for s in wazuh-manager wazuh-indexer wazuh-dashboard; do state=$(systemctl is-active "$s" 2>/dev/null || true); [[ "$state" == active ]] || warn "$s is $state"; done
(( errors == 0 )) || { printf 'Preflight: %s error(s), %s warning(s).\n' "$errors" "$warnings"; exit 1; }
printf 'Preflight completed with %s warning(s).\n' "$warnings"
