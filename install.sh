#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
DEST=/opt/wazuh-monitor; INSTALL_UNITS=0; ENABLE_TIMERS=0; DRY_RUN=0
usage(){ cat <<'USAGE'
Usage: sudo bash install.sh [--dry-run] [--install-units] [--enable-timers] [--help]
--dry-run shows actions only. Config is created only if missing. Existing scripts and units are backed up before replacement.
--install-units installs unit files and daemon-reloads systemd without enabling timers.
--enable-timers installs units and enables/starts the four project timers.
USAGE
}
while (($#)); do case "$1" in --dry-run) DRY_RUN=1;; --install-units) INSTALL_UNITS=1;; --enable-timers) INSTALL_UNITS=1; ENABLE_TIMERS=1;; --help|-h) usage; exit 0;; *) echo "Unknown option: $1" >&2; exit 2;; esac; shift; done
[[ -d "$ROOT_DIR/scripts" && -f "$ROOT_DIR/config/monitor.conf.example" ]] || { echo 'Run from repository root.' >&2; exit 1; }
if (( DRY_RUN )); then echo "Target: $DEST; preserve existing config; back up replaced scripts."; (( INSTALL_UNITS )) && echo 'Systemd units: install' || echo 'Systemd units: unchanged'; (( ENABLE_TIMERS )) && echo 'Timers: enable and start' || echo 'Timers: unchanged'; exit 0; fi
(( EUID == 0 )) || { echo 'Run with sudo/root.' >&2; exit 1; }
[[ ! -L "$DEST" ]] || { echo "Target cannot be a symlink: $DEST" >&2; exit 1; }
STAMP=$(date -u +%Y%m%dT%H%M%SZ); BACKUP_ROOT="$DEST/backups/install/$STAMP"
backup_existing(){ local target="$1" relative backup; [[ -L "$target" ]] && { echo "Refusing symlink target: $target" >&2; return 1; }; [[ -e "$target" && ! -f "$target" ]] && { echo "Refusing non-regular target: $target" >&2; return 1; }; [[ -e "$target" ]] || return 0; relative=${target#/}; backup="$BACKUP_ROOT/$relative"; install -d -o root -g root -m 0700 "$(dirname -- "$backup")"; cp -a -- "$target" "$backup"; }
if [[ -L "$DEST/config/monitor.conf" || ( -e "$DEST/config/monitor.conf" && ! -f "$DEST/config/monitor.conf" ) ]]; then echo 'Refusing non-regular monitor.conf.' >&2; exit 1; fi
if [[ ! -e "$DEST/config/monitor.conf" ]]; then install -d -o root -g root -m 0750 "$DEST/config"; install -o root -g root -m 0640 "$ROOT_DIR/config/monitor.conf.example" "$DEST/config/monitor.conf"; else echo 'Existing monitor.conf preserved.'; fi
for d in scripts logs reports reports/daily data data/metrics data/dashboard data/operational-logs/manager/cursors data/operational-logs/manager/processed data/operational-logs/indexer data/operational-logs/dashboard data/operational-logs/system data/security-events/audit data/security-events/auth data/security-events/cursors data/security-events/integrity; do install -d -o root -g root -m 0750 "$DEST/$d"; done
for rel in health-check.sh scripts/collect-metrics.sh scripts/run-log-collectors.sh scripts/collect-operational-logs.sh scripts/collect-ossec-log.sh scripts/collect-api-log.sh scripts/collect-dashboard-logs.sh scripts/collect-indexer-logs.sh scripts/collect-indexer-gc.sh scripts/process-indexer-gc.sh scripts/collect-security-events.sh scripts/process-manager-logs.py scripts/preflight.sh scripts/generate-daily-report.py scripts/generate-public-report.py; do backup_existing "$DEST/$rel"; install -o root -g root -m 0750 "$ROOT_DIR/$rel" "$DEST/$rel"; done
if (( INSTALL_UNITS )); then for rel in systemd/*.service systemd/*.timer; do [[ -f "$ROOT_DIR/$rel" ]] || continue; target="/etc/systemd/system/$(basename -- "$rel")"; backup_existing "$target"; install -o root -g root -m 0644 "$ROOT_DIR/$rel" "$target"; done; systemctl daemon-reload; fi
if (( ENABLE_TIMERS )); then for t in wazuh-health-check.timer wazuh-metrics-collector.timer wazuh-log-collectors.timer wazuh-daily-report.timer; do systemctl enable --now "$t"; done; fi
echo "Installed to $DEST. Review config/monitor.conf before enabling timers."
