#!/bin/bash

set -Eeuo pipefail
umask 027

# ==========================================================
# WAZUH - DASHBOARD OPERATIONAL LOG COLLECTOR
# Source: Wazuh Dashboard
# Incremental collection using journalctl cursor-file
# ==========================================================

CONFIG_FILE="/opt/wazuh-monitor/config/monitor.conf"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file not found: $CONFIG_FILE" >&2
    exit 1
fi

source "$CONFIG_FILE"

SERVICE="${WAZUH_DASHBOARD_SERVICE:-wazuh-dashboard}"

BASE_SOURCE_DIR="$OPERATIONAL_LOG_DIR/dashboard"
CURSOR_DIR="$BASE_SOURCE_DIR/cursors"

CURSOR_FILE="$CURSOR_DIR/dashboard.cursor"
LOCK_FILE="/run/lock/wazuh-operational-dashboard.lock"
LOG_FILE="$LOG_DIR/collect-dashboard-logs.log"

install -d -m 750 -o root -g root \
    "$BASE_SOURCE_DIR" "$CURSOR_DIR" "$LOG_DIR"

exec 9>"$LOCK_FILE"

if ! flock -n 9; then
    exit 0
fi

write_log() {
    printf '%s | %s\n' \
        "$(date --iso-8601=seconds)" "$1" >> "$LOG_FILE"
}

TMP_OUTPUT=$(mktemp "$BASE_SOURCE_DIR/.dashboard-records.XXXXXX")
TMP_ERROR=$(mktemp "$BASE_SOURCE_DIR/.dashboard-errors.XXXXXX")
TMP_CURSOR=$(mktemp "$CURSOR_DIR/.dashboard-cursor.XXXXXX")

cleanup() {
    rm -f "$TMP_OUTPUT" "$TMP_ERROR" "$TMP_CURSOR"
}

trap cleanup EXIT

if ! command -v journalctl >/dev/null 2>&1; then
    write_log "ERROR: journalctl command not found"
    exit 1
fi

# ==========================================================
# FIRST EXECUTION: INITIALIZE CURSOR
# ==========================================================

if [[ ! -s "$CURSOR_FILE" ]]; then

    if ! journalctl \
        -u "$SERVICE" \
        -n 1 \
        --no-pager \
        -o json \
        --cursor-file="$TMP_CURSOR" \
        > "$TMP_OUTPUT" 2> "$TMP_ERROR"; then

        write_log "ERROR: Unable to initialize Dashboard cursor"
        exit 1
    fi

    if [[ ! -s "$TMP_CURSOR" ]]; then
        write_log "WARNING: No Dashboard journal entry available to initialize cursor"
        exit 0
    fi

    chmod 640 "$TMP_CURSOR"
    mv -f "$TMP_CURSOR" "$CURSOR_FILE"

    write_log "INFO: Dashboard cursor initialized. Historical records were not imported."

    exit 0
fi

# ==========================================================
# INCREMENTAL COLLECTION
# ==========================================================

cp "$CURSOR_FILE" "$TMP_CURSOR"

if ! journalctl \
    -u "$SERVICE" \
    --no-pager \
    -o json \
    --cursor-file="$TMP_CURSOR" \
    > "$TMP_OUTPUT" 2> "$TMP_ERROR"; then

    ERROR_DETAIL=$(tail -n 3 "$TMP_ERROR" | tr '\n' ' ')
    write_log "ERROR: Dashboard journal collection failed: $ERROR_DETAIL"
    exit 1
fi

RECORD_COUNT=$(wc -l < "$TMP_OUTPUT")
RECORD_COUNT=${RECORD_COUNT//[[:space:]]/}

if [[ "$RECORD_COUNT" -gt 0 ]]; then

    TODAY=$(date +%F)
    OUTPUT_FILE="$BASE_SOURCE_DIR/dashboard-$TODAY.jsonl"

    if ! cat "$TMP_OUTPUT" >> "$OUTPUT_FILE"; then
        write_log "ERROR: Failed to write Dashboard records. Cursor was not advanced."
        exit 1
    fi

    chmod 640 "$OUTPUT_FILE"

    chmod 640 "$TMP_CURSOR"
    mv -f "$TMP_CURSOR" "$CURSOR_FILE"

    write_log "INFO: Collected $RECORD_COUNT Dashboard records into $OUTPUT_FILE"

else
    write_log "INFO: No new Dashboard records found"
fi

# ==========================================================
# RETENTION
# ==========================================================

RETENTION_DAYS="${OPERATIONAL_LOG_RETENTION_DAYS:-7}"

if [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] && (( RETENTION_DAYS > 0 )); then

    find "$BASE_SOURCE_DIR" \
        -maxdepth 1 \
        -type f \
        -name 'dashboard-*.jsonl' \
        -mtime "+$((RETENTION_DAYS - 1))" \
        -delete

else
    write_log "WARNING: Invalid operational log retention value"
fi

exit 0
