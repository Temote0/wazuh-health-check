
#!/bin/bash

set -Eeuo pipefail
umask 027

# ==========================================================
# WAZUH - OPERATIONAL LOG COLLECTOR
# Source: Wazuh Manager
# Incremental collection using journalctl cursor-file
# ==========================================================

CONFIG_FILE="/opt/wazuh-monitor/config/monitor.conf"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file not found: $CONFIG_FILE" >&2
    exit 1
fi

source "$CONFIG_FILE"

SERVICE="${WAZUH_MANAGER_SERVICE:-wazuh-manager}"

BASE_SOURCE_DIR="$OPERATIONAL_LOG_DIR/manager"
CURSOR_DIR="$BASE_SOURCE_DIR/cursors"

CURSOR_FILE="$CURSOR_DIR/manager.cursor"
LOCK_FILE="/run/lock/wazuh-operational-manager.lock"
LOG_FILE="$LOG_DIR/collect-operational-logs.log"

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

TMP_OUTPUT=$(mktemp "$BASE_SOURCE_DIR/.manager-records.XXXXXX")
TMP_ERROR=$(mktemp "$BASE_SOURCE_DIR/.manager-errors.XXXXXX")
TMP_CURSOR=$(mktemp "$CURSOR_DIR/.manager-cursor.XXXXXX")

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

        write_log "ERROR: Unable to initialize Manager cursor"
        exit 1
    fi

    if [[ ! -s "$TMP_CURSOR" ]]; then
        write_log "WARNING: No Manager journal entry available to initialize cursor"
        exit 0
    fi

    chmod 640 "$TMP_CURSOR"
    mv -f "$TMP_CURSOR" "$CURSOR_FILE"

    write_log "INFO: Manager cursor initialized. Historical records were not imported."

    exit 0
fi

# ==========================================================
# INCREMENTAL COLLECTION
# ==========================================================

if [[ ! -s "$CURSOR_FILE" ]]; then
    write_log "ERROR: Manager cursor file is empty"
    exit 1
fi

# Work on a temporary copy. The permanent cursor is not
# advanced until the records have been written successfully.

cp "$CURSOR_FILE" "$TMP_CURSOR"

if ! journalctl \
    -u "$SERVICE" \
    --no-pager \
    -o json \
    --cursor-file="$TMP_CURSOR" \
    > "$TMP_OUTPUT" 2> "$TMP_ERROR"; then

    ERROR_DETAIL=$(tail -n 3 "$TMP_ERROR" | tr '\n' ' ')
    write_log "ERROR: Manager journal collection failed: $ERROR_DETAIL"
    exit 1
fi

RECORD_COUNT=$(wc -l < "$TMP_OUTPUT")
RECORD_COUNT=${RECORD_COUNT//[[:space:]]/}

if [[ "$RECORD_COUNT" -gt 0 ]]; then

    TODAY=$(date +%F)
    OUTPUT_FILE="$BASE_SOURCE_DIR/manager-$TODAY.jsonl"

    if ! cat "$TMP_OUTPUT" >> "$OUTPUT_FILE"; then
        write_log "ERROR: Failed to write Manager records. Cursor was not advanced."
        exit 1
    fi

    chmod 640 "$OUTPUT_FILE"

    # Advance the permanent cursor only after successful write.
    chmod 640 "$TMP_CURSOR"
    mv -f "$TMP_CURSOR" "$CURSOR_FILE"

    write_log "INFO: Collected $RECORD_COUNT Manager records into $OUTPUT_FILE"

else
    write_log "INFO: No new Manager records found"
fi

# ==========================================================
# RETENTION
# ==========================================================

RETENTION_DAYS="${OPERATIONAL_LOG_RETENTION_DAYS:-7}"

if [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] && (( RETENTION_DAYS > 0 )); then

    find "$BASE_SOURCE_DIR" \
        -maxdepth 1 \
        -type f \
        -name 'manager-*.jsonl' \
        -mtime "+$((RETENTION_DAYS - 1))" \
        -delete

else
    write_log "WARNING: Invalid operational log retention value"
fi

exit 0
