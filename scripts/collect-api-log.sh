#!/bin/bash

set -Eeuo pipefail
umask 027

CONFIG_FILE="/opt/wazuh-monitor/config/monitor.conf"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file not found: $CONFIG_FILE" >&2
    exit 1
fi

source "$CONFIG_FILE"

SOURCE_FILE="$WAZUH_HOME/logs/api.log"
DEST_DIR="$OPERATIONAL_LOG_DIR/manager"
STATE_DIR="$DEST_DIR/cursors"
STATE_FILE="$STATE_DIR/api-log.state"
LOCK_FILE="/run/lock/wazuh-api-log.lock"
LOG_FILE="$LOG_DIR/collect-api-log.log"

install -d -m 750 -o root -g root \
    "$DEST_DIR" "$STATE_DIR" "$LOG_DIR"

exec 9>"$LOCK_FILE"

if ! flock -n 9; then
    exit 0
fi

write_log() {
    printf '%s | %s\n' \
        "$(date --iso-8601=seconds)" "$1" >> "$LOG_FILE"
}

if [[ ! -f "$SOURCE_FILE" ]]; then
    write_log "ERROR: Source file not found: $SOURCE_FILE"
    exit 1
fi

TMP_OUTPUT=$(mktemp "$DEST_DIR/.api-records.XXXXXX")
TMP_STATE=$(mktemp "$STATE_DIR/.api-state.XXXXXX")

cleanup() {
    rm -f "$TMP_OUTPUT" "$TMP_STATE"
}

trap cleanup EXIT

CURRENT_ID=$(stat -c '%d:%i' "$SOURCE_FILE")
CURRENT_SIZE=$(stat -c '%s' "$SOURCE_FILE")

CURRENT_DEVICE="${CURRENT_ID%%:*}"
CURRENT_INODE="${CURRENT_ID##*:}"

DEVICE=""
INODE=""
OFFSET=0
STATE_RESET=0

if [[ -s "$STATE_FILE" ]]; then
    IFS=: read -r DEVICE INODE OFFSET < "$STATE_FILE"

    if [[ ! "$DEVICE" =~ ^[0-9]+$ ||
          ! "$INODE" =~ ^[0-9]+$ ||
          ! "$OFFSET" =~ ^[0-9]+$ ]]; then
        write_log "WARNING: Invalid cursor state. Restarting collection."
        DEVICE=""
        INODE=""
        OFFSET=0
        STATE_RESET=1
    fi
else
    STATE_RESET=1
fi

if [[ "$DEVICE:$INODE" != "$CURRENT_ID" ]]; then
    if [[ -n "$DEVICE" || -n "$INODE" ]]; then
        write_log "WARNING: API log inode changed. Reading current file from beginning."
    fi

    OFFSET=0
    STATE_RESET=1
fi

if (( OFFSET > CURRENT_SIZE )); then
    write_log "WARNING: API log was truncated. Restarting collection."
    OFFSET=0
    STATE_RESET=1
fi

if (( CURRENT_SIZE > OFFSET )); then

    tail -c "+$((OFFSET + 1))" "$SOURCE_FILE" > "$TMP_OUTPUT"

    NEW_BYTES=$(stat -c '%s' "$TMP_OUTPUT")

    if (( NEW_BYTES > 0 )); then

        TODAY=$(date +%F)
        OUTPUT_FILE="$DEST_DIR/api-$TODAY.log"

        if ! cat "$TMP_OUTPUT" >> "$OUTPUT_FILE"; then
            write_log "ERROR: Failed to write API records. Cursor not advanced."
            exit 1
        fi

        chmod 640 "$OUTPUT_FILE"

        NEW_OFFSET=$((OFFSET + NEW_BYTES))

        printf '%s:%s:%s\n' \
            "$CURRENT_DEVICE" \
            "$CURRENT_INODE" \
            "$NEW_OFFSET" > "$TMP_STATE"

        chmod 640 "$TMP_STATE"
        mv -f "$TMP_STATE" "$STATE_FILE"

        STATE_RESET=0

        write_log "INFO: Collected $NEW_BYTES bytes from api.log into $OUTPUT_FILE"
    fi

else
    write_log "INFO: No new api.log records found"
fi

if (( STATE_RESET == 1 )); then
    printf '%s:%s:%s\n' \
        "$CURRENT_DEVICE" \
        "$CURRENT_INODE" \
        "$OFFSET" > "$TMP_STATE"

    chmod 640 "$TMP_STATE"
    mv -f "$TMP_STATE" "$STATE_FILE"
fi

RETENTION_DAYS="${OPERATIONAL_LOG_RETENTION_DAYS:-7}"

if [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] && (( RETENTION_DAYS > 0 )); then
    find "$DEST_DIR" \
        -maxdepth 1 \
        -type f \
        -name 'api-*.log' \
        -mtime "+$((RETENTION_DAYS - 1))" \
        -delete
else
    write_log "WARNING: Invalid operational log retention value"
fi

exit 0
