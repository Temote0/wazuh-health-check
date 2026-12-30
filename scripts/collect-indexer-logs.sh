#!/bin/bash

set -Eeuo pipefail
umask 027

CONFIG_FILE="/opt/wazuh-monitor/config/monitor.conf"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file not found: $CONFIG_FILE" >&2
    exit 1
fi

source "$CONFIG_FILE"

SOURCE_DIR="/var/log/wazuh-indexer"
BASE_DIR="$OPERATIONAL_LOG_DIR/indexer"
CLUSTER_DIR="$BASE_DIR/cluster"
CURSOR_DIR="$BASE_DIR/cursors"
LOG_FILE="$LOG_DIR/collect-indexer-logs.log"
LOCK_FILE="/run/lock/wazuh-indexer-logs.lock"

install -d -m 750 -o root -g root \
    "$CLUSTER_DIR" "$CURSOR_DIR" "$LOG_DIR"

exec 9>"$LOCK_FILE"

if ! flock -n 9; then
    exit 0
fi

write_log() {
    printf '%s | %s\n' \
        "$(date --iso-8601=seconds)" "$1" >> "$LOG_FILE"
}

collect_file() {
    local source_file="$1"
    local key="$2"
    local output_name="$3"

    local cursor_file="$CURSOR_DIR/$key.state"
    local today output_file
    local device inode size
    local old_device="" old_inode="" old_offset=0
    local offset bytes
    local tmp_data tmp_state

    if [[ ! -f "$source_file" ]]; then
        write_log "WARNING: Source file not found: $source_file"
        return 0
    fi

    read -r device inode size < <(
        stat -c '%d %i %s' "$source_file"
    )

    if [[ -s "$cursor_file" ]]; then
        IFS=: read -r old_device old_inode old_offset < "$cursor_file"

        if [[ ! "$old_offset" =~ ^[0-9]+$ ]]; then
            write_log "ERROR: Invalid cursor for $key"
            return 1
        fi
    fi

    offset=0

    if [[ "$device" == "$old_device" &&
          "$inode" == "$old_inode" &&
          "$size" -ge "$old_offset" ]]; then
        offset="$old_offset"
    elif [[ -n "$old_inode" ]]; then
        write_log "WARNING: Inode changed or file truncated: $key. Starting a new read position."
    fi

    bytes=$((size - offset))

    if (( bytes == 0 )); then
        return 0
    fi

    tmp_data=$(mktemp "$CLUSTER_DIR/.${key}.XXXXXX")
    tmp_state=$(mktemp "$CURSOR_DIR/.${key}.XXXXXX")

    if ! dd if="$source_file" \
        iflag=skip_bytes,count_bytes \
        skip="$offset" count="$bytes" \
        status=none > "$tmp_data"; then
        rm -f "$tmp_data" "$tmp_state"
        write_log "ERROR: Failed reading source file: $key"
        return 1
    fi

    if [[ "$(stat -c '%s' "$tmp_data")" -ne "$bytes" ]]; then
        rm -f "$tmp_data" "$tmp_state"
        write_log "ERROR: Incomplete read from source file: $key"
        return 1
    fi

    today=$(date +%F)
    output_file="$CLUSTER_DIR/${output_name}-$today"

    if ! cat "$tmp_data" >> "$output_file"; then
        rm -f "$tmp_data" "$tmp_state"
        write_log "ERROR: Failed writing collected data: $output_file"
        return 1
    fi

    printf '%s:%s:%s\n' \
        "$device" "$inode" "$size" > "$tmp_state"

    chmod 640 "$tmp_state" "$output_file"
    mv -f "$tmp_state" "$cursor_file"

    rm -f "$tmp_data"

    write_log "INFO: Collected $bytes bytes from $source_file into $output_file"
}

collect_file \
    "$SOURCE_DIR/wazuh-cluster.log" \
    "cluster" \
    "cluster"

collect_file \
    "$SOURCE_DIR/wazuh-cluster_server.json" \
    "cluster-server" \
    "cluster-server"

collect_file \
    "$SOURCE_DIR/wazuh-cluster_deprecation.log" \
    "cluster-deprecation" \
    "cluster-deprecation"

collect_file \
    "$SOURCE_DIR/wazuh-cluster_deprecation.json" \
    "cluster-deprecation-json" \
    "cluster-deprecation-json"

RETENTION_DAYS="${OPERATIONAL_LOG_RETENTION_DAYS:-7}"

if [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] && (( RETENTION_DAYS > 0 )); then
    find "$CLUSTER_DIR" \
        -maxdepth 1 -type f \
        -name 'cluster-*' \
        -mtime "+$((RETENTION_DAYS - 1))" \
        -delete
else
    write_log "WARNING: Invalid operational log retention value"
fi

exit 0
