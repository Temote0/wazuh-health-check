#!/bin/bash

set -Eeuo pipefail
umask 027

CONFIG_FILE="/opt/wazuh-monitor/config/monitor.conf"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file not found"
    exit 1
fi

source "$CONFIG_FILE"

SOURCE_DIR="/var/log/wazuh-indexer"
GC_BASE="$OPERATIONAL_LOG_DIR/indexer/gc"

ARCHIVE_DIR="$GC_BASE/archive"
ACTIVE_DIR="$GC_BASE/active"
CURSOR_DIR="$GC_BASE/cursors"
MANIFEST_DIR="$GC_BASE/manifests"

ACTIVE_SOURCE="$SOURCE_DIR/gc.log"
ACTIVE_OUTPUT="$ACTIVE_DIR/gc-active-$(date +%F).log"

ACTIVE_CURSOR="$CURSOR_DIR/gc-active.cursor"
MANIFEST="$MANIFEST_DIR/archive-manifest.tsv"

LOG_FILE="$LOG_DIR/collect-indexer-gc.log"
LOCK_FILE="/run/lock/wazuh-indexer-gc.lock"

RETENTION_DAYS="${OPERATIONAL_LOG_RETENTION_DAYS:-7}"

install -d -m 750 -o root -g root \
    "$ARCHIVE_DIR" "$ACTIVE_DIR" "$CURSOR_DIR" \
    "$MANIFEST_DIR" "$LOG_DIR"

exec 9>"$LOCK_FILE"

if ! flock -n 9; then
    exit 0
fi

write_log() {
    printf '%s | %s\n' \
        "$(date --iso-8601=seconds)" "$1" >> "$LOG_FILE"
}

# --------------------------------------------------
# 1. IMPORTAÇÃO DOS ARQUIVOS ROTACIONADOS
# --------------------------------------------------

CUTOFF=$(( $(date +%s) - RETENTION_DAYS * 86400 ))

for SOURCE_FILE in "$SOURCE_DIR"/gc.log.*; do

    [[ -f "$SOURCE_FILE" ]] || continue

    SIZE=$(stat -c '%s' "$SOURCE_FILE")
    MTIME=$(stat -c '%Y' "$SOURCE_FILE")

    if (( SIZE == 0 )); then
        continue
    fi

    if (( MTIME < CUTOFF )); then
        continue
    fi

    SOURCE_NAME=$(basename "$SOURCE_FILE")
    SOURCE_HASH=$(sha256sum "$SOURCE_FILE" | awk '{print $1}')

    DESTINATION="$ARCHIVE_DIR/gc-$SOURCE_HASH.log"

    if [[ -f "$DESTINATION" ]]; then
        continue
    fi

    TMP_FILE=$(mktemp "$ARCHIVE_DIR/.gc-archive.XXXXXX")

    if ! cp -- "$SOURCE_FILE" "$TMP_FILE"; then
        rm -f "$TMP_FILE"
        write_log "ERROR: Failed to copy $SOURCE_NAME"
        continue
    fi

    COPIED_HASH=$(sha256sum "$TMP_FILE" | awk '{print $1}')

    if [[ "$SOURCE_HASH" != "$COPIED_HASH" ]]; then
        rm -f "$TMP_FILE"
        write_log "ERROR: SHA256 mismatch for $SOURCE_NAME"
        continue
    fi

    touch -r "$SOURCE_FILE" "$TMP_FILE"
    chmod 640 "$TMP_FILE"

    mv -f "$TMP_FILE" "$DESTINATION"

    printf '%s\t%s\t%s\t%s\t%s\n' \
        "$(date --iso-8601=seconds)" \
        "$SOURCE_NAME" \
        "$SIZE" \
        "$SOURCE_HASH" \
        "$(basename "$DESTINATION")" \
        >> "$MANIFEST"

    write_log "INFO: Archived $SOURCE_NAME with SHA256 $SOURCE_HASH"

done

# --------------------------------------------------
# 2. COLETA INCREMENTAL DO GC ATIVO
# --------------------------------------------------

if [[ ! -f "$ACTIVE_SOURCE" ]]; then
    write_log "ERROR: Active gc.log not found"
    exit 1
fi

exec 8< "$ACTIVE_SOURCE"

SOURCE_ID=$(stat -Lc '%d:%i' "/proc/$$/fd/8")
SOURCE_SIZE=$(stat -Lc '%s' "/proc/$$/fd/8")

OFFSET=0

if [[ -s "$ACTIVE_CURSOR" ]]; then

    IFS=: read -r OLD_DEVICE OLD_INODE OLD_OFFSET < "$ACTIVE_CURSOR"

    OLD_SOURCE_ID="$OLD_DEVICE:$OLD_INODE"

    if [[ "$SOURCE_ID" == "$OLD_SOURCE_ID" ]] &&
       [[ "$OLD_OFFSET" =~ ^[0-9]+$ ]] &&
       (( SOURCE_SIZE >= OLD_OFFSET )); then

        OFFSET="$OLD_OFFSET"

    else
        write_log "WARNING: GC rotation or truncation detected"
    fi
fi

NEW_BYTES=$(( SOURCE_SIZE - OFFSET ))

if (( NEW_BYTES > 0 )); then

    TMP_OUTPUT=$(mktemp "$ACTIVE_DIR/.gc-active.XXXXXX")
    TMP_CURSOR=$(mktemp "$CURSOR_DIR/.gc-cursor.XXXXXX")

    cleanup() {
        rm -f "$TMP_OUTPUT" "$TMP_CURSOR"
    }

    trap cleanup EXIT

    if dd \
        if="/proc/$$/fd/8" \
        of="$TMP_OUTPUT" \
        iflag=skip_bytes,count_bytes \
        skip="$OFFSET" \
        count="$NEW_BYTES" \
        status=none; then

        if cat "$TMP_OUTPUT" >> "$ACTIVE_OUTPUT"; then

            chmod 640 "$ACTIVE_OUTPUT"

            printf '%s:%s\n' \
                "$SOURCE_ID" "$SOURCE_SIZE" > "$TMP_CURSOR"

            chmod 640 "$TMP_CURSOR"
            mv -f "$TMP_CURSOR" "$ACTIVE_CURSOR"

            write_log "INFO: Collected $NEW_BYTES bytes from active gc.log"

        else
            write_log "ERROR: Failed to append active GC records"
            exit 1
        fi

    else
        write_log "ERROR: Failed to read active gc.log"
        exit 1
    fi

else
    write_log "INFO: No new active GC records found"
fi

# --------------------------------------------------
# 3. RETENÇÃO DOS ARQUIVOS COLETADOS
# --------------------------------------------------

find "$ARCHIVE_DIR" \
    -maxdepth 1 \
    -type f \
    -name 'gc-*.log' \
    -mmin "+$((RETENTION_DAYS * 1440))" \
    -delete

find "$ACTIVE_DIR" \
    -maxdepth 1 \
    -type f \
    -name 'gc-active-*.log' \
    -mtime "+$((RETENTION_DAYS - 1))" \
    -delete

exit 0
