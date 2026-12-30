#!/bin/bash

set -Eeuo pipefail
umask 027

CONFIG_FILE="/opt/wazuh-monitor/config/monitor.conf"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file not found"
    exit 1
fi

source "$CONFIG_FILE"

GC_BASE="$OPERATIONAL_LOG_DIR/indexer/gc"

ARCHIVE_DIR="$GC_BASE/archive"
ACTIVE_DIR="$GC_BASE/active"
RECORDS_DIR="$GC_BASE/records"
CURSOR_LOCK="/run/lock/wazuh-indexer-gc.lock"

MANIFEST_DIR="$GC_BASE/manifests"
MANIFEST="$MANIFEST_DIR/records-processing.tsv"

LOG_FILE="$LOG_DIR/process-indexer-gc.log"

RETENTION_DAYS="${OPERATIONAL_LOG_RETENTION_DAYS:-7}"

if [[ ! "$RETENTION_DAYS" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: Invalid retention value"
    exit 1
fi

install -d -m 750 -o root -g root \
    "$RECORDS_DIR" "$MANIFEST_DIR" "$LOG_DIR"

exec 9>"$CURSOR_LOCK"

if ! flock -n 9; then
    exit 0
fi

write_log() {
    printf '%s | %s\n' \
        "$(date --iso-8601=seconds)" "$1" >> "$LOG_FILE"
}

# Limite móvel calculado em UTC.
CUTOFF=$(date -u -d "$RETENTION_DAYS days ago" \
    '+%Y-%m-%dT%H:%M:%S.%3N')

TMP_RECORDS=$(mktemp -d "$GC_BASE/.records.tmp.XXXXXX")
OLD_RECORDS="$GC_BASE/.records.previous.$$"

cleanup() {
    if [[ -d "$OLD_RECORDS" && ! -d "$RECORDS_DIR" ]]; then
        mv "$OLD_RECORDS" "$RECORDS_DIR"
    fi

    if [[ -n "${TMP_RECORDS:-}" && -d "$TMP_RECORDS" ]]; then
        rm -rf "$TMP_RECORDS"
    fi
}

trap cleanup EXIT

SOURCE_COUNT=0
TOTAL_KEPT=0
TOTAL_EXPIRED=0

# Processa arquivos originais e arquivos ativos.
for SOURCE_FILE in "$ARCHIVE_DIR"/*.log "$ACTIVE_DIR"/*.log; do

    [[ -f "$SOURCE_FILE" ]] || continue

    # Evita processar novamente a cópia derivada.
    [[ "$SOURCE_FILE" == *-filtered.log ]] && continue

    SOURCE_COUNT=$((SOURCE_COUNT + 1))

    if ! STATS=$(awk \
        -v cutoff="$CUTOFF" \
        -v outdir="$TMP_RECORDS" '
        BEGIN {
            kept=0
            expired=0
            invalid=0
        }

        {
            if (substr($0,1,1) != "[" ||
                length($0) < 29) {
                invalid++
                next
            }

            timestamp=substr($0,2,23)
            timezone=substr($0,25,5)

            if (timestamp !~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}$/ ||
                timezone != "+0000") {
                invalid++
                next
            }

            if (timestamp >= cutoff) {
                day=substr(timestamp,1,10)
                output=outdir "/" day ".log"

                print $0 >> output
                opened[output]=1
                kept++
            } else {
                expired++
            }
        }

        END {
            for (file in opened)
                close(file)

            if (invalid > 0) {
                print "Invalid records detected: " invalid > "/dev/stderr"
                exit 2
            }

            printf "%d %d\n", kept, expired
        }
        ' "$SOURCE_FILE"); then

        write_log "ERROR: Processing failed for $(basename "$SOURCE_FILE")"
        exit 1
    fi

    read -r KEPT EXPIRED <<< "$STATS"

    TOTAL_KEPT=$((TOTAL_KEPT + KEPT))
    TOTAL_EXPIRED=$((TOTAL_EXPIRED + EXPIRED))

done

if (( SOURCE_COUNT == 0 )); then
    write_log "ERROR: No source files found"
    exit 1
fi

# Ordena cronologicamente a camada tratada.
for OUTPUT_FILE in "$TMP_RECORDS"/*.log; do
    [[ -f "$OUTPUT_FILE" ]] || continue

    LC_ALL=C sort -s "$OUTPUT_FILE" -o "$OUTPUT_FILE"
    chmod 640 "$OUTPUT_FILE"
done

# Substituição da camada tratada após processamento completo.
mv "$RECORDS_DIR" "$OLD_RECORDS"

if mv "$TMP_RECORDS" "$RECORDS_DIR"; then
    TMP_RECORDS=""
else
    mv "$OLD_RECORDS" "$RECORDS_DIR"
    write_log "ERROR: Failed to publish processed records"
    exit 1
fi

rm -rf "$OLD_RECORDS"

# Registro de integridade dos arquivos processados.
if [[ ! -f "$MANIFEST" ]]; then
    printf 'timestamp\tcutoff_utc\tsources\toutput_file\trecords\tsha256\n' \
        > "$MANIFEST"
fi

RUN_TIMESTAMP=$(date --iso-8601=seconds)

for OUTPUT_FILE in "$RECORDS_DIR"/*.log; do
    [[ -f "$OUTPUT_FILE" ]] || continue

    OUTPUT_NAME=$(basename "$OUTPUT_FILE")
    OUTPUT_LINES=$(wc -l < "$OUTPUT_FILE")
    OUTPUT_HASH=$(sha256sum "$OUTPUT_FILE" | awk '{print $1}')

    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$RUN_TIMESTAMP" \
        "$CUTOFF" \
        "$SOURCE_COUNT" \
        "$OUTPUT_NAME" \
        "$OUTPUT_LINES" \
        "$OUTPUT_HASH" >> "$MANIFEST"
done

chmod 640 "$MANIFEST"

write_log "INFO: Processing completed. Sources=$SOURCE_COUNT Kept=$TOTAL_KEPT Expired=$TOTAL_EXPIRED Cutoff=$CUTOFF"

echo "Processing completed."
echo "Sources: $SOURCE_COUNT"
echo "Records retained: $TOTAL_KEPT"
echo "Records expired: $TOTAL_EXPIRED"
echo "UTC cutoff: $CUTOFF"
