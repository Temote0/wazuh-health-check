#!/bin/bash

set -uo pipefail
umask 027

CONFIG_FILE="/opt/wazuh-monitor/config/monitor.conf"

config_error() {
    printf "ERROR | configuração inválida: %s\n" "$1" >&2
    exit 1
}

if [[ -L "$CONFIG_FILE" || ! -f "$CONFIG_FILE" || ! -r "$CONFIG_FILE" ]]; then
    config_error "monitor.conf ausente, não regular, symlink ou sem leitura"
fi

config_canonical=$(/usr/bin/readlink -f -- "$CONFIG_FILE") || config_error "não foi possível resolver monitor.conf"
[[ "$config_canonical" == "$CONFIG_FILE" ]] || config_error "caminho canônico de monitor.conf inválido"
config_metadata=$(/usr/bin/stat -c '%F|%u|%g|%h|%a' -- "$CONFIG_FILE") || config_error "não foi possível consultar metadados de monitor.conf"
IFS="|" read -r config_type config_uid config_gid config_links config_mode <<< "$config_metadata"
[[ "$config_type" == "regular file" && "$config_uid" == "0" && "$config_gid" == "0" && "$config_links" == "1" ]] || config_error "monitor.conf não atende aos critérios de proprietário ou tipo"
(( (8#$config_mode & 0022) == 0 )) || config_error "monitor.conf permite escrita por grupo ou outros"

# Não permita que o ambiente de chamada supra valores ausentes na configuração.
unset SECURITY_EVENT_DIR LOG_DIR SECURITY_EVENT_RETENTION_DAYS
if ! source "$CONFIG_FILE"; then
    config_error "falha ao carregar monitor.conf"
fi

[[ -n "${SECURITY_EVENT_DIR:-}" ]] || config_error "SECURITY_EVENT_DIR ausente"
[[ -n "${LOG_DIR:-}" ]] || config_error "LOG_DIR ausente"
[[ "${SECURITY_EVENT_RETENTION_DAYS:-}" =~ ^[1-9][0-9]{0,3}$ ]] || config_error "SECURITY_EVENT_RETENTION_DAYS ausente ou inválido"

BASE="$SECURITY_EVENT_DIR"
AUDIT_DIR="$BASE/audit"
AUTH_DIR="$BASE/auth"
CURSOR_DIR="$BASE/cursors"

mkdir -p "$AUDIT_DIR" "$AUTH_DIR" "$CURSOR_DIR"

exec 9>/run/lock/wazuh-security-events.lock
flock -n 9 || exit 0

TODAY=$(date +%F)
RUN_LOG="$LOG_DIR/collect-security-events.log"

log() {
    echo "$(date --iso-8601=seconds) | $1" >> "$RUN_LOG"
}

# 1. Coleta incremental do audit.log
AUDIT_SOURCE="/var/log/audit/audit.log"
AUDIT_CURSOR="$CURSOR_DIR/audit.cursor"
AUDIT_OUTPUT="$AUDIT_DIR/audit-$TODAY.log"
COLLECTOR_FAILED=0

if [[ -f "$AUDIT_SOURCE" ]]; then
    CURRENT_DEVICE=$(stat -c '%d' "$AUDIT_SOURCE")
    CURRENT_INODE=$(stat -c '%i' "$AUDIT_SOURCE")
    CURRENT_SIZE=$(stat -c '%s' "$AUDIT_SOURCE")

    OFFSET=0

    if [[ -s "$AUDIT_CURSOR" ]]; then
        IFS=: read -r OLD_DEVICE OLD_INODE OLD_OFFSET < "$AUDIT_CURSOR"

        if [[ "$CURRENT_DEVICE" == "$OLD_DEVICE" &&
              "$CURRENT_INODE" == "$OLD_INODE" &&
              "$OLD_OFFSET" =~ ^[0-9]+$ ]] &&
              (( CURRENT_SIZE >= OLD_OFFSET )); then
            OFFSET="$OLD_OFFSET"
        fi
    fi

    if (( CURRENT_SIZE > OFFSET )); then
        if ! tail -c "+$((OFFSET + 1))" "$AUDIT_SOURCE" >> "$AUDIT_OUTPUT"; then
            log "ERROR | falha ao anexar novos registros do audit.log; cursor preservado"
            COLLECTOR_FAILED=1
        elif printf '%s:%s:%s\n' \
            "$CURRENT_DEVICE" "$CURRENT_INODE" "$CURRENT_SIZE" > "$AUDIT_CURSOR.tmp" &&
            mv "$AUDIT_CURSOR.tmp" "$AUDIT_CURSOR"; then
            log "SUCCESS | audit.log coletado"
        else
            rm -f "$AUDIT_CURSOR.tmp"
            log "ERROR | falha ao atualizar cursor do audit.log"
            COLLECTOR_FAILED=1
        fi
    elif printf '%s:%s:%s\n' \
        "$CURRENT_DEVICE" "$CURRENT_INODE" "$CURRENT_SIZE" > "$AUDIT_CURSOR.tmp" &&
        mv "$AUDIT_CURSOR.tmp" "$AUDIT_CURSOR"; then
        log "INFO | sem novos registros no audit.log"
    else
        rm -f "$AUDIT_CURSOR.tmp"
        log "ERROR | falha ao atualizar cursor do audit.log"
        COLLECTOR_FAILED=1
    fi
else
    log "ERROR | audit.log não encontrado"
fi


# Coletor incremental reutilizável do journald

# Coletor incremental reutilizável do journald
collect_journal() {
    local NAME="$1"
    local FILTER_TYPE="$2"
    local FILTER_VALUE="$3"
    local CURSOR_FILE="$4"
    local OUTPUT_FILE="$5"
    local CURRENT_CURSOR
    local NEW_CURSOR
    local TMP_FILE
    local FAILED=0

    # Inicializa o cursor usando a última ocorrência da fonte filtrada
    if [[ ! -s "$CURSOR_FILE" ]]; then
        if ! NEW_CURSOR=$(journalctl "$FILTER_TYPE" "$FILTER_VALUE" \
            -n 1 --show-cursor --no-pager 2>/dev/null |
            sed -n 's/^-- cursor: //p' | tail -n 1); then
            log "ERROR | falha ao inicializar cursor $NAME"
            return 1
        fi

        if [[ -n "$NEW_CURSOR" ]]; then
            printf '%s\n' "$NEW_CURSOR" > "$CURSOR_FILE"
            log "INFO | cursor $NAME inicializado"
        else
            log "INFO | nenhum registro anterior para inicializar $NAME"
            return 0
        fi
    fi

    CURRENT_CURSOR=$(cat "$CURSOR_FILE")
    TMP_FILE=$(mktemp)

    # Coleta eventos posteriores ao cursor
    journalctl --no-pager -o short-iso \
        --after-cursor="$CURRENT_CURSOR" \
        --show-cursor \
        "$FILTER_TYPE" "$FILTER_VALUE" > "$TMP_FILE" 2>&1

    local RC=$?

    NEW_CURSOR=$(sed -n 's/^-- cursor: //p' "$TMP_FILE" | tail -n 1)

    if (( RC == 0 )) && [[ -n "$NEW_CURSOR" ]]; then
        # Avança o cursor somente depois de anexar os eventos com sucesso.
        if sed -e '/^-- cursor: /d' -e '/^-- No entries --$/d' \
            "$TMP_FILE" >> "$OUTPUT_FILE" &&
            printf '%s\n' "$NEW_CURSOR" > "$CURSOR_FILE.tmp" &&
            mv "$CURSOR_FILE.tmp" "$CURSOR_FILE"; then
            log "SUCCESS | eventos $NAME coletados"
        else
            rm -f "$CURSOR_FILE.tmp"
            log "ERROR | falha ao gravar eventos/cursor de $NAME; cursor anterior preservado"
            FAILED=1
        fi
    elif (( RC == 0 )) && grep -Fxq -- "-- No entries --" "$TMP_FILE"; then
        log "INFO | nenhum evento novo para $NAME"
    else
        log "ERROR | falha na coleta $NAME (journalctl RC=$RC)"
        FAILED=1
    fi

    rm -f "$TMP_FILE"
    return "$FAILED"
}

# 2. Coleta incremental dos eventos SSH
collect_journal \
    "SSH" "-u" "sshd" \
    "$CURSOR_DIR/ssh.cursor" \
    "$AUTH_DIR/ssh-$TODAY.log" || COLLECTOR_FAILED=1

# 3. Coleta incremental dos eventos sudo
collect_journal \
    "sudo" "-t" "sudo" \
    "$CURSOR_DIR/sudo.cursor" \
    "$AUTH_DIR/sudo-$TODAY.log" || COLLECTOR_FAILED=1
# 4. Retencao dos eventos de seguranca
if find "$AUDIT_DIR" "$AUTH_DIR" \
    -type f \
    -name "*.log" \
    -mtime +"$((SECURITY_EVENT_RETENTION_DAYS - 1))" \
    -delete; then
    log "SUCCESS | rotina de retencao executada"
else
    log "ERROR | falha na rotina de retencao"
    COLLECTOR_FAILED=1
fi
# 5. Geracao do manifesto de integridade SHA-256
INTEGRITY_DIR="$BASE/integrity"
MANIFEST="$INTEGRITY_DIR/sha256-$TODAY.txt"

mkdir -p "$INTEGRITY_DIR"
chmod 700 "$INTEGRITY_DIR"

TMP_MANIFEST=$(mktemp "$INTEGRITY_DIR/manifest.XXXXXX")

if find "$AUDIT_DIR" "$AUTH_DIR" \
    -type f \
    -name "*.log" \
    -print0 |
    sort -z |
    xargs -0 -r sha256sum > "$TMP_MANIFEST"; then
    if mv "$TMP_MANIFEST" "$MANIFEST"; then
        log "SUCCESS | manifesto SHA-256 atualizado"
    else
        rm -f "$TMP_MANIFEST"
        log "ERROR | falha ao publicar manifesto SHA-256"
        COLLECTOR_FAILED=1
    fi
else
    rm -f "$TMP_MANIFEST"
    log "ERROR | falha ao gerar manifesto SHA-256"
    COLLECTOR_FAILED=1
fi

exit "$COLLECTOR_FAILED"
