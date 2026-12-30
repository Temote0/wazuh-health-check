#!/bin/bash

# ==========================================
# WAZUH - HEALTH CHECK
# Monitoramento operacional do laboratorio
# Mantem apenas o relatorio atual e anterior
# ==========================================

set -euo pipefail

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

unset BASE_DIR REPORT_DIR CURRENT_REPORT PREVIOUS_REPORT
unset DISK_WARNING_PERCENT DISK_CRITICAL_PERCENT MEMORY_WARNING_PERCENT MEMORY_CRITICAL_PERCENT
unset WAZUH_MANAGER_SERVICE WAZUH_INDEXER_SERVICE WAZUH_DASHBOARD_SERVICE WAZUH_INDEXER_URL
if ! source "$CONFIG_FILE"; then
    config_error "falha ao carregar monitor.conf"
fi

[[ "${BASE_DIR:-}" == "/opt/wazuh-monitor" ]] || config_error "BASE_DIR ausente ou inválido"
[[ "${REPORT_DIR:-}" == "$BASE_DIR/reports" &&
   "${CURRENT_REPORT:-}" == "$BASE_DIR/reports/health-current.log" &&
   "${PREVIOUS_REPORT:-}" == "$BASE_DIR/reports/health-previous.log" ]] || config_error "diretórios dos relatórios ausentes ou inválidos"

[[ "${WAZUH_MANAGER_SERVICE:-}" == "wazuh-manager" &&
   "${WAZUH_INDEXER_SERVICE:-}" == "wazuh-indexer" &&
   "${WAZUH_DASHBOARD_SERVICE:-}" == "wazuh-dashboard" ]] || config_error "serviços Wazuh ausentes ou inválidos"
[[ "${WAZUH_INDEXER_URL:-}" == "https://localhost:9200" ]] || config_error "URL local da API Indexer ausente ou inválida"

for threshold in "${DISK_WARNING_PERCENT:-}" "${DISK_CRITICAL_PERCENT:-}" \
                 "${MEMORY_WARNING_PERCENT:-}" "${MEMORY_CRITICAL_PERCENT:-}"; do
    [[ "$threshold" =~ ^[0-9]{1,3}$ ]] && (( threshold >= 1 && threshold <= 100 )) || config_error "limite de RAM ou disco ausente ou inválido"
done
(( DISK_WARNING_PERCENT < DISK_CRITICAL_PERCENT )) || config_error "limites de disco incoerentes"
(( MEMORY_WARNING_PERCENT < MEMORY_CRITICAL_PERCENT )) || config_error "limites de memória incoerentes"

CURRENT="$CURRENT_REPORT"
PREVIOUS="$PREVIOUS_REPORT"
TEMP="$CURRENT.tmp"

mkdir -p "$REPORT_DIR"

# Preserva a ultima verificacao antes de gerar a nova
if [[ -f "$CURRENT" ]]; then
    cp -f "$CURRENT" "$PREVIOUS"
fi

# Gera o novo relatorio em arquivo temporario
{
    echo "=========================================="
    echo "         WAZUH - HEALTH CHECK"
    echo "=========================================="
    echo "Data: $(date '+%d/%m/%Y %H:%M:%S')"
    echo ""

    echo "========== SERVICOS =========="

    for service in "$WAZUH_INDEXER_SERVICE" "$WAZUH_MANAGER_SERVICE" "$WAZUH_DASHBOARD_SERVICE"
    do
        status=$(systemctl is-active "$service" 2>/dev/null || true)
        echo "$service: $status"
    done

    echo ""
    echo "========== ARMAZENAMENTO =========="

    disk_used=$(df -P / | awk 'NR==2 {gsub("%","",$5); print $5}')
    disk_free=$(df -hP / | awk 'NR==2 {print $4}')

    echo "Uso: ${disk_used}%"
    echo "Disponivel: $disk_free"

    if (( disk_used >= DISK_CRITICAL_PERCENT )); then
        echo "STATUS: CRITICO"
    elif (( disk_used >= DISK_WARNING_PERCENT )); then
        echo "STATUS: ATENCAO"
    else
        echo "STATUS: NORMAL"
    fi

    echo ""
    echo "========== MEMORIA =========="

    free -h

    ram_percent=$(free -m | awk '/^Mem:/ {
        if ($2 > 0) printf "%.0f", (($2-$7)/$2)*100
    }')

    echo "RAM efetivamente indisponivel: ${ram_percent}%"

    if (( ram_percent >= MEMORY_CRITICAL_PERCENT )); then
        echo "STATUS RAM: CRITICO"
    elif (( ram_percent >= MEMORY_WARNING_PERCENT )); then
        echo "STATUS RAM: ATENCAO"
    else
        echo "STATUS RAM: NORMAL"
    fi

    echo ""
    echo "========== SWAP =========="

    swapon --show

    echo ""
    echo "========== INDEXER API =========="

    http_code=$(curl -k -sS -o /dev/null \
        -w '%{http_code}' \
        --connect-timeout 5 \
        --max-time 10 \
        "$WAZUH_INDEXER_URL" 2>/dev/null || true)

    if [[ "$http_code" =~ ^[1-4][0-9][0-9]$ ]]; then
        echo "Indexer API: RESPONDENDO (HTTP $http_code)"
    else
        echo "Indexer API: FALHA DE CONEXAO"
    fi

    echo ""
    echo "========== ERROS DO SISTEMA =========="

    journalctl -p err -b --no-pager -n 30 2>/dev/null \
        || echo "Nao foi possivel consultar o journal"

    echo ""
    echo "========== FIM DO RELATORIO =========="

} > "$TEMP"

# Ajusta permissoes e publica o novo relatorio
chmod 640 "$TEMP"
mv -f "$TEMP" "$CURRENT"

# Remove somente relatorios antigos com data no nome
find "$REPORT_DIR" -maxdepth 1 -type f \
    -name 'health-????-??-??.log' \
    -delete

exit 0
