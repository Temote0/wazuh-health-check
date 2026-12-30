#!/bin/bash

# WAZUH - DAILY PLATFORM HEALTH REPORT
# Metrics collector

set -u
umask 027
export LC_ALL=C

CONFIG="/opt/wazuh-monitor/config/monitor.conf"

if [[ ! -r "$CONFIG" ]]; then
    echo "ERRO: arquivo de configuração não encontrado ou sem permissão: $CONFIG" >&2
    exit 1
fi

source "$CONFIG"

# Evita duas coletas simultâneas
exec 9>/run/lock/wazuh-metrics.lock
flock -n 9 || exit 0

mkdir -p "$METRICS_DIR"

# Identificação da coleta
TIMESTAMP=$(date --iso-8601=seconds)
TODAY=$(date +%F)
OUTPUT_FILE="$METRICS_DIR/metrics-$TODAY.csv"

# Carga do sistema (não representa percentual de CPU)
read -r LOAD_1 LOAD_5 LOAD_15 _ < /proc/loadavg

# Tempo de atividade em segundos
UPTIME_SECONDS=$(awk '{printf "%.0f", $1}' /proc/uptime)

# Memória RAM em kB
read -r MEM_TOTAL MEM_AVAILABLE < <(
    awk '
        /^MemTotal:/     { total=$2 }
        /^MemAvailable:/ { available=$2 }
        END { print total, available }
    ' /proc/meminfo
)

MEM_USED=$((MEM_TOTAL - MEM_AVAILABLE))
MEMORY_PERCENT=$(awk -v used="$MEM_USED" -v total="$MEM_TOTAL" \
    'BEGIN { if (total > 0) printf "%.1f", used * 100 / total; else print 0 }')

# Swap em kB
read -r SWAP_TOTAL SWAP_FREE < <(
    awk '
        /^SwapTotal:/ { total=$2 }
        /^SwapFree:/  { free=$2 }
        END { print total, free }
    ' /proc/meminfo
)

SWAP_USED=$((SWAP_TOTAL - SWAP_FREE))

# Utilização do disco raiz em bytes
read -r DISK_TOTAL DISK_USED DISK_FREE DISK_PERCENT < <(
    df -B1 -P / | awk 'NR==2 {
        gsub("%", "", $5)
        print $2, $3, $4, $5
    }'
)

# Utilização de inodes do disco raiz
INODE_PERCENT=$(df -Pi / | awk 'NR==2 {
    gsub("%", "", $5)
    print $5
}')

# Estado dos serviços Wazuh
service_status() {
    systemctl is-active "$1" 2>/dev/null || true
}

MANAGER_STATUS=$(service_status "$WAZUH_MANAGER_SERVICE")
INDEXER_STATUS=$(service_status "$WAZUH_INDEXER_SERVICE")
DASHBOARD_STATUS=$(service_status "$WAZUH_DASHBOARD_SERVICE")

# Tamanho ocupado pelos diretórios (bytes)
directory_size() {
    if [[ -d "$1" ]]; then
        du -s -B1 "$1" 2>/dev/null | awk '{print $1}'
    else
        echo 0
    fi
}

QUEUE_SIZE=$(directory_size "$WAZUH_QUEUE_DIR")
INDEXER_DATA_SIZE=$(directory_size "$WAZUH_INDEXER_DATA_DIR")

# Cabeçalho: criado somente no primeiro registro do dia
if [[ ! -s "$OUTPUT_FILE" ]]; then
    echo "timestamp,load_1,load_5,load_15,uptime_seconds,ram_total_kb,ram_used_kb,ram_available_kb,ram_percent,swap_total_kb,swap_used_kb,disk_total_bytes,disk_used_bytes,disk_free_bytes,disk_percent,inode_percent,manager_status,indexer_status,dashboard_status,wazuh_queue_bytes,indexer_data_bytes" > "$OUTPUT_FILE"
fi

# Registro da coleta
echo "$TIMESTAMP,$LOAD_1,$LOAD_5,$LOAD_15,$UPTIME_SECONDS,$MEM_TOTAL,$MEM_USED,$MEM_AVAILABLE,$MEMORY_PERCENT,$SWAP_TOTAL,$SWAP_USED,$DISK_TOTAL,$DISK_USED,$DISK_FREE,$DISK_PERCENT,$INODE_PERCENT,$MANAGER_STATUS,$INDEXER_STATUS,$DASHBOARD_STATUS,$QUEUE_SIZE,$INDEXER_DATA_SIZE" >> "$OUTPUT_FILE"

# Retenção: remove arquivos de métricas com pelo menos 7 dias completos
find "$METRICS_DIR" -maxdepth 1 -type f \
    -name 'metrics-????-??-??.csv' \
    -mtime +$((METRICS_RETENTION_DAYS - 1)) -delete

exit 0
