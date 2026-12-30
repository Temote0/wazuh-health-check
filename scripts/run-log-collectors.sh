#!/bin/bash
set -uo pipefail

CONFIG="/opt/wazuh-monitor/config/monitor.conf"
LOG="/opt/wazuh-monitor/logs/run-log-collectors.log"

source "$CONFIG"

exec 9>/run/lock/wazuh-log-collectors.lock
flock -n 9 || exit 0

FAILURES=0

run_collector() {
    COMMAND="$1"
    shift

    if "$COMMAND" "$@"; then
        echo "$(date --iso-8601=seconds) | SUCCESS | $COMMAND $*" >> "$LOG"
    else
        STATUS=$?
        echo "$(date --iso-8601=seconds) | ERROR | $COMMAND $* | exit=$STATUS" >> "$LOG"
        return "$STATUS"
    fi
}

# 1. Coleta dos logs operacionais do Manager
run_collector "$SCRIPT_DIR/collect-operational-logs.sh" || FAILURES=1

# 2. Processamento dos registros do Manager
run_collector python3 "$SCRIPT_DIR/process-manager-logs.py" || FAILURES=1

# 3. Coleta dos logs do OSSEC
run_collector "$SCRIPT_DIR/collect-ossec-log.sh" || FAILURES=1

# 4. Coleta dos logs da API
run_collector "$SCRIPT_DIR/collect-api-log.sh" || FAILURES=1

# 5. Coleta dos logs do Dashboard
run_collector "$SCRIPT_DIR/collect-dashboard-logs.sh" || FAILURES=1

# 6. Coleta dos logs do Indexer
run_collector "$SCRIPT_DIR/collect-indexer-logs.sh" || FAILURES=1

# 7. Coleta dos logs GC do Indexer
run_collector "$SCRIPT_DIR/collect-indexer-gc.sh" || FAILURES=1

# 8. Processamento dos logs GC
run_collector "$SCRIPT_DIR/process-indexer-gc.sh" || FAILURES=1

# 9. Coleta dos eventos de segurança
run_collector "$SCRIPT_DIR/collect-security-events.sh" || FAILURES=1

exit "$FAILURES"
