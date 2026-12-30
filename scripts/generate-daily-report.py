#!/usr/bin/env python3

import csv
import json
import html
import re
import shutil
import subprocess
from pathlib import Path
from datetime import datetime, timedelta, timezone
from collections import Counter

BASE = Path("/opt/wazuh-monitor")
CONFIG_FILE = BASE / "config" / "monitor.conf"
DATA = BASE / "data"
REPORTS = BASE / "reports"
DAILY = REPORTS / "daily"

METRICS = DATA / "metrics"
MANAGER = DATA / "operational-logs" / "manager"
INDEXER = DATA / "operational-logs" / "indexer"
DASHBOARD = DATA / "operational-logs" / "dashboard"
SECURITY = DATA / "security-events"

for directory in (REPORTS, DAILY):
    directory.mkdir(parents=True, exist_ok=True)

def config_integer(key, default):
    """Lê somente atribuições inteiras simples da configuração Bash."""
    try:
        for line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
            match = re.match(
                rf"^\s*{re.escape(key)}\s*=\s*['\"]?(\d+)['\"]?\s*(?:#.*)?$",
                line,
            )
            if match:
                value = int(match.group(1))
                return value if value > 0 else default
    except OSError:
        pass
    return default

REPORT_PERIOD_HOURS = config_integer("REPORT_PERIOD_HOURS", 24)
METRICS_INTERVAL_SECONDS = config_integer("METRICS_INTERVAL_SECONDS", 300)
MAX_METRIC_AGE_SECONDS = METRICS_INTERVAL_SECONDS * 3
METRICS_RETENTION_DAYS = config_integer("METRICS_RETENTION_DAYS", 7)
DAILY_REPORT_RETENTION_DAYS = config_integer("DAILY_REPORT_RETENTION_DAYS", 50)
MEMORY_WARNING_PERCENT = config_integer("MEMORY_WARNING_PERCENT", 80)
MEMORY_CRITICAL_PERCENT = config_integer("MEMORY_CRITICAL_PERCENT", 90)
DISK_WARNING_PERCENT = config_integer("DISK_WARNING_PERCENT", 80)
DISK_CRITICAL_PERCENT = config_integer("DISK_CRITICAL_PERCENT", 90)

now = datetime.now().astimezone()
today = now.date()
period_start = now - timedelta(hours=REPORT_PERIOD_HOURS)

def safe_read(path):
    try:
        return path.read_text(errors="replace")
    except (OSError, PermissionError):
        return ""

def read_metrics():
    rows = []
    for file in sorted(METRICS.glob("metrics-*.csv")):
        try:
            with file.open(newline="") as stream:
                for row in csv.DictReader(stream):
                    try:
                        timestamp = datetime.fromisoformat(row["timestamp"])
                        if timestamp.tzinfo is None:
                            continue
                        if period_start <= timestamp.astimezone() <= now:
                            row["_time"] = timestamp.astimezone()
                            rows.append(row)
                    except (ValueError, KeyError):
                        continue
        except OSError:
            continue
    return sorted(rows, key=lambda item: item["_time"])

def number(row, key):
    if not row or key not in row or row[key] in (None, ""):
        return None
    try:
        return float(row[key])
    except (ValueError, TypeError):
        return None

def fmt_bytes(value):
    value = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"

def normalize_timestamp(value):
    """Converte timestamps conhecidos para o fuso local do servidor."""
    if value is None:
        return None

    try:
        if isinstance(value, (int, float)) or str(value).isdigit():
            numeric = float(value)
            # Journald __REALTIME_TIMESTAMP é expresso em microssegundos.
            if numeric > 10_000_000_000_000:
                numeric /= 1_000_000
            return datetime.fromtimestamp(numeric, tz=timezone.utc).astimezone()

        text = str(value).strip().strip('"')
        if not text:
            return None

        # ISO 8601, aceitando Z e milissegundos.
        iso_text = text.replace("Z", "+00:00")

        # Python 3.9 exige dois-pontos no deslocamento UTC.
        # Ex.: -0300 -> -03:00 e +0000 -> +00:00.
        iso_text = re.sub(
            r"([+-]\d{2})(\d{2})$",
            r"\1:\2",
            iso_text
        )

        # Normaliza milissegundos separados por vírgula.
        iso_text = iso_text.replace(",", ".")
        try:
            parsed = datetime.fromisoformat(iso_text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=now.tzinfo)
            return parsed.astimezone()
        except ValueError:
            pass

        # Formato tradicional do ossec.log e de alguns registros da API.
        for fmt in ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed = datetime.strptime(text[:19], fmt)
                return parsed.replace(tzinfo=now.tzinfo)
            except ValueError:
                continue
    except (ValueError, TypeError, OverflowError, OSError):
        return None

    return None


def parse_log_timestamp(line):
    """
    Identifica o horário real do evento em:
    - JSONL do journald (__REALTIME_TIMESTAMP);
    - JSON interno do Dashboard (@timestamp);
    - logs tradicionais YYYY/MM/DD HH:MM:SS;
    - logs do Indexer com timestamp ISO entre colchetes.
    """
    stripped = line.strip()

    # Primeiro, tenta interpretar registros JSONL do journald.
    try:
        outer = json.loads(stripped)
        if isinstance(outer, dict):
            # O Dashboard pode guardar um JSON serializado dentro de MESSAGE.
            message = outer.get("MESSAGE")
            if isinstance(message, str):
                try:
                    inner = json.loads(message)
                    if isinstance(inner, dict):
                        for key in ("@timestamp", "timestamp", "time"):
                            parsed = normalize_timestamp(inner.get(key))
                            if parsed:
                                return parsed
                except (json.JSONDecodeError, TypeError):
                    pass

            # Alguns coletores armazenam o timestamp diretamente no JSON.
            for key in ("@timestamp", "timestamp", "time"):
                parsed = normalize_timestamp(outer.get(key))
                if parsed:
                    return parsed

            # Fallback para o horário de ingestão registrado pelo journald.
            parsed = normalize_timestamp(outer.get("__REALTIME_TIMESTAMP"))
            if parsed:
                return parsed
    except (json.JSONDecodeError, TypeError):
        pass

    # Timestamp tradicional no início da linha (OSSEC/API).
    match = re.search(
        r"(?<!\d)(\d{4}/\d{2}/\d{2}[ T]\d{2}:\d{2}:\d{2})",
        stripped
    )
    if match:
        parsed = normalize_timestamp(match.group(1))
        if parsed:
            return parsed

    # Timestamp ISO do Indexer, normalmente entre colchetes.
    match = re.search(
        r"\[([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.,+\-Z]+)\]",
        stripped
    )
    if match:
        parsed = normalize_timestamp(match.group(1))
        if parsed:
            return parsed

    # Última tentativa: timestamp ISO 8601 presente no texto.
    match = re.search(
        r"(?<!\d)(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)",
        stripped
    )
    if match:
        return normalize_timestamp(match.group(1).replace(",", "."))

    return None


def read_operational_lines(patterns):
    """Lê logs operacionais nas últimas 24h e agrupa continuações da API."""
    result = []
    stats = {"total": 0, "included": 0, "outside": 0, "unknown": 0}

    for folder, pattern in patterns:
        if not folder.exists():
            continue

        for file in sorted(folder.glob(pattern)):
            if not file.is_file():
                continue

            is_api_log = file.name.startswith("api-")
            current_lines = []
            current_time = None
            current_count = 0

            content = safe_read(file)

            for line in content.splitlines():
                if not line.strip():
                    continue

                stats["total"] += 1
                event_time = parse_log_timestamp(line)

                if event_time is not None:
                    if current_lines:
                        if period_start <= current_time <= now:
                            result.append((file.name, "\\n".join(current_lines)))
                            stats["included"] += current_count
                        else:
                            stats["outside"] += current_count

                    current_lines = [line]
                    current_time = event_time
                    current_count = 1

                elif is_api_log and current_lines:
                    current_lines.append(line)
                    current_count += 1

                else:
                    stats["unknown"] += 1

            if current_lines:
                if period_start <= current_time <= now:
                    result.append((file.name, "\\n".join(current_lines)))
                    stats["included"] += current_count
                else:
                    stats["outside"] += current_count

    return result, stats

def read_lines(patterns):
    """Leitura sem filtro temporal, mantida para os eventos de segurança."""
    result = []
    for folder, pattern in patterns:
        for file in folder.glob(pattern):
            if file.is_file():
                content = safe_read(file)
                result.extend(
                    (file.name, line)
                    for line in content.splitlines()
                    if line.strip()
                )
    return result

def classify(text):
    upper = text.upper()
    if re.search(r'\b(ERROR|FATAL|CRITICAL|FAILED|FAILURE|EXCEPTION)\b', upper):
        return "Erro"
    if re.search(r'\b(WARNING|WARN|DEPRECATED)\b', upper):
        return "Aviso"
    return "Informativo"

def severity_count(records):
    return Counter(classify(line) for _, line in records)

def shorten(text, limit=230):
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(
        r"(?i)(authorization|password|passwd|token|secret|api[_ -]?key)\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        text,
    )
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[IP]", text)
    text = re.sub(
        r"/(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+",
        "[CAMINHO_INTERNO]",
        text,
    )
    return text if len(text) <= limit else text[:limit] + "..."

metrics = read_metrics()

manager_processed = MANAGER / "processed"
manager_json_dir = (
    manager_processed
    if any(manager_processed.glob("manager-*.jsonl"))
    else MANAGER
)

manager_logs, manager_log_stats = read_operational_lines([
    (manager_json_dir, "manager-*.jsonl"),
    (MANAGER, "ossec-*.log"),
    (MANAGER, "api-*.log"),
])

indexer_logs, indexer_log_stats = read_operational_lines([
    (INDEXER / "cluster", "cluster-*"),
    (INDEXER / "gc" / "records", "*.log"),
])

dashboard_logs, dashboard_log_stats = read_operational_lines([
    (DASHBOARD, "dashboard-*.jsonl"),
])

operational_log_stats = {
    "Manager / API": manager_log_stats,
    "Indexer": indexer_log_stats,
    "Dashboard": dashboard_log_stats,
}

security_logs = read_lines([
    (SECURITY / "auth", "ssh-*.log"),
    (SECURITY / "auth", "sudo-*.log"),
    (SECURITY / "audit", "audit-*.log"),
])

# Métricas observadas
latest = metrics[-1] if metrics else None
first = metrics[0] if metrics else None

service_names = {
    "manager_status": "Wazuh Manager",
    "indexer_status": "Wazuh Indexer",
    "dashboard_status": "Wazuh Dashboard",
}

services = {}
if latest:
    for key, label in service_names.items():
        services[label] = latest.get(key, "unknown")

# Contagem de estados registrados nas amostras
service_history = {}
for key, label in service_names.items():
    service_history[label] = Counter(
        row.get(key, "unknown") for row in metrics
    )

# Logs API: códigos HTTP encontrados
api_lines = [
    (name, line) for name, line in manager_logs
    if name.startswith("api-")
]
http_flat = Counter()
for _, line in api_lines:
    for code in re.findall(r':\s*(\d{3})(?:\s|$)', line):
        http_flat[code] += 1

# Eventos SSH e sudo
ssh_lines = [
    (name, line) for name, line in security_logs
    if name.startswith("ssh-") and ".bkp" not in name
]
sudo_lines = [
    (name, line) for name, line in security_logs
    if name.startswith("sudo-")
]
ssh_accepted = sum(
    "Accepted " in line for _, line in ssh_lines
)
ssh_failed = sum(
    any(term in line.lower() for term in (
        "failed password", "authentication failure",
        "invalid user", "maximum authentication attempts"
    ))
    for _, line in ssh_lines
)

# Integridade: verifica os manifestos existentes
integrity_results = []
integrity_dir = SECURITY / "integrity"

for manifest in sorted(integrity_dir.glob("sha256-*.txt")):
    try:
        result = subprocess.run(
            ["sha256sum", "-c", str(manifest)],
            cwd=manifest.parent,
            capture_output=True,
            text=True,
            timeout=30
        )
        integrity_results.append(
            (manifest.name, result.returncode == 0,
             shorten(result.stdout + result.stderr, 300))
        )
    except Exception as exc:
        integrity_results.append((manifest.name, False, str(exc)))

# Classificação dos registros
manager_counts = severity_count(manager_logs)
indexer_counts = severity_count(indexer_logs)
dashboard_counts = severity_count(dashboard_logs)

# Ocorrências relevantes para análise
notable = []
for source, records in (
    ("Manager / API", manager_logs),
    ("Indexer", indexer_logs),
    ("Dashboard", dashboard_logs),
):
    for filename, line in records:
        category = classify(line)
        if category in ("Erro", "Aviso"):
            notable.append((source, filename, category, line))

notable_total = len(notable)

notable = [
    item
    for source_name in ("Manager / API", "Indexer", "Dashboard")
    for item in [
        entry for entry in notable
        if entry[0] == source_name
    ][-5:]
]

# Indicadores atuais
ram = number(latest, "ram_percent") if latest else None
disk = number(latest, "disk_percent") if latest else None
load = number(latest, "load_1") if latest else None
queue = number(latest, "wazuh_queue_bytes") if latest else None
indexer_data = number(latest, "indexer_data_bytes") if latest else None

def status_label(value, warning, critical):
    if value is None:
        return "Sem dados"
    if value >= critical:
        return "Crítico"
    if value >= warning:
        return "Atenção"
    return "Normal"

ram_status = status_label(
    ram, MEMORY_WARNING_PERCENT, MEMORY_CRITICAL_PERCENT
)
disk_status = status_label(
    disk, DISK_WARNING_PERCENT, DISK_CRITICAL_PERCENT
)

service_issues = [
    name for name, state in services.items()
    if state.lower() != "active"
]

integrity_failures = [
    item[0] for item in integrity_results if not item[1]
]

if not metrics:
    overall = "Dados insuficientes"
elif service_issues or disk_status == "Crítico" or ram_status == "Crítico":
    overall = "Crítico"
elif (
    disk_status == "Atenção"
    or ram_status == "Atenção"
    or notable
    or integrity_failures
):
    overall = "Atenção"
else:
    overall = "Normal"

# Gráfico SVG de métricas
def line_chart(rows, key, title, suffix="", evidence_label=None):
    rows = [row for row in rows if number(row, key) is not None]
    if len(rows) < 2:
        return (
            f"<p class='muted'>Amostras insuficientes para o gráfico de {title}.</p>"
        )

    values = [number(row, key) for row in rows]
    low, high = min(values), max(values)
    span = high - low or 1
    width, height = 680, 190
    points = []

    for index, value in enumerate(values):
        x = 35 + index * (width - 70) / (len(values) - 1)
        y = 145 - ((value - low) / span) * 105
        points.append(f"{x:.1f},{y:.1f}")

    polyline = " ".join(points)
    evidence_attr = (
        f' role="button" tabindex="0" data-evidence-label="{html.escape(evidence_label, quote=True)}"'
        if evidence_label else ""
    )
    return f"""
    <div class="chart"{evidence_attr}>
      <div class="chart-title">{html.escape(title)}</div>
      <svg viewBox="0 0 {width} {height}" role="img">
        <line x1="35" y1="145" x2="645" y2="145" class="axis"/>
        <polyline points="{polyline}" class="line"/>
        <text x="35" y="174">{low:.1f}{suffix}</text>
        <text x="645" y="174" text-anchor="end">{high:.1f}{suffix}</text>
      </svg>
      <div class="muted">{len(rows)} amostras no período analisado · clique para ver evidências</div>
    </div>
    """

def metric_card(label, value, detail=""):
    return f"""
    <button type="button" class="card metric-card"
      data-evidence-label="{html.escape(label, quote=True)}"
      aria-haspopup="dialog">
      <span class="muted">{html.escape(label)}</span>
      <span class="value">{html.escape(str(value))}</span>
      <span class="detail">{html.escape(str(detail))}</span>
      <span class="evidence-hint">Ver fonte e registros</span>
    </button>
    """

def table(headers, rows, table_id=None, evidence_labels=None):
    head = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
    body = ""
    for index, row in enumerate(rows):
        cells = "".join(
            f"<td>{html.escape(str(cell))}</td>" for cell in row
        )
        evidence_attr = ""
        if evidence_labels and index < len(evidence_labels):
            evidence_attr = (
                f' data-evidence-label="{html.escape(str(evidence_labels[index]), quote=True)}"'
                f' role="button" tabindex="0" class="evidence-row"'
            )
        body += f"<tr{evidence_attr}>{cells}</tr>"
    if not body:
        body = f"<tr><td colspan='{len(headers)}'>Nenhum registro encontrado.</td></tr>"
    table_attr = f" id='{html.escape(table_id)}'" if table_id else ""
    return f"<div class='table-wrap'><table{table_attr}><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"

service_rows = [
    (name, state, service_history.get(name, {}).get(state, 0))
    for name, state in services.items()
]

event_rows = [
    (source, filename, category, shorten(line))
    for source, filename, category, line in notable
]

integrity_rows = [
    (name, "Válido" if valid else "Falha", detail)
    for name, valid, detail in integrity_results
]

sample_start = first["_time"].strftime("%d/%m/%Y %H:%M:%S %z") if first else "Sem dados"
sample_end = latest["_time"].strftime("%d/%m/%Y %H:%M:%S %z") if latest else "Sem dados"
latest_sample_age_seconds = (
    max(0, int((now - latest["_time"]).total_seconds()))
    if latest else None
)
metric_freshness = (
    "Sem dados" if latest_sample_age_seconds is None
    else "Desatualizada" if latest_sample_age_seconds > MAX_METRIC_AGE_SECONDS
    else "Atual"
)

def evidence_line(value, limit=3000):
    text = str(value).strip()
    text = re.sub(
        r"(?i)(authorization|password|passwd|token|secret|api[_ -]?key)\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]", text,
    )
    return text if len(text) <= limit else text[:limit] + "... [registro truncado]"


def evidence_panel(label, source, headers, rows):
    return (
        f'<details hidden class="evidence-section" '
        f'data-evidence-section="{html.escape(label, quote=True)}">'
        f'<summary>{html.escape(label)}</summary>'
        f'<p class="muted">Fonte: {html.escape(source)} · '
        f'{len(rows)} registros nesta visualização.</p>'
        f'<label class="evidence-filter-label">Filtrar esta fonte '
        f'<input class="evidence-filter" type="search" '
        f'aria-label="Filtrar {html.escape(label, quote=True)}" '
        f'placeholder="Data, IP, usuário ou mensagem"></label>'
        f'{table(headers, rows)}</details>'
    )


def line_rows(records):
    return [(name, evidence_line(line)) for name, line in records]


evidence_sections = []
metric_evidence = {
    "Memória RAM": "ram_percent",
    "Disco utilizado": "disk_percent",
    "Load Average (1 min)": "load_1",
    "Fila Wazuh": "wazuh_queue_bytes",
    "Dados Indexer": "indexer_data_bytes",
}
metric_history_rows = [
    (row["_time"].isoformat(), row.get("ram_percent", "N/D"),
     row.get("disk_percent", "N/D"), row.get("load_1", "N/D"),
     row.get("wazuh_queue_bytes", "N/D"), row.get("indexer_data_bytes", "N/D"))
    for row in metrics
]
evidence_sections.append(evidence_panel(
    "Amostras de métricas", "data/metrics/metrics-*.csv",
    ["Timestamp", "RAM %", "Disco %", "Load 1m", "Fila Wazuh (bytes)", "Indexer (bytes)"],
    metric_history_rows,
))
for label, field in metric_evidence.items():
    evidence_sections.append(evidence_panel(
        label, f"data/metrics/metrics-*.csv · campo {field}",
        ["Timestamp", "Valor"],
        [(row["_time"].isoformat(), row.get(field, "N/D")) for row in metrics],
    ))
for key, label in service_names.items():
    evidence_sections.append(evidence_panel(
        label, f"data/metrics/metrics-*.csv · campo {key}",
        ["Timestamp", "Estado coletado"],
        [(row["_time"].isoformat(), row.get(key, "unknown")) for row in metrics],
    ))

evidence_sections.append(evidence_panel(
    "Registros Manager / API", "logs coletados na janela do relatório",
    ["Arquivo", "Registro"], line_rows(manager_logs),
))
indexer_alerts = [
    record for record in indexer_logs
    if classify(record[1]) in ("Erro", "Aviso")
]
evidence_sections.append(evidence_panel(
    "Registros Indexer", "erros e avisos da janela; arquivos de origem contêm o conjunto completo",
    ["Arquivo", "Registro"], line_rows(indexer_alerts),
))
evidence_sections.append(evidence_panel(
    "Registros Dashboard", "logs coletados na janela do relatório",
    ["Arquivo", "Registro"], line_rows(dashboard_logs),
))

def http_records(prefix):
    return [
        record for record in api_lines
        if any(code.startswith(prefix) for code in re.findall(r":\s*(\d{3})(?:\s|$)", record[1]))
    ]

for code in sorted(http_flat):
    evidence_sections.append(evidence_panel(
        f"HTTP {code}", f"linhas de api.log com status {code}",
        ["Arquivo", "Registro"], line_rows(http_records(code)),
    ))
evidence_sections.append(evidence_panel(
    "Respostas HTTP 5xx", "linhas de api.log com status 5xx",
    ["Arquivo", "Registro"], line_rows(http_records("5")),
))

evidence_sections.append(evidence_panel(
    "Registros SSH", "arquivos de autenticação SSH coletados",
    ["Arquivo", "Registro"], line_rows(ssh_lines),
))
evidence_sections.append(evidence_panel(
    "Autenticações aceitas", "linhas SSH contendo Accepted; todas as ocorrências disponíveis",
    ["Arquivo", "Registro"],
    line_rows([(name, line) for name, line in ssh_lines if "Accepted " in line]),
))
evidence_sections.append(evidence_panel(
    "Falhas de autenticação identificadas", "falhas classificadas nos registros SSH",
    ["Arquivo", "Registro"],
    line_rows([
        (name, line) for name, line in ssh_lines
        if any(term in line.lower() for term in (
            "failed password", "authentication failure",
            "invalid user", "maximum authentication attempts"
        ))
    ]),
))
evidence_sections.append(evidence_panel(
    "Registros sudo", "arquivos de autenticação sudo coletados",
    ["Arquivo", "Registro"], line_rows(sudo_lines),
))

audit_links = []
for file in sorted((SECURITY / "audit").glob("audit-*.log")):
    if file.is_file() and not file.is_symlink():
        href = (Path("..") / file.relative_to(BASE)).as_posix()
        audit_links.append(
            f'<li><a href="{html.escape(href, quote=True)}" target="_blank" '
            f'rel="noopener">{html.escape(file.name)}</a> · {file.stat().st_size} bytes</li>'
        )
evidence_sections.append(
    '<details hidden class="evidence-section" data-evidence-section="Registros de auditoria">'
    '<summary>Registros de auditoria</summary>'
    '<p class="muted">Fonte: arquivos auditd completos. Abra um arquivo para pesquisar todas as linhas.</p>'
    '<ul>' + "".join(audit_links) + '</ul></details>'
)
evidence_html = "".join(evidence_sections)

html_report = f"""<!DOCTYPE html
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WAZUH - DAILY PLATFORM HEALTH REPORT</title>
<style>
:root {{
  color-scheme: dark;
  --bg:#0b1120; --panel:#151f32; --line:#26364d;
  --text:#e8eef7; --muted:#9eacc0; --accent:#55a6f6;
  --green:#35c58a; --yellow:#f2bd4b; --red:#f16b72;
}}
* {{box-sizing:border-box}}
body {{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.55 Arial,sans-serif}}
main {{max-width:1200px;margin:auto;padding:28px 20px 60px}}
header {{padding:26px;border:1px solid var(--line);border-radius:14px;
  background:linear-gradient(120deg,#172943,#121b2d)}}
h1 {{font-size:26px;margin:0 0 8px}}
h2 {{font-size:19px;margin:32px 0 14px}}
h3 {{font-size:15px;margin:0 0 12px}}
p {{margin:6px 0}}
.muted,.detail {{color:var(--muted);font-size:12px}}
.grid {{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-top:18px}}
.card,.panel {{background:var(--panel);border:1px solid var(--line);
  border-radius:12px;padding:17px;min-width:0}}
.metric-card {{display:flex;flex-direction:column;align-items:flex-start;width:100%;
  color:var(--text);font:inherit;text-align:left;cursor:pointer;
  transition:border-color .15s ease,transform .15s ease}}
.metric-card:hover,.metric-card:focus-visible,.chart[role="button"]:hover,
.chart[role="button"]:focus-visible {{border-color:var(--accent);outline:2px solid var(--accent);outline-offset:2px}}
.metric-card:hover {{transform:translateY(-1px)}}
.evidence-hint {{color:var(--accent);font-size:11px;margin-top:10px}}
.chart[role="button"] {{cursor:pointer}}
.evidence-row {{cursor:pointer}}
.evidence-row:hover,.evidence-row:focus-visible {{background:#202d42;outline:1px solid var(--accent)}}
.evidence-section {{margin:22px 0;padding:17px;background:var(--panel);
  border:1px solid var(--line);border-radius:12px;scroll-margin-top:18px}}
.evidence-section summary {{cursor:pointer;font-size:16px;font-weight:700}}
.evidence-section[open] summary {{color:var(--accent);margin-bottom:10px}}
.evidence-section td:last-child {{overflow-wrap:anywhere;white-space:pre-wrap}}
.evidence-filter-label {{display:block;color:var(--muted);font-size:12px;margin:12px 0}}
.evidence-filter {{display:block;width:min(100%,460px);margin-top:6px;padding:9px 12px;
  border:1px solid var(--line);border-radius:8px;background:#0b1120;color:var(--text)}}
.evidence-section .table-wrap {{max-height:65vh;overflow:auto}}
.value {{font-size:25px;font-weight:700;margin:8px 0}}
.status {{display:inline-block;padding:5px 11px;border-radius:20px;
  font-weight:bold;background:#26364d}}
.status.good {{color:var(--green)}}
.status.warn {{color:var(--yellow)}}
.status.bad {{color:var(--red)}}
.status.neutral {{color:var(--muted)}}
.two {{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}}
table {{width:100%;border-collapse:collapse;font-size:12px}}
th,td {{padding:10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}
th {{color:var(--muted);font-weight:600}}
.table-wrap {{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:12px}}
.chart {{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:15px;margin-bottom:12px}}
.chart svg {{width:100%;height:auto}}
.chart text {{fill:var(--muted);font-size:11px}}
.axis {{stroke:var(--line);stroke-width:1}}
.line {{fill:none;stroke:var(--accent);stroke-width:3;stroke-linejoin:round;stroke-linecap:round}}
.chart-title {{font-weight:bold;margin-bottom:8px}}
.notice {{border-left:4px solid var(--yellow);padding:12px 15px;background:#242536;border-radius:6px;margin:12px 0}}
nav {{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0 22px}}
nav a {{color:var(--accent);text-decoration:none;border:1px solid var(--line);border-radius:18px;padding:5px 10px}}
nav a:hover,nav a:focus-visible {{background:var(--panel);outline:2px solid var(--accent)}}
.filter-row {{display:flex;align-items:center;gap:10px;margin:12px 0}}
.filter-row input {{width:min(100%,420px);padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--text)}}
tr[hidden] {{display:none}}
footer {{margin-top:35px;border-top:1px solid var(--line);padding-top:16px;color:var(--muted);font-size:12px}}
@media(max-width:600px) {{main {{padding:14px}}h1 {{font-size:21px}}}}
</style>
</head>
<body>
<main>
<header>
  <div class="muted">RELATÓRIO OPERACIONAL • WAZUH PLATFORM</div>
  <h1>WAZUH — DAILY PLATFORM HEALTH REPORT</h1>
  <p>Data de geração: {now.strftime("%d/%m/%Y %H:%M:%S %Z")}</p>
  <p>Janela analisada: últimas {REPORT_PERIOD_HOURS} horas</p>
  <p>Período efetivamente amostrado: {sample_start} até {sample_end}</p>
  <p>Atualidade da última amostra: {metric_freshness}{f" ({latest_sample_age_seconds}s)" if latest_sample_age_seconds is not None else ""}</p>
  <p>Estado consolidado:
    <span class="status {'good' if overall == 'Normal' else 'warn' if overall == 'Atenção' else 'bad' if overall == 'Crítico' else 'neutral'}">{overall}</span>
  </p>
</header>

<nav aria-label="Navegação do relatório">
  <a href="#summary">Resumo</a><a href="#services">Serviços</a>
  <a href="#infrastructure">Infraestrutura</a><a href="#operations">Logs operacionais</a>
  <a href="#security">Segurança</a><a href="#integrity">Integridade</a>
  <a href="#events">Ocorrências</a><a href="#recommendations">Recomendações</a>
  <a href="#quality">Qualidade dos dados</a>
</nav>

<h2 id="summary">1. Resumo executivo</h2>
<p class="muted">Clique em um cartão, gráfico ou estado de serviço para abrir os dados e logs que o sustentam.</p>
<div class="grid">
{metric_card("Amostras de métricas", len(metrics), "Registros disponíveis na janela")}
{metric_card("Memória RAM", f"{ram:.1f}%" if ram is not None else "N/D", ram_status)}
{metric_card("Disco utilizado", f"{disk:.1f}%" if disk is not None else "N/D", disk_status)}
{metric_card("Load Average (1 min)", f"{load:.2f}" if load is not None else "N/D", "Carga do sistema; não é percentual de CPU")}
{metric_card("Fila Wazuh", fmt_bytes(queue) if queue is not None else "N/D", "Tamanho observado na última amostra")}
{metric_card("Dados Indexer", fmt_bytes(indexer_data) if indexer_data is not None else "N/D", "Diretório de dados observado")}
</div>

<h2 id="services">2. Estado dos serviços</h2>
{table(["Componente","Último estado observado","Amostras nesse estado"], service_rows, evidence_labels=[row[0] for row in service_rows])}
<p class="muted">A quantidade representa amostras, não percentual de disponibilidade nem uptime garantido.</p>

<h2 id="infrastructure">3. Evolução da infraestrutura</h2>
<div class="two">
  <div>{line_chart(metrics, "ram_percent", "Utilização de memória RAM", "%", "Memória RAM")}</div>
  <div>{line_chart(metrics, "disk_percent", "Utilização do disco", "%", "Disco utilizado")}</div>
  <div>{line_chart(metrics, "load_1", "Load Average (1 minuto)", evidence_label="Load Average (1 min)")}</div>
  <div>{line_chart(metrics, "wazuh_queue_bytes", "Tamanho da fila Wazuh", " bytes", "Fila Wazuh")}</div>
</div>

<h2 id="operations">4. Logs operacionais</h2>
<div class="grid">
{metric_card("Registros Manager / API", len(manager_logs))}
{metric_card("Registros Indexer", len(indexer_logs))}
{metric_card("Registros Dashboard", len(dashboard_logs))}
{metric_card("Respostas HTTP 5xx", sum(v for k,v in http_flat.items() if k.startswith("5")))}
</div>
<div class="two">
  <div class="panel">
    <h3>Classificação Manager / API</h3>
    {table(["Categoria","Quantidade"], sorted(manager_counts.items()))}
  </div>
  <div class="panel">
    <h3>Classificação Indexer</h3>
    {table(["Categoria","Quantidade"], sorted(indexer_counts.items()))}
  </div>
  <div class="panel">
    <h3>Classificação Dashboard</h3>
    {table(["Categoria","Quantidade"], sorted(dashboard_counts.items()))}
  </div>
  <div class="panel">
    <h3>Códigos HTTP encontrados na API</h3>
    {table(["Código","Quantidade"], sorted(http_flat.items()), evidence_labels=[f"HTTP {code}" for code, _ in sorted(http_flat.items())])}
  </div>
</div>
<p class="muted">A classificação é baseada em palavras-chave nos registros operacionais com timestamp identificado dentro das últimas {REPORT_PERIOD_HOURS} horas. É uma triagem inicial, não uma confirmação automática de incidentes.</p>

<h2 id="security">5. Eventos de segurança do servidor</h2>
<div class="grid">
{metric_card("Registros SSH", len(ssh_lines))}
{metric_card("Autenticações aceitas", ssh_accepted)}
{metric_card("Falhas de autenticação identificadas", ssh_failed)}
{metric_card("Registros sudo", len(sudo_lines))}
{metric_card("Registros de auditoria", sum(1 for name,_ in security_logs if name.startswith("audit-")))}
</div>
{table(["Fonte","Registros analisados"], [
    ("SSH", len(ssh_lines)),
    ("Sudo", len(sudo_lines)),
    ("Auditoria (linhas)", sum(1 for name,_ in security_logs if name.startswith("audit-")))
], evidence_labels=["Registros SSH","Registros sudo","Registros de auditoria"])}
<p class="muted">As contagens refletem os arquivos disponíveis. Não representam necessariamente eventos únicos nem apenas eventos das últimas {REPORT_PERIOD_HOURS} horas.</p>

<h2 id="integrity">6. Integridade das evidências</h2>
{table(["Manifesto","Verificação","Resultado"], integrity_rows)}
<p class="muted">A verificação SHA-256 confirma correspondência com o manifesto disponível. Não protege contra alteração simultânea do arquivo e do próprio manifesto.</p>

<h2 id="events">7. Ocorrências que exigem análise</h2>
<p class="muted">{notable_total} ocorrências classificadas; exibindo até {len(notable)} registros para manter o relatório compacto.</p>
<div class="filter-row">
  <label for="event-filter">Filtrar ocorrências:</label>
  <input id="event-filter" type="search" aria-controls="event-table" placeholder="Origem, arquivo, classificação ou texto">
</div>
{table(["Origem","Arquivo","Classificação","Registro"], event_rows, table_id="event-table", evidence_labels=["Registros Manager / API" if source == "Manager / API" else "Registros Indexer" if source == "Indexer" else "Registros Dashboard" for source, *_ in event_rows])}

<h2 id="recommendations">8. Recomendações automáticas</h2>
<div class="panel">
<ul>
{"".join(f"<li>Verificar o estado e os logs de: {html.escape(name)}.</li>" for name in service_issues)}
{"<li>Investigar consumo de memória elevado.</li>" if ram is not None and ram >= MEMORY_WARNING_PERCENT else ""}
{"<li>Investigar utilização de disco elevada.</li>" if disk is not None and disk >= DISK_WARNING_PERCENT else ""}
{"<li>Investigar o crescimento da fila Wazuh e sua evolução histórica.</li>" if queue is not None else ""}
{"<li>Revisar as ocorrências classificadas como erro ou aviso nos logs operacionais.</li>" if notable else ""}
{"<li>Investigar falhas na validação de integridade dos manifestos.</li>" if integrity_failures else ""}
{"<li>Coletar mais amostras para fortalecer a análise de tendências e disponibilidade.</li>" if len(metrics) < 10 else ""}
{"<li>Nenhuma recomendação automática crítica identificada com os dados disponíveis. Manter monitoramento.</li>" if not service_issues and (ram is None or ram < MEMORY_WARNING_PERCENT) and (disk is None or disk < DISK_WARNING_PERCENT) and not notable and not integrity_failures else ""}
</ul>
</div>

<h2 id="quality">9. Limitações e qualidade dos dados</h2>
<div class="notice">
Este relatório analisa os arquivos encontrados no momento da geração. Quando a cobertura temporal, o formato ou a quantidade de amostras não permitem uma conclusão, essa limitação deve ser considerada. A classificação automática de logs serve como triagem e requer validação técnica.
</div>
<h3>Qualidade temporal dos logs operacionais</h3>
{table(["Origem","Linhas lidas","Dentro das 24h","Fora da janela","Timestamp desconhecido"], [
    (name, values["total"], values["included"], values["outside"], values["unknown"])
    for name, values in operational_log_stats.items()
])}
<ul>
<li>Janela solicitada: últimas {REPORT_PERIOD_HOURS} horas.</li>
<li>Amostras de métricas encontradas: {len(metrics)}.</li>
<li>Última amostra: {sample_end}.</li>
<li>Disponibilidade dos serviços: estados observados nas coletas, sem extrapolação entre amostras.</li>
<li>Logs operacionais: somente registros com timestamp identificado dentro das últimas {REPORT_PERIOD_HOURS} horas entram nas contagens, classificações e ocorrências.</li>
<li>Logs operacionais sem timestamp reconhecido são excluídos da análise temporal e contabilizados abaixo como timestamp desconhecido.</li>
<li>Eventos de segurança: continuam sendo contagens dos arquivos coletados, não necessariamente eventos únicos nem limitados às últimas {REPORT_PERIOD_HOURS} horas.</li>
<li>Os horários sem fuso explícito nos logs tradicionais são interpretados no fuso local do servidor.</li>
</ul>

{evidence_html}

<footer>
WAZUH — DAILY PLATFORM HEALTH REPORT<br>
Gerado localmente em {now.isoformat()}<br>
Fontes: dados locais de métricas, serviços e logs operacionais.
</footer>
</main>
<script>
(() => {{
  const input = document.getElementById("event-filter");
  const table = document.getElementById("event-table");
  if (!input || !table) return;
  const rows = Array.from(table.querySelectorAll("tbody tr"));
  input.addEventListener("input", () => {{
    const query = input.value.trim().toLocaleLowerCase("pt-BR");
    for (const row of rows) {{
      row.hidden = query !== "" &&
        !row.textContent.toLocaleLowerCase("pt-BR").includes(query);
    }}
  }});
}})();

(() => {{
  const openEvidence = (label) => {{
    const panel = Array.from(document.querySelectorAll("[data-evidence-section]"))
      .find(item => item.dataset.evidenceSection === label);
    if (!panel) return;
    panel.hidden = false;
    panel.open = true;
    panel.scrollIntoView({{behavior: "smooth", block: "start"}});
  }};
  document.addEventListener("click", event => {{
    const trigger = event.target.closest("[data-evidence-label]");
    if (trigger) openEvidence(trigger.dataset.evidenceLabel);
  }});
  document.addEventListener("input", event => {{
    const input = event.target.closest(".evidence-filter");
    if (!input) return;
    const panel = input.closest(".evidence-section");
    const query = input.value.trim().toLocaleLowerCase("pt-BR");
    for (const row of panel.querySelectorAll("tbody tr")) {{
      row.hidden = query !== "" &&
        !row.textContent.toLocaleLowerCase("pt-BR").includes(query);
    }}
  }});
  document.addEventListener("keydown", event => {{
    if ((event.key === "Enter" || event.key === " ") &&
        event.target.matches(".chart[role='button'], .evidence-row")) {{
      event.preventDefault();
      event.target.click();
    }}
  }});
}})();
</script>
</body>
</html>
"""


# ============================================================
# EXPORTAÇÃO JSON — WAZUH DAILY PLATFORM HEALTH REPORT
# ============================================================

import os
import tempfile

def atomic_write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = temporary_file.name
            temporary_file.write(content)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.chmod(temporary_path, 0o640)
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.unlink(temporary_path)

DASHBOARD_DATA = DATA / "dashboard"
DASHBOARD_DATA.mkdir(parents=True, exist_ok=True)

def json_number(row, key):
    """Converte valores numéricos sem inventar dados ausentes."""
    if not row or key not in row or row[key] in (None, ""):
        return None
    try:
        return float(row[key])
    except (ValueError, TypeError):
        return None

def json_metric(row):
    """Prepara uma amostra para serialização JSON."""
    if not row:
        return None

    fields = (
        "load_1", "load_5", "load_15",
        "uptime_seconds",
        "ram_total_kb", "ram_used_kb",
        "ram_available_kb", "ram_percent",
        "swap_total_kb", "swap_used_kb",
        "disk_total_bytes", "disk_used_bytes",
        "disk_free_bytes", "disk_percent",
        "inode_percent", "wazuh_queue_bytes",
        "indexer_data_bytes",
    )

    result = {
        "timestamp": row["_time"].isoformat(),
    }

    for field in fields:
        if field in row:
            result[field] = json_number(row, field)

    for field in (
        "manager_status",
        "indexer_status",
        "dashboard_status",
    ):
        if field in row:
            result[field] = row[field]

    return result

# Recomendações equivalentes às apresentadas no HTML.
recommendations = []

for name in service_issues:
    recommendations.append(
        f"Verificar o estado e os logs de: {name}."
    )

if ram is not None and ram >= MEMORY_WARNING_PERCENT:
    recommendations.append("Investigar consumo de memória elevado.")

if disk is not None and disk >= DISK_WARNING_PERCENT:
    recommendations.append("Investigar utilização de disco elevada.")

if queue is not None:
    recommendations.append(
        "Investigar o crescimento da fila Wazuh e sua evolução histórica."
    )

if notable:
    recommendations.append(
        "Revisar as ocorrências classificadas como erro ou aviso nos logs operacionais."
    )

if integrity_failures:
    recommendations.append(
        "Investigar falhas na validação de integridade dos manifestos."
    )

if len(metrics) < 10:
    recommendations.append(
        "Coletar mais amostras para fortalecer a análise de tendências e disponibilidade."
    )

if (
    not service_issues
    and (ram is None or ram < MEMORY_WARNING_PERCENT)
    and (disk is None or disk < DISK_WARNING_PERCENT)
    and not notable
    and not integrity_failures
):
    recommendations.append(
        "Nenhuma recomendação automática crítica identificada com os dados disponíveis. Manter monitoramento."
    )

# Estrutura principal do dashboard.
dashboard_payload = {
    "schema_version": "1.0",
    "report": {
        "title": "WAZUH - DAILY PLATFORM HEALTH REPORT",
        "generated_at": now.isoformat(),
        "window_hours": REPORT_PERIOD_HOURS,
        "latest_sample_age_seconds": latest_sample_age_seconds,
        "metric_freshness": metric_freshness,
        "period": {
            "requested_start": period_start.isoformat(),
            "requested_end": now.isoformat(),
            "sample_start": first["_time"].isoformat() if first else None,
            "sample_end": latest["_time"].isoformat() if latest else None,
        },
        "overall_status": overall,
    },
    "infrastructure": {
        "sample_count": len(metrics),
        "current": {
            "ram_percent": ram,
            "ram_status": ram_status,
            "disk_percent": disk,
            "disk_status": disk_status,
            "load_1": load,
            "wazuh_queue_bytes": queue,
            "indexer_data_bytes": indexer_data,
        },
        "history": [
            json_metric(row) for row in metrics
        ],
    },
    "services": {
        "current": services,
        "sample_history": {
            name: dict(counts)
            for name, counts in service_history.items()
        },
        "issues": service_issues,
    },
    "operational_logs": {
        "sources": {
            "Manager / API": {
                "records": len(manager_logs),
                "severity": dict(manager_counts),
                "collection": manager_log_stats,
            },
            "Indexer": {
                "records": len(indexer_logs),
                "severity": dict(indexer_counts),
                "collection": indexer_log_stats,
            },
            "Dashboard": {
                "records": len(dashboard_logs),
                "severity": dict(dashboard_counts),
                "collection": dashboard_log_stats,
            },
        },
        "http_status_codes": dict(http_flat),
        "http_5xx_total": sum(
            value for code, value in http_flat.items()
            if code.startswith("5")
        ),
        "notable_total": notable_total,
        "notable_events": [
            {
                "source": source,
                "filename": filename,
                "category": category,
                "message": shorten(line),
            }
            for source, filename, category, line in notable
        ],
    },
    "security_events": {
        "ssh_records": len(ssh_lines),
        "ssh_accepted": ssh_accepted,
        "ssh_failed": ssh_failed,
        "sudo_records": len(sudo_lines),
        "audit_records": sum(
            1 for name, _ in security_logs
            if name.startswith("audit-")
        ),
        "counting_note": (
            "Contagens baseadas nas linhas dos arquivos disponíveis; "
            "não representam necessariamente eventos únicos nem "
            f"somente eventos das últimas {REPORT_PERIOD_HOURS} horas."
        ),
    },
    "integrity": {
        "manifest_count": len(integrity_results),
        "valid_count": sum(1 for _, valid, _ in integrity_results if valid),
        "failure_count": len(integrity_failures),
        "failures": integrity_failures,
        "manifests": [
            {
                "filename": name,
                "valid": valid,
                "detail": detail,
            }
            for name, valid, detail in integrity_results
        ],
    },
    "recommendations": recommendations,
    "data_quality": {
        "operational_log_collection": operational_log_stats,
        "metrics_samples": len(metrics),
        "service_history_note": (
            "Contagens de amostras por estado; não representam "
            "percentual de disponibilidade ou uptime garantido."
        ),
        "operational_logs_note": (
            "Somente registros com timestamp identificado dentro "
            f"das últimas {REPORT_PERIOD_HOURS} horas entram na análise operacional."
        ),
        "security_events_note": (
            "Contagens baseadas nos arquivos disponíveis, sem garantia "
            f"de unicidade ou limitação às últimas {REPORT_PERIOD_HOURS} horas."
        ),
        "integrity_note": (
            "SHA-256 confirma correspondência com o manifesto disponível, "
            "mas não protege contra alteração simultânea do arquivo "
            "e do próprio manifesto."
        ),
    },
}

# Gravação atômica: o dashboard nunca deve ler um JSON parcialmente escrito.
json_file = DASHBOARD_DATA / "dashboard-data.json"
atomic_write_text(
    json_file,
    json.dumps(dashboard_payload, ensure_ascii=False, separators=(",", ":")) + "\n",
)

print(f"JSON do dashboard: {json_file}")

date_name = today.isoformat()
daily_file = DAILY / f"report-{date_name}.html"
current_file = REPORTS / "report-current.html"
previous_file = REPORTS / "report-previous.html"

# Preserva o relatório atual anterior antes de substituí-lo.
if current_file.exists():
    old = safe_read(current_file)
    if old:
        atomic_write_text(previous_file, old)

atomic_write_text(daily_file, html_report)
atomic_write_text(current_file, html_report)

# Geração do painel público a partir de allowlist de métricas agregadas.
public_generator = BASE / "scripts" / "generate-public-report.py"
public_result = subprocess.run(
    ["/usr/bin/python3", str(public_generator)],
    capture_output=True,
    text=True,
    timeout=60,
)
if public_result.returncode != 0:
    raise RuntimeError("Falha ao gerar relatório público sanitizado.")
print(public_result.stdout.strip())

# Retenção de 50 dias para relatórios diários
cutoff = now.timestamp() - (DAILY_REPORT_RETENTION_DAYS * 86400)
for file in DAILY.glob("report-*.html"):
    try:
        if file.stat().st_mtime < cutoff:
            file.unlink()
    except OSError:
        pass

print("Relatório gerado com sucesso.")
print(f"Relatório do dia: {daily_file}")
print(f"Relatório atual: {current_file}")
print(f"Relatório anterior: {previous_file if previous_file.exists() else 'Ainda não existe'}")
print(f"Amostras de métricas: {len(metrics)}")
print(f"Ocorrências classificadas: {notable_total}; exibidas: {len(notable)}")
