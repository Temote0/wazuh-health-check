#!/usr/bin/env python3
"""Build a public Wazuh Health Check snapshot from aggregate dashboard data only."""

import html
import json
import math
import os
import re
import tempfile
from pathlib import Path

BASE = Path("/opt/wazuh-monitor")
REPORTS = BASE / "reports"
DATA_FILE = BASE / "data" / "dashboard" / "dashboard-data.json"
OUTPUT = REPORTS / "report-public-demo.html"

def integer(value):
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0

def number(value, default=0.0):
    try:
        result = float(value)
        return result if math.isfinite(result) and abs(result) < 1_000_000_000 else default
    except (TypeError, ValueError, OverflowError):
        return default

def safe_status(value):
    return value if value in {"Normal", "Atenção", "Crítico", "Dados insuficientes"} else "Dados insuficientes"

def sparkline(values, label, unit, color):
    values = [number(value) for value in values if value is not None]
    if not values:
        return '<p class="muted">Sem amostras disponíveis.</p>'
    left, right, top, bottom = 36, 644, 24, 145
    low, high = min(values), max(values)
    if high <= low:
        high = low + 1
    points = []
    for index, value in enumerate(values):
        x = left + (right-left) * index / max(1, len(values)-1)
        y = bottom - (value-low) * (bottom-top) / (high-low)
        points.append(f"{x:.1f},{y:.1f}")
    return (
        f'<svg viewBox="0 0 680 190" role="img" aria-label="{html.escape(label, quote=True)}">'
        f'<line x1="{left}" y1="{bottom}" x2="{right}" y2="{bottom}" class="axis"/>'
        f'<polyline points="{" ".join(points)}" fill="none" stroke="{color}" stroke-width="3" '
        'stroke-linejoin="round" stroke-linecap="round"/>'
        f'<text x="{left}" y="174">{low:.1f}{html.escape(unit)}</text>'
        f'<text x="{right}" y="174" text-anchor="end">{values[-1]:.1f}{html.escape(unit)}</text>'
        '</svg>'
    )

payload = json.loads(DATA_FILE.read_text(encoding="utf-8"))
report = payload.get("report", {})
infra = payload.get("infrastructure", {})
current = infra.get("current", {})
services = payload.get("services", {})
service_current = services.get("current", {})
service_history = services.get("sample_history", {})
operational = payload.get("operational_logs", {})
sources = operational.get("sources", {})
security = payload.get("security_events", {})
integrity = payload.get("integrity", {})
history = infra.get("history", [])

status = safe_status(report.get("overall_status"))
status_class = {"Normal": "good", "Atenção": "warn", "Crítico": "bad"}.get(status, "neutral")
sample_count = integer(infra.get("sample_count"))
window_hours = max(1, min(168, integer(report.get("window_hours", 24))))
generated = str(report.get("generated_at", ""))[:10]
try:
    day, month, year = generated[8:10], generated[5:7], generated[:4]
    generated_day = f"{day}/{month}/{year}"
except (IndexError, ValueError):
    generated_day = "data não validada"

ram = number(current.get("ram_percent"))
disk = number(current.get("disk_percent"))
load = number(current.get("load_1"))
ram_class = "bad" if ram >= 90 else "warn" if ram >= 80 else "good"
disk_class = "bad" if disk >= 90 else "warn" if disk >= 80 else "good"

def human_bytes(value):
    try:
        value = float(value)
        if not math.isfinite(value) or value < 0 or value > 1_000_000_000_000_000_000:
            return "Não disponível"
    except (TypeError, ValueError, OverflowError):
        return "Não disponível"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB", "EB"):
        if value < 1024 or unit == "EB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return "Não disponível"

queue_size = "Não publicado neste snapshot"
indexer_size = human_bytes(current.get("indexer_data_bytes"))
ram_series = [row.get("ram_percent") for row in history if isinstance(row, dict)]
disk_series = [row.get("disk_percent") for row in history if isinstance(row, dict)]
load_series = [row.get("load_1") for row in history if isinstance(row, dict)]

service_rows = []
for label in ("Wazuh Manager", "Wazuh Indexer", "Wazuh Dashboard"):
    raw = str(service_current.get(label, "unknown"))
    state = raw if raw in {"active", "inactive", "failed"} else "unknown"
    active = integer(service_history.get(label, {}).get("active", 0))
    cls = "good" if state == "active" else "bad" if state == "failed" else "warn" if state == "inactive" else "neutral"
    service_rows.append(
        f"<tr><td>{label}</td><td><span class='status {cls}'>{state}</span></td>"
        f"<td>{active}</td></tr>"
    )

ops_rows = []
for label in ("Manager / API", "Indexer", "Dashboard"):
    item = sources.get(label, {})
    severity = item.get("severity", {}) if isinstance(item, dict) else {}
    ops_rows.append(
        f"<tr><td>{label}</td><td>{integer(item.get('records', 0))}</td>"
        f"<td>{integer(severity.get('Erro', 0))}</td><td>{integer(severity.get('Aviso', 0))}</td></tr>"
    )

http_rows = []
for code, count in sorted(operational.get("http_status_codes", {}).items()):
    if re.fullmatch(r"[1-5][0-9]{2}", str(code)):
        http_rows.append(f"<tr><td>HTTP {html.escape(str(code))}</td><td>{integer(count)}</td></tr>")
if not http_rows:
    http_rows.append('<tr><td colspan="2">Sem códigos disponíveis</td></tr>')

security_counts = {
    "SSH records": integer(security.get("ssh_records")),
    "SSH accepted": integer(security.get("ssh_accepted")),
    "SSH failed": integer(security.get("ssh_failed")),
    "sudo records": integer(security.get("sudo_records")),
    "auditd records": integer(security.get("audit_records")),
}
manifest_count = integer(integrity.get("manifest_count"))
manifest_valid = integer(integrity.get("valid_count"))
integrity_failures = integer(integrity.get("failure_count"))
notable_total = integer(operational.get("notable_total"))
http_5xx = integer(operational.get("http_5xx_total"))

page = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Snapshot público agregado do Wazuh Health Check, sem logs brutos ou identificadores pessoais.">
<title>WAZUH Health Check — Painel público</title>
<style>
:root {{ color-scheme: dark; --bg:#0b1120; --panel:#151f32; --line:#26364d; --text:#e8eef7; --muted:#9eacc0; --accent:#55a6f6; --green:#35c58a; --yellow:#f2bd4b; --red:#f16b72; }}
* {{ box-sizing:border-box }}
body {{ margin:0;background:var(--bg);color:var(--text);font:15px/1.55 Arial,sans-serif }}
main {{ max-width:1120px;margin:auto;padding:24px 18px 56px }}
header,.card,.panel,.chart {{ background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px }}
header {{ border-left:5px solid var(--accent) }}
h1 {{ margin:0 0 8px;font-size:26px }} h2 {{ margin:30px 0 12px;font-size:20px }} h3 {{ margin:0 0 8px;font-size:15px }}
.muted {{ color:var(--muted);font-size:13px }}
.grid {{ display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px;margin:14px 0 }}
.two {{ display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px }}
.value {{ font-size:25px;font-weight:700;margin:8px 0 }}
.status {{ display:inline-block;border-radius:20px;padding:4px 10px;font-weight:700;background:#26364d }}
.good {{ color:var(--green) }} .warn {{ color:var(--yellow) }} .bad {{ color:var(--red) }} .neutral {{ color:var(--muted) }}
table {{ width:100%;border-collapse:collapse;font-size:13px }} th,td {{ text-align:left;padding:9px;border-bottom:1px solid var(--line);vertical-align:top }} th {{ color:var(--muted) }}
.table-wrap {{ overflow-x:auto;border:1px solid var(--line);border-radius:12px;background:var(--panel) }}
nav,.filters {{ display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 }}
nav a,.filters button {{ color:var(--accent);background:transparent;text-decoration:none;border:1px solid var(--line);border-radius:18px;padding:6px 11px;cursor:pointer }}
.filters button[aria-pressed="true"] {{ background:#26364d;color:var(--text) }}
.filters input {{ min-width:min(100%,250px);padding:8px 11px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--text) }}
.chart svg {{ width:100%;height:auto;margin-top:8px }} .chart text {{ fill:var(--muted);font-size:11px }}
.notice {{ border-left:4px solid var(--yellow);padding:12px 14px;margin:12px 0;background:#242536;border-radius:7px }}
.data-block[hidden],.card[hidden] {{ display:none }} footer {{ margin-top:30px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:12px }}
@media(max-width:600px) {{ main {{ padding:12px }} h1 {{ font-size:22px }} h2 {{ font-size:18px }} }}
</style>
</head>
<body><main>
<header>
<div class="muted">PORTFÓLIO • SNAPSHOT PÚBLICO COM DADOS AGREGADOS</div>
<h1>WAZUH — DAILY PLATFORM HEALTH REPORT</h1>
<p>Referência: {generated_day} • Métricas e logs operacionais: últimas {window_hours} horas</p>
<p>Estado consolidado: <span class="status {status_class}">{html.escape(status)}</span></p>
<p>Métricas e contagens agregadas. Sem linhas de log, IPs, usuários, hostname ou caminhos internos.</p>
</header>
<nav aria-label="Navegação do painel">
<a href="#summary">Resumo</a><a href="#services">Serviços</a><a href="#infra">Infraestrutura</a>
<a href="#operations">Operação/API</a><a href="#security">Segurança</a><a href="#integrity">Integridade</a><a href="#coverage">Cobertura</a>
</nav>
<div class="filters" aria-label="Filtros">
<button type="button" data-filter="all" aria-pressed="true">Tudo</button>
<button type="button" data-filter="infra" aria-pressed="false">Infraestrutura</button>
<button type="button" data-filter="operations" aria-pressed="false">Operação</button>
<button type="button" data-filter="security" aria-pressed="false">Segurança</button>
<button type="button" data-filter="integrity" aria-pressed="false">Integridade</button>
<input id="panel-search" type="search" aria-label="Filtrar cartões" placeholder="Filtrar indicadores">
<button type="button" id="clear-search">Limpar busca</button>
</div>

<section class="data-block" data-category="infra" id="summary">
<h2>Resumo e serviços</h2>
<div class="grid">
<article class="card" data-search="amostras métricas"><div class="muted">Amostras de métricas</div><div class="value">{sample_count}</div><div class="muted">janela de {window_hours} horas</div></article>
<article class="card" data-search="ram memória atenção"><div class="muted">RAM indisponível</div><div class="value">{ram:.1f}%</div><span class="status {ram_class}">limite aviso 80%</span></article>
<article class="card" data-search="disco armazenamento"><div class="muted">Disco utilizado</div><div class="value">{disk:.1f}%</div><span class="status {disk_class}">limite aviso 80%</span></article>
<article class="card" data-search="load cpu"><div class="muted">Load average (1 min)</div><div class="value">{load:.2f}</div><div class="muted">não é percentual de CPU</div></article>
<article class="card" data-search="fila wazuh"><div class="muted">Fila Wazuh observada</div><div class="value">{html.escape(queue_size)}</div><div class="muted">volume agregado, sem caminho</div></article>
<article class="card" data-search="indexer armazenamento"><div class="muted">Dados do Indexer</div><div class="value">{html.escape(indexer_size)}</div><div class="muted">tamanho agregado</div></article>
</div>
<div class="table-wrap"><table><thead><tr><th>Componente</th><th>Último estado amostrado</th><th>Amostras ativas</th></tr></thead><tbody>{"".join(service_rows)}</tbody></table></div>
<p class="muted">Amostras ativas não garantem uptime; representam apenas os estados observados.</p>
</section>

<section class="data-block" data-category="infra" id="infra">
<h2>Evolução dos recursos</h2>
<div class="two">
<article class="chart"><h3>RAM</h3>{sparkline(ram_series, "Série de RAM", "%", "#f2bd4b")}<p class="muted">{sample_count} amostras; sem horários ou identificadores de host.</p></article>
<article class="chart"><h3>Disco</h3>{sparkline(disk_series, "Série de disco", "%", "#55a6f6")}<p class="muted">Limites: aviso 80%, crítico 90%.</p></article>
<article class="chart"><h3>Load average</h3>{sparkline(load_series, "Série de load average", "", "#35c58a")}<p class="muted">Carga do sistema, não uso percentual de CPU.</p></article>
</div>
<div class="notice">A RAM está em atenção conforme o limite configurado. A métrica de fila Wazuh não foi incluída neste snapshot público; o produto não define limite de alerta para ela.</div>
</section>

<section class="data-block" data-category="operations" id="operations">
<h2>Operação e API</h2>
<div class="grid">
<article class="card" data-search="ocorrências logs"><div class="muted">Ocorrências operacionais classificadas</div><div class="value">{notable_total}</div><div class="muted">contagem do processamento atual</div></article>
<article class="card" data-search="http 5xx API erro"><div class="muted">Respostas HTTP 5xx</div><div class="value">{http_5xx}</div><div class="muted">na janela analisada</div></article>
</div>
<div class="table-wrap"><table><thead><tr><th>Fonte</th><th>Registros</th><th>Erro</th><th>Aviso</th></tr></thead><tbody>{"".join(ops_rows)}</tbody></table></div>
<h3>Respostas HTTP observadas</h3>
<div class="table-wrap"><table><thead><tr><th>Resposta</th><th>Contagem</th></tr></thead><tbody>{"".join(http_rows)}</tbody></table></div>
<p class="muted">HTTP 401 é resposta de autenticação recusada; isoladamente não indica indisponibilidade do Indexer.</p>
</section>

<section class="data-block" data-category="security" id="security">
<h2>Segurança do host</h2>
<p>Fontes coletadas: autenticação SSH, sudo e auditd. Contagens de linhas presentes nos arquivos disponíveis; podem cobrir períodos diferentes, não são eventos únicos e não comprovam ataque ou comprometimento.</p>
<div class="grid">
<article class="card" data-search="ssh autenticação aceitos"><div class="muted">Registros SSH disponíveis</div><div class="value">{security_counts["SSH records"]}</div><div class="muted">aceitos: {security_counts["SSH accepted"]}</div></article>
<article class="card" data-search="ssh falha tentativa acesso"><div class="muted">Falhas de autenticação SSH</div><div class="value">{security_counts["SSH failed"]}</div><div class="muted">falha não confirma atividade maliciosa</div></article>
<article class="card" data-search="sudo privilégio"><div class="muted">Registros sudo disponíveis</div><div class="value">{security_counts["sudo records"]}</div><div class="muted">registros, não usuários únicos</div></article>
<article class="card" data-search="auditd auditoria"><div class="muted">Registros auditd disponíveis</div><div class="value">{security_counts["auditd records"]}</div><div class="muted">um evento pode gerar várias linhas</div></article>
</div>
<div class="notice">O painel não publica IPs, usuários, hostname ou mensagens brutas. Falhas SSH podem ser erro de autenticação ou automação; confirmar ataque exige correlação e contexto.</div>
</section>

<section class="data-block" data-category="integrity" id="integrity">
<h2>Integridade das evidências</h2>
<div class="grid">
<article class="card" data-search="manifestos sha256"><div class="muted">Manifestos verificados</div><div class="value">{manifest_count}</div></article>
<article class="card" data-search="integridade válidos"><div class="muted">Válidos</div><div class="value">{manifest_valid}</div></article>
<article class="card" data-search="falhas integridade"><div class="muted">Falhas reportadas</div><div class="value">{integrity_failures}</div></article>
</div>
<p class="muted">SHA-256 confirma correspondência com o manifesto disponível; não protege contra alteração simultânea do arquivo e do manifesto.</p>
</section>

<section class="data-block" data-category="security" id="coverage">
<h2>Cobertura e limites</h2>
<div class="two">
<article class="panel"><h3>Monitorado</h3><p>Serviços Wazuh, recursos, logs operacionais/API, SSH, sudo, auditd, manifestos e qualidade/frescor de métricas.</p></article>
<article class="panel"><h3>Não medido nesta VM</h3><p>Estado físico de chassis, discos, RAID, fontes e host VMware. Não há telemetria SMART/RAID do hipervisor.</p></article>
<article class="panel"><h3>Limite de detecção</h3><p>Este produto monitora operação e eventos coletados do próprio servidor. Não é scanner de vulnerabilidades, captura de tráfego, auditoria de firewall nem prova de ausência de invasão.</p></article>
<article class="panel"><h3>Qualidade dos dados</h3><p>Logs operacionais são filtrados pela janela. Contagens SSH, sudo e auditd usam os arquivos disponíveis e não garantem janela uniforme ou unicidade.</p></article>
</div>
</section>
<footer>
<p>Snapshot agregado de {generated_day}; atualização ocorre na próxima geração do relatório. Não recebe telemetria em tempo real.</p>
<p>O artefato público contém métricas e contagens, sem eventos brutos ou dados pessoais.</p>
</footer>
</main>
<script>
(() => {{
 const buttons=Array.from(document.querySelectorAll("[data-filter]"));
 const blocks=Array.from(document.querySelectorAll(".data-block"));
 const input=document.getElementById("panel-search");
 const clear=document.getElementById("clear-search");
 let selected="all";
 function apply() {{
  const q=input.value.trim().toLowerCase();
  for(const block of blocks) {{
   block.hidden=selected!=="all"&&block.dataset.category!==selected;
   for(const card of block.querySelectorAll(".card")) {{
    card.hidden=Boolean(q)&&!(card.dataset.search||card.textContent).toLowerCase().includes(q);
   }}
  }}
 }}
 for(const button of buttons) button.addEventListener("click",() => {{
  selected=button.dataset.filter;
  for(const item of buttons) item.setAttribute("aria-pressed",item===button?"true":"false");
  apply();
 }});
 input.addEventListener("input",apply);
 clear.addEventListener("click",() => {{ input.value="";apply();input.focus(); }});
}})();
</script>
</body>
</html>
"""

for forbidden in (
    "/opt/wazuh-monitor",
    "server.example.invalid",
    "automation.example.invalid",
    "administrator.example.invalid",
    "operator.example.invalid",
    "person.example.invalid",
):
    if forbidden in page.lower():
        raise RuntimeError("Relatório público contém identificador bloqueado.")
if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", page):
    raise RuntimeError("Relatório público contém um endereço IPv4.")
if any(secret in page.lower() for secret in ("password=", "token=", "authorization:", "api_key=")):
    raise RuntimeError("Relatório público contém um campo de credencial.")

REPORTS.mkdir(parents=True, exist_ok=True)
with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=REPORTS, prefix=".public-report-", delete=False) as tmp:
    tmp.write(page)
    tmp.flush()
    os.fsync(tmp.fileno())
    temp_path = Path(tmp.name)
os.chmod(temp_path, 0o640)
os.replace(temp_path, OUTPUT)
print(f"Relatório público agregado e sanitizado: {OUTPUT}")
print(f"Snapshot: {generated_day}; amostras: {sample_count}; contagens de segurança agregadas.")
