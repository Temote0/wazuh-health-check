# Wazuh Daily Platform Health Report

> Relatório diário da saúde operacional do servidor Wazuh: serviços, recursos, logs, eventos locais, qualidade dos dados e integridade das evidências.

**Projeto de portfólio Blue Team / Security Engineering** · referência validada: Amazon Linux 2023 + Wazuh 4.14.9.

[Demo pública estática](https://temote0.github.io/wazuh-health-check-demo/) · [Como replicar](docs/REPLICATE.md) · [Arquitetura](docs/ARCHITECTURE.md) · [Segurança](docs/SECURITY.md)

## O projeto

O Wazuh Health Check automatiza uma revisão do host que hospeda Wazuh. Coletores reúnem dados de infraestrutura, estado dos componentes, logs operacionais, API local do Indexer e eventos locais de SSH, sudo e auditd. Um gerador diário consolida achados e qualidade dos dados em HTML privado e JSON estruturado. Um gerador separado produz um snapshot agregado para portfólio.

O escopo é a plataforma e o host. Não é um SOC completo nem um mecanismo genérico de detecção para todos os agentes.

## Objetivos e benefícios

- Detectar cedo pressão de RAM, disco, swap e carga.
- Verificar se Manager, Indexer, Dashboard e coletores estão operando.
- Encontrar erros e avisos nos logs e respostas HTTP.
- Acompanhar eventos de autenticação e auditoria do próprio servidor.
- Sinalizar dados antigos, coletas parciais e falhas de integridade.
- Manter relatório atual/anterior, histórico diário e recomendações automáticas.
- Demonstrar o ciclo Blue Team: coleta, análise, integridade, privacidade, automação e comunicação.

## Arquitetura

```mermaid
flowchart TD
 T[systemd timers] --> C[Health Check e coletores]
 C --> M[Métricas CSV]
 C --> O[Logs operacionais]
 C --> S[SSH sudo auditd]
 M --> G[Gerador diário]
 O --> G
 S --> G
 G --> P[HTML privado + JSON]
 P --> A[Gerador público agregado]
 A --> D[Demo estática opcional]
```

- Métricas e coletores: a cada cinco minutos.
- Health Check: após boot e a cada cinco minutos.
- Relatório diário: 06:00 no fuso do host.

## Componentes

| Área | Conteúdo |
|---|---|
| Health Check | Serviços, RAM, disco, swap, API local e erros do journal |
| Infraestrutura | Load, uptime, RAM, disco/inodes, swap e volumes agregados |
| Logs | Manager/journald, OSSEC, API, Indexer/GC e Dashboard |
| Segurança local | SSH, sudo e auditd, com cursores incrementais |
| Integridade | Manifestos SHA-256 de evidências de segurança |
| Qualidade | Frescor de métricas, falhas de coleta, lacunas e limitações |
| Relatórios | HTML privado, JSON estruturado e demo pública separada |

## Estrutura

```text
config/monitor.conf.example  exemplo sem credenciais
health-check.sh              estado atual dos serviços/recursos/API/journal
scripts/                     coletores e geradores
systemd/                     unidades service/timer
scripts/preflight.sh         verificação de dependências e estado
docs/                        replicação, arquitetura e segurança
data/ logs/ reports/         runtime privado; não versionar
```

## Instalação

O Wazuh Health Check é instalado **em um servidor Linux que já tenha o Wazuh**. Ele não instala o Manager, Indexer ou Dashboard. A instalação padrão prepara os scripts e diretórios, mas deixa a coleta automática desativada até você revisar a configuração.

O primeiro passo é baixar o repositório e conferir a prévia:

```bash
git clone https://github.com/Temote0/wazuh-health-check.git
cd wazuh-health-check
sudo bash install.sh --dry-run
```

Se a prévia estiver correta, instale, revise os dados do seu host e rode a verificação de prontidão:

```bash
sudo bash install.sh
sudo nano /opt/wazuh-monitor/config/monitor.conf
sudo bash /opt/wazuh-monitor/scripts/preflight.sh
```

A configuração existente é preservada e scripts substituídos recebem backup. O instalador não habilita timers nessa etapa. Depois de revisar os avisos e confirmar que os caminhos e serviços estão corretos, você pode ativar a coleta automática:

```bash
sudo bash install.sh --enable-timers
```

Esse comando habilita os timers do projeto; não reinicia os serviços Wazuh. Para entender cada etapa, os resultados esperados e como resolver problemas comuns, siga o [tutorial de instalação e replicação](docs/REPLICATE.md).

## Configuração e retenção

| Configuração | Padrão |
|---|---:|
| Métricas | 300 segundos; 7 dias |
| Logs operacionais | 7 dias |
| Relatórios diários | 50 dias |
| Eventos de segurança | 90 dias |
| Aviso/crítico de RAM e disco | 80% / 90% |

Revise caminhos, nomes de serviços, endpoint do Indexer e retenções no host. Os scripts atuais usam `/opt/wazuh-monitor` como raiz padrão.

## Saídas

- `reports/health-current.log` e `health-previous.log`.
- `reports/report-current.html`, `report-previous.html` e `daily/`.
- `data/dashboard/dashboard-data.json`.
- CSVs em `data/metrics/`, logs em `data/operational-logs/` e eventos em `data/security-events/`.
- `reports/report-public-demo.html` é estático e deve ser revisado antes de publicação.

**Nunca faça commit dos dados de runtime.** `.gitignore` bloqueia as pastas privadas e a configuração ativa.

## Segurança e interpretação

- Os serviços locais usam root para ler journald, logs Wazuh e auditd; não criam contas nem alteram SSH/firewall.
- HTTP 401 é resposta de autenticação e não prova isolada de indisponibilidade.
- Contagens SSH/sudo/auditd podem ser linhas, não eventos únicos, e podem abranger períodos diferentes.
- SHA-256 valida a correspondência com o manifesto disponível, não protege contra mudança simultânea do arquivo e manifesto.
- A consulta local do Indexer usa `curl -k`: confirma resposta HTTP, mas não valida a cadeia TLS.
- O demo não tem dados em tempo real.

Veja [`docs/SECURITY.md`](docs/SECURITY.md).

## Verificação operacional

Depois de instalar, use `scripts/preflight.sh` uma vez para checar dependências, arquivos e estado dos serviços. Só investigue novamente se houver falha ou diferença de distribuição.

## Expansão

Possíveis extensões: limiares configuráveis por serviço, autenticação TLS validada, tendência entre dias, adaptação por distribuição, visualizações históricas e integração opcional de alertas de vulnerabilidade. Preserve sempre a separação entre dados reais privados e demo sanitizada.

## Limites conhecidos

- Testado na referência Amazon Linux 2023 / Wazuh 4.14.9; outras distribuições podem usar outros caminhos.
- Não mede estado físico do chassis, SMART/RAID do hipervisor ou host VMware.
- Não é scanner de vulnerabilidades, auditor de firewall, captura de tráfego, EDR ou prova de ausência de invasão.
- Não há licença de reutilização definida neste pacote; não presuma autorização de redistribuição até uma licença ser escolhida.

## Demonstração

A [demo pública](https://temote0.github.io/wazuh-health-check-demo/) fica em repositório separado, não consulta o servidor e recebe atualizações somente quando um snapshot revisado é publicado. Os registros que aparecem ao clicar nos indicadores são exemplos fictícios para demonstrar a interação; não são logs do snapshot nem evidência de um incidente real.

Ao instalar este projeto em um servidor Wazuh, esses exemplos não são copiados para a instalação. Os coletores instalados consultam as fontes locais configuradas (métricas, journald, logs do Wazuh e fontes de auditoria habilitadas) e gravam os dados no diretório privado do projeto. O gerador usa esses arquivos para montar o relatório privado com evidências reais daquele servidor. Mantenha esse relatório privado e publique somente uma demonstração sintética revisada.


