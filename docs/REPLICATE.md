# Replicar em outro servidor Wazuh

Referência: Amazon Linux 2023 e Wazuh 4.14.9. Em outra distribuição, confirme os nomes de serviços, caminhos de logs e ferramentas antes de habilitar os timers.

## Pré-requisitos

- Linux com systemd e Bash; Manager, Indexer e Dashboard no host.
- Python 3, `journalctl`, `flock`, `curl`, `awk`, `df`, `free`, `du`, `find` e `sha256sum`.
- Acesso administrativo local para instalar os scripts.

## Um caminho curto

```bash
git clone https://github.com/Temote0/wazuh-health-check.git
cd wazuh-health-check
sudo bash install.sh --dry-run
sudo bash install.sh
```

A instalação copia scripts para `/opt/wazuh-monitor`, cria diretórios privados e instala `config/monitor.conf` apenas se ainda não existir. Configuração existente é preservada. Scripts substituídos recebem backup em `backups/install/`.

Edite a configuração no servidor:

```bash
sudo nano /opt/wazuh-monitor/config/monitor.conf
sudo bash /opt/wazuh-monitor/scripts/preflight.sh
```

Confirme serviços, diretórios Wazuh, URL local do Indexer, limites e retenções. A pré-verificação é read-only.

## Agendamento

Para instalar os arquivos systemd sem habilitar os timers:

```bash
sudo bash install.sh --install-units
```

Para instalar e ativar os quatro timers:

```bash
sudo bash install.sh --enable-timers
systemctl list-timers 'wazuh-*'
```

Os timers chamam serviços oneshot locais. Essa opção habilita e inicia os timers do projeto; não reinicia serviços Wazuh.

## Validar uma vez

```bash
sudo /opt/wazuh-monitor/health-check.sh
sudo /usr/bin/python3 /opt/wazuh-monitor/scripts/generate-daily-report.py
```

Confira os relatórios atuais. Coletores podem ser disparados pelos respectivos serviços systemd após revisar a configuração. Evite rodá-los sobre dados de produção durante um teste de sintaxe.

## Ajustar outra distribuição

1. Confirme nomes de serviços e localização de logs.
2. Ajuste `monitor.conf` para os caminhos locais.
3. Mantenha `/opt/wazuh-monitor` como raiz, pois os scripts atuais usam esse caminho.
4. Verifique permissões root e acesso a journald/auditd.
5. Use a pré-verificação uma vez; investigue novamente apenas se ela falhar ou o layout do host diferir.
## Exemplos públicos e dados reais da instalação

A página de portfólio pode abrir registros fictícios ao clicar nos indicadores. Esses exemplos servem apenas para demonstrar a interface: não são coletados, não compõem os totais publicados e não são instalados no servidor.

Na instalação real, `install.sh` copia os coletores e o gerador para `/opt/wazuh-monitor`; ele não instala o HTML público nem suas fixtures de demonstração. Depois de revisar `config/monitor.conf`, os coletores usam as fontes locais configuradas, como métricas do host, journald, logs dos componentes Wazuh e fontes de auditoria habilitadas. Eles gravam as evidências localmente em `data/` e `logs/`. O gerador `scripts/generate-daily-report.py` lê os dados locais e produz o relatório privado, incluindo as evidências disponíveis para análise.

Para atualizar a análise em um host, execute os coletores previstos ou deixe os timers instalados e habilitados conforme a configuração; em seguida execute o gerador, ou aguarde o timer diário. Consulte `systemctl list-timers 'wazuh-*'` para ver os horários configurados. O relatório privado reflete os dados coletados até a execução mais recente; ele não se atualiza em tempo real. Não publique `report-current.html`, logs brutos, configurações ou dados coletados do servidor. Para o portfólio, publique apenas o HTML sintético revisado.
