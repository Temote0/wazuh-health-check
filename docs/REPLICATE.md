# Instalar o Wazuh Health Check em outro servidor

Este guia explica como instalar o **Wazuh Health Check** em um servidor Linux que já hospeda o Wazuh. Ele foi escrito para você poder acompanhar cada etapa mesmo que ainda não tenha familiaridade com os comandos Linux.

> **O que será instalado:** scripts de verificação e coleta, configuração inicial e, se você escolher, unidades de agendamento do systemd.  
> **O que não será instalado:** Wazuh Manager, Indexer ou Dashboard. Esses componentes precisam existir antes. O instalador também não instala pacotes do sistema, não cria usuários e não altera SSH ou firewall.

A referência testada é **Amazon Linux 2023 com Wazuh 4.14.9**. Outras distribuições podem exigir ajustes nos caminhos de logs, nomes dos serviços ou dependências.

## Antes de começar

Faça a instalação no próprio servidor que você quer acompanhar. Você precisará:

- De um servidor Linux com systemd e com Manager, Indexer e Dashboard instalados.
- De uma conta que possa usar `sudo`.
- Dos programas `git`, `bash`, `python3`, `systemctl`, `journalctl`, `curl`, `awk`, `df`, `free`, `flock` e `sha256sum`.
- De acesso de leitura aos logs e às informações do Wazuh. Os serviços locais do projeto são instalados como root para consultar essas fontes.

Se algum programa estiver faltando, pare e instale o pacote correspondente conforme a documentação da sua distribuição. O instalador do projeto não instala dependências automaticamente.

## 1. Baixar o projeto

Abra um terminal no servidor e clone o repositório:

```bash
git clone https://github.com/Temote0/wazuh-health-check.git
cd wazuh-health-check
```

O primeiro comando baixa uma cópia do projeto. O segundo entra na pasta baixada; os comandos seguintes devem ser executados dentro dela.

Confira as opções do instalador:

```bash
bash install.sh --help
```

## 2. Fazer uma prévia das mudanças

Antes de instalar, peça ao instalador para mostrar o que faria:

```bash
sudo bash install.sh --dry-run
```

Essa prévia não instala os scripts. Ela informa a pasta de destino e se unidades ou timers seriam alterados. Na instalação comum, o destino é `/opt/wazuh-monitor`; unidades do systemd e timers ficam sem alteração.

Se a prévia indicar algo inesperado, não continue até entender a diferença.

## 3. Instalar os arquivos do projeto

Quando a prévia estiver correta, execute:

```bash
sudo bash install.sh
```

O instalador cria as pastas privadas e coloca os scripts em `/opt/wazuh-monitor`. Na primeira instalação, copia `config/monitor.conf.example` como configuração inicial. Se `config/monitor.conf` já existir, preserva o arquivo existente.

Quando um script do projeto já existe e será substituído, o instalador faz uma cópia de segurança em `/opt/wazuh-monitor/backups/install/`, dentro de uma pasta identificada pela data e hora. Essa cópia permite consultar a versão anterior.

A instalação padrão **não instala nem ativa timers do systemd** e não reinicia os serviços do Wazuh.

## 4. Revisar a configuração do seu servidor

O arquivo de configuração informa ao projeto onde ficam os componentes e dados do host, quais limites usar e por quanto tempo guardar resultados. Abra-o para revisão:

```bash
sudo nano /opt/wazuh-monitor/config/monitor.conf
```

Na primeira execução, os valores vêm do exemplo incluído no repositório. Confira principalmente:

- Os nomes dos serviços Manager, Indexer e Dashboard.
- O endereço local do Indexer.
- Os diretórios do Wazuh e do Indexer.
- Os limites de aviso e crítico para RAM e disco.
- Os períodos de retenção dos dados.

Não copie caminhos de outro servidor sem conferir se eles existem no seu. Para salvar no nano, use **Ctrl+O**, Enter; para sair, use **Ctrl+X**. Se estiver em dúvida sobre um valor, mantenha os serviços agendados desativados e consulte a documentação da sua distribuição/Wazuh.

## 5. Verificar se o host está pronto

Execute a pré-verificação:

```bash
sudo bash /opt/wazuh-monitor/scripts/preflight.sh
```

Ela verifica dependências, arquivos necessários e estado dos três serviços Wazuh. Essa etapa é somente de consulta: não inicia, para ou reinicia serviços. Avisos podem indicar, por exemplo, serviço inativo ou nome diferente nesta distribuição. Resolva as diferenças de ambiente antes de ativar os timers.

## 6. Gerar uma primeira verificação manual

Você pode executar uma verificação pontual e gerar o relatório:

```bash
sudo /opt/wazuh-monitor/health-check.sh
sudo /usr/bin/python3 /opt/wazuh-monitor/scripts/generate-daily-report.py
```

Os arquivos principais são:

- `/opt/wazuh-monitor/reports/health-current.log`: resultado mais recente do Health Check.
- `/opt/wazuh-monitor/reports/report-current.html`: relatório detalhado e **privado**.
- `/opt/wazuh-monitor/data/dashboard/dashboard-data.json`: dados estruturados usados pelo dashboard.

Na primeira geração, alguns painéis podem mostrar dados insuficientes: métricas e eventos aparecem conforme os coletores os reúnem. Isso não significa, por si só, falha do gerador.

## 7. Ativar a coleta automática (opcional)

Ative a automação somente depois de revisar a configuração e a pré-verificação. Para instalar os arquivos systemd sem ativar os timers:

```bash
sudo bash install.sh --install-units
```

Essa opção instala as unidades e atualiza o systemd, mas não habilita nem inicia os timers.

Para instalar as unidades e habilitar/iniciar os quatro timers do **projeto**:

```bash
sudo bash install.sh --enable-timers
```

Isso inicia os timers do Health Check, métricas, coletores de logs e relatório diário. **Não reinicia Manager, Indexer ou Dashboard.** Os horários definidos no repositório são:

| Rotina | Primeiro disparo após boot | Repetição |
|---|---:|---|
| Health Check | 3 minutos | A cada 5 minutos |
| Métricas | 2 minutos | A cada 5 minutos |
| Coletores de logs | 2 minutos | A cada 5 minutos |
| Relatório diário | — | Todos os dias às 06:00, no horário do host |

Confira os horários registrados pelo systemd:

```bash
systemctl list-timers 'wazuh-*'
```

Se não quiser automação, pare após a validação manual. Você ainda poderá executar as verificações manualmente.

## Como os registros fictícios da demonstração se relacionam com o servidor real

A página pública de portfólio contém exemplos **fictícios** para demonstrar o que aparece ao clicar nos indicadores. Esses exemplos não são dados do snapshot, não são instalados no servidor e não são transformados em eventos reais.

Na instalação, os coletores consultam fontes locais configuradas, como métricas do host, journald, logs dos componentes Wazuh e fontes de auditoria habilitadas. Eles guardam os resultados no diretório privado do projeto. O gerador usa os dados encontrados ali para montar o relatório privado daquele servidor. Assim, a interação da demonstração ensina o formato; a instalação real apresenta evidências coletadas do próprio host.

O relatório privado e os logs podem conter informações operacionais sensíveis. **Não publique** `report-current.html`, arquivos de `data/` ou `logs/`, nem a configuração ativa. Para o portfólio, use somente a demonstração sintética revisada.

## Se algo não funcionar

- **“Permission denied”**: confirme que os comandos de instalação e execução foram chamados com `sudo`.
- **Dependência ausente**: instale o pacote correspondente à distribuição e execute a pré-verificação novamente.
- **Serviço aparece como ausente/inativo**: confira se o Wazuh está neste host e se o nome configurado corresponde ao serviço real.
- **Relatório com poucos dados**: confira se os coletores estão configurados; aguarde um ciclo de coleta ou examine o status dos timers.
- **Horário do relatório diferente do esperado**: o agendamento usa o fuso horário configurado no servidor.

Não habilite os timers para contornar erro de configuração. Primeiro corrija ou compreenda a causa.

## Diferenças entre distribuições

O projeto usa `/opt/wazuh-monitor` como raiz. Para adaptar a outra distribuição, confirme nomes de serviços, ferramentas e caminhos de logs antes de alterar `monitor.conf`. Verifique também se o usuário root consegue ler journald, logs do Wazuh e auditd. Uma instalação diferente pode precisar de ajustes nos scripts; não presuma compatibilidade só porque os comandos de instalação terminaram.
