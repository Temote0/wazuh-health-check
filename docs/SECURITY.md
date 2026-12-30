# Segurança e privacidade

## Privilégios e operação

Os serviços de coleta usam root para ler journal, logs do Wazuh e auditd. O projeto é local; não oferece shell remoto, não cria usuários e não altera SSH ou firewall. Unidades são oneshot. O instalador só instala/habilita timers quando a opção correspondente é informada.

`monitor.conf` deve ficar root-owned, modo restrito, sem escrita por grupo/outros. Saídas sob `data/`, `logs/` e `reports/` podem conter detalhes operacionais e não devem ir a um repositório público.

## Controle de publicação

- Não publique `config/monitor.conf`, logs, CSVs, JSONL, auditoria, cursores, manifestos, relatórios privados ou backups.
- `.gitignore` exclui dados de runtime e segredos comuns; revise `git status` e `git diff --cached` antes do push.
- Publique somente snapshots agregados com checagem de IPs, hostnames, nomes, caminhos, mensagens e credenciais.
- A demo pública é estática, sem conexão com o servidor.

## Limites

HTTP 401 não prova indisponibilidade. Falhas SSH não provam ataque. Contagens de auditd podem representar várias linhas para um evento. SHA-256 depende do manifesto disponível e não resiste a alteração simultânea de ambos.

O Health Check usa `curl -k` para uma resposta HTTP local do Indexer; não valida TLS nem autentica a API. Não é scanner de vulnerabilidades, captura de tráfego, auditoria de firewall ou prova de ausência de intrusão. Não mede sensores físicos/RAID do host VMware.
