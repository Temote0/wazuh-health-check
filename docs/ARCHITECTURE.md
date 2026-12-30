# Arquitetura

```mermaid
flowchart LR
 T[systemd] --> C[Health Check + coletores]
 C --> M[Métricas CSV]
 C --> O[Logs operacionais]
 C --> S[SSH, sudo, auditd]
 M --> G[Gerador diário]
 O --> G
 S --> G
 G --> P[HTML privado + JSON]
 P --> A[Gerador agregado]
 A --> D[Demo estática]
```

## Componentes

- `health-check.sh`: fotografia de serviços, RAM, disco, swap, HTTP do Indexer e erros do journal.
- Coletores: métricas, Manager/journald, OSSEC, API, Dashboard, Indexer e eventos locais.
- Processadores: classificação de logs e processamento de garbage collection.
- Gerador diário: consolida métricas, ocorrências, estado, recomendações e qualidade; publica HTML/JSON atomicamente.
- Gerador público: snapshot agregado que evita linhas brutas e identificadores comuns.

## Separação

Dados e relatórios reais ficam privados no servidor. O site público contém um arquivo estático revisado e não recebe telemetria em tempo real.
