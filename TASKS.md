# WantiGuard - Tasks de Implementacao

## Concluido

- [x] Criar solucao `.NET 9` e projeto web.
- [x] Implementar store thread-safe para telemetria, alertas e jobs.
- [x] Implementar fila de scans e orquestrador de jobs.
- [x] Implementar monitoramento de conexoes TCP com `iphlpapi.dll` (`GetExtendedTcpTable`).
- [x] Implementar monitoramento periodico de processos.
- [x] Implementar monitoramento periodico de servicos (`sc.exe query`).
- [x] Implementar watchers de pasta em tempo real com `FileSystemWatcher`.
- [x] Implementar scanner de arquivos (SHA256 + entropia + heuristicas).
- [x] Expandir scanner de arquivos com heuristicas PE, assinatura digital e cache de resultado.
- [x] Implementar scans manuais de filesystem/process/rede.
- [x] Implementar scanner de memoria por processo (modulos assinados/nao assinados e paths gravaveis).
- [x] Implementar runtime guard para processo recem-iniciado com bloqueio opcional.
- [x] Implementar endpoint de pre-check antes da execucao.
- [x] Implementar quarentena opcional para alto risco.
- [x] Expor endpoints REST para dashboard e controle.
- [x] Criar dashboard web responsivo com acao de scan e visualizacao em tempo real (polling).
- [x] Validar compilacao com `dotnet build`.

## Limites intencionais

- Sem driver/kernel-mode.
- Sem tecnicas de quebra de ofuscacao.
- Bloqueio em runtime e quarentena sao opcionais e configurados por `appsettings`.
