# WantiGuard (.NET 9)

Console de monitoramento defensivo em modo usuario com:

- monitoramento de arquivos em tempo real (`FileSystemWatcher`);
- scans de filesystem, processos (com heuristica de memoria) e rede;
- mapeamento de conexoes TCP por PID via `iphlpapi.dll`;
- guard de execucao em runtime para novos processos (alerta e bloqueio opcional);
- pre-check antes de executar arquivo via endpoint `/api/protection/precheck`;
- quarentena opcional para amostras de alto risco;
- visibilidade de processos, servicos e alertas;
- dashboard web para analise e decisao operacional.

## Executar

```powershell
dotnet build .\WantiGuard.sln
dotnet run --project .\WantiGuard.Web\WantiGuard.Web.csproj
```

Abra `http://localhost:5000` ou a URL mostrada no console.

## Configuracao (`WantiGuard.Web/appsettings.json`)

- `Scanner:DefaultPaths`: caminhos padrao para scan de arquivos.
- `Scanner:MaxFilesPerJob`: limite de arquivos por job.
- `Scanner:ResultCacheEntries`: cache de resultados de scan para performance.
- `MemoryScanner:*`: tuning de analise de memoria/modulos por processo.
- `Protection:*`: runtime guard, limiares de alerta e bloqueio de processo.
- `Quarantine:*`: habilita quarentena e define caminho/limiar.
- `Watchers:Paths`: pastas monitoradas ao iniciar.
- `ThreatIntel:KnownBadSha256`: hashes SHA256 marcados como maliciosos.
- `ThreatIntel:BlockedRemoteIps` e `ThreatIntel:BlockedRemotePorts`: IOCs de rede.
- `ThreatIntel:SuspiciousProcessNameFragments` e `ThreatIntel:SuspiciousFileNameFragments`: IOCs comportamentais.

## Observacao de seguranca

Este projeto foi implementado como plataforma defensiva em modo usuario.
Nao inclui driver de kernel, tecnicas de evasao/ofensivas ou quebra de ofuscacao.
