# Endpoint Integrity Monitor

Monitor local de integridade de arquivos para Windows, com baseline SHA-256,
análise de eventos e alertas defensivos transparentes.

## O problema

Em uma máquina Windows individual, é difícil responder de forma confiável a uma
pergunta simples: "algo mudou aqui desde a última vez que eu verifiquei, e algo
incomum aconteceu no sistema perto disso?". Sem uma baseline registrada, cada
verificação depende de memória ou de comparação manual de pastas.

Este projeto é um estudo de como resolver isso com uma ferramenta simples,
100% local e somente leitura, que:

- registra uma **baseline SHA-256** de um diretório escolhido pelo operador;
- compara essa baseline contra o estado atual do disco, categorizando cada
  diferença (adicionado, modificado, removido, inacessível);
- correlaciona isso com um pequeno conjunto **documentado** de eventos do
  Windows (falha de logon, limpeza de log de auditoria, instalação de
  serviço, detecção do Microsoft Defender, entre outros);
- aplica regras de detecção **transparentes**, cada uma com seu limiar
  declarado no próprio texto do alerta — nunca uma pontuação de risco opaca,
  e nunca a palavra "malware" sem evidência direta.

## Funcionalidades reais

- **Baseline com hashing em blocos**: varredura recursiva com SHA-256
  calculado em blocos de 1 MiB, sem carregar arquivos inteiros na memória.
- **Comparação determinística**: cada varredura recalcula o estado do disco do
  zero e classifica cada caminho em exatamente uma categoria — adicionado,
  modificado, removido ou inacessível (bloqueado / permissão negada /
  mudando durante a leitura) — nunca duas ao mesmo tempo.
- **Linhagem de baseline**: aceitar um scan como a nova baseline sempre cria
  uma nova geração (`baseline accept`), nunca sobrescreve a anterior — o
  histórico de "o que foi considerado normal, e quando" fica preservado.
- **Proteção contra travessia de caminho e links simbólicos**: a varredura
  nunca segue links simbólicos/junctions para fora da raiz monitorada, em
  nenhuma direção.
- **Coleta somente leitura de eventos do Windows** via PowerShell
  (`Get-WinEvent`), restrita a um conjunto pequeno e documentado de logs e
  IDs de evento — nunca uma varredura livre do Visualizador de Eventos.
  Cada log é reportado com seu próprio status (`ok` / sem eventos /
  permissão negada / indisponível), com classificação de erro independente
  do idioma de exibição do Windows.
- **7 regras de detecção transparentes**, todas documentadas em
  [docs/threat-model.md](docs/threat-model.md): falhas de logon repetidas,
  detecção do Microsoft Defender, instalação de serviço, log de auditoria
  limpo, novo arquivo com extensão executável, volume incomum de alterações,
  e correlação por horário entre uma alteração de arquivo e um evento
  notável.
- **Relatórios em três formatos** (terminal, JSON, HTML autocontido), todos
  construídos apenas a partir de dados já sem caminho absoluto, usuário ou
  hostname — ver a seção de privacidade abaixo.
- **Fluxo de demonstração sintético** (`demo create` / `mutate` / `reset`)
  para exercitar o programa inteiro sem tocar em nenhum dado real.
- **CLI única** (`python -m endpoint_integrity` ou `endpoint-integrity`) para
  todas as operações: inicializar o banco, gerenciar baselines, rodar
  varreduras, coletar eventos, gerar relatórios e verificar acesso aos logs.

## O que este projeto não é

- **Não é um antivírus nem um EDR.** Não intercepta execução, não analisa
  comportamento em tempo real, não bloqueia nada.
- **Não modifica, exclui, executa nem coloca em quarentena** nenhum arquivo
  monitorado — é estritamente leitura.
- **Não altera nenhuma configuração do Windows** (firewall, serviços,
  registro, controles de segurança).
- **Não coleta credenciais, dados de navegador nem variáveis de ambiente.**
- **Não varre a rede** — toda a operação é local à máquina onde roda.
- **Não é um substituto de resposta a incidentes profissional** — é uma
  ferramenta de observação e registro, não de remediação.

Ver [docs/threat-model.md](docs/threat-model.md) para a lista completa de
fronteiras de segurança e limitações conhecidas de cada regra de detecção.

## Exemplo de uso

```
> endpoint-integrity demo create
Diretório de demonstração criado em: demo
Baseline #1 criada com 4 arquivo(s).

> endpoint-integrity demo mutate
Alterações sintéticas aplicadas: 1 arquivo modificado, 1 adicionado, 1 removido.

> endpoint-integrity scan --baseline-id 1
Scan #1 concluído. Adicionados=1 Modificados=1 Removidos=1 Inacessíveis=0 Alertas=1
  Log 'Security': status=ok
  Log 'System': status=no_events
  ...

> endpoint-integrity report --scan-id 1 --format html
Relatório salvo em: reports/scan-1.html
```

Um exemplo de relatório HTML gerado a partir de dados 100% sintéticos está em
[docs/sample-report.html](docs/sample-report.html).

## Arquitetura (resumo)

Ver [docs/architecture.md](docs/architecture.md) para o detalhamento completo.
Resumo:

```
CLI (cli.py)
   │
   ▼
scanner.py ── hashing.py        events.py (PowerShell / Get-WinEvent)
   │                                   │
   └──────────────┬────────────────────┘
                   ▼
           detections.py (regras transparentes)
                   │
                   ▼
           storage.py — SQLite local (data/integrity.db)
                   │
                   ▼
           reports.py — terminal / JSON / HTML
```

Python 3.12, biblioteca padrão apenas — **zero dependências de execução**.
Sem servidor, sem porta de rede, sem serviço em segundo plano: cada comando
roda uma vez e termina.

## Segurança e privacidade (resumo)

Ver [SECURITY.md](SECURITY.md) e [docs/threat-model.md](docs/threat-model.md)
para o detalhamento completo. Pontos centrais:

- SQL sempre parametrizado; nenhuma interpolação de string em consulta.
- `subprocess` só é usado para consultar eventos do Windows, sempre com uma
  lista explícita de argumentos (nunca `shell=True`) e timeout de 30s.
- Relatórios são montados só a partir de tipos que nunca carregam caminho
  absoluto, usuário, hostname, IP, MAC ou credencial — o nome exibido de uma
  raiz monitorada é o rótulo escolhido pelo operador, nunca o caminho real.
- HTML sempre escapado (`html.escape`) antes de entrar no relatório.
- `data/`, `demo/` e `reports/` são ignorados pelo Git; nenhum banco,
  arquivo sintético ou relatório é versionado.

## Requisitos

- Windows 10/11 com PowerShell.
- Python 3.12 ou superior.
- Git.

## Instalação (PowerShell)

```powershell
git clone https://github.com/alucarddocaps/endpoint-integrity-monitor.git
cd endpoint-integrity-monitor

python -m venv .venv
.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

## Inicializar o banco de dados

```powershell
endpoint-integrity init-db
```

Cria `data/integrity.db` (SQLite local, ignorado pelo Git) se ainda não
existir. Todo comando também chama isto automaticamente, então este passo é
opcional na prática.

## Demonstração guiada (dados sintéticos)

```powershell
endpoint-integrity demo create
endpoint-integrity demo mutate
endpoint-integrity scan --baseline-id 1
endpoint-integrity report --scan-id 1 --format html
```

`demo create` gera um pequeno diretório sintético (`demo/`) e já cria a
primeira baseline; `demo mutate` modifica, adiciona e remove um arquivo cada,
para exercitar as três categorias de mudança; `scan` compara o estado atual
contra a baseline e avalia as regras de detecção; `report` grava o resultado
em `reports/`. Use `endpoint-integrity demo reset` para limpar o diretório de
demonstração.

## Monitorar um diretório real

```powershell
endpoint-integrity baseline create --path "C:\caminho\a\monitorar" --name "Nome de exibição"
endpoint-integrity baseline show
endpoint-integrity scan --baseline-id <ID>
endpoint-integrity report --scan-id <ID> --format html
```

Depois de revisar um scan, `endpoint-integrity baseline accept --scan-id <ID>`
cria uma nova geração de baseline a partir do estado atual (pede confirmação;
use `--yes` para pular em scripts controlados).

## Verificar acesso aos logs de eventos

```powershell
endpoint-integrity security-check
```

Mostra, para cada log monitorado, se a conta atual consegue lê-lo — útil para
saber de antemão se o log de Segurança vai exigir privilégio elevado nesta
máquina.

## Testes, lint e auditoria de dependências

```powershell
python -m compileall src tests
ruff check .
pytest -q
bandit -c pyproject.toml -r src
pip-audit
```

## Limitações honestas

- **Baseline confia no momento em que foi criada.** Se um arquivo indesejado
  já existir antes da baseline, ele se torna parte do "normal" até ser
  modificado de novo — limitação de qualquer sistema baseado em baseline, não
  específica desta implementação.
- **A coleta de eventos do Windows é best-effort.** Um log inacessível
  (permissão negada) ou indisponível reduz a superfície de detecção
  silenciosamente para aquele log — o relatório mostra o status de cada log
  individualmente, mas o programa nunca eleva privilégio para contornar isso.
- **A correlação por horário entre alteração e evento não é causal** — é
  estritamente proximidade de timestamp, e o próprio alerta declara essa
  limitação.
- **A heurística de "arquivo executável adicionado" olha só a extensão do
  nome do arquivo**, não o conteúdo — não detecta um executável renomeado.
- **O banco SQLite local não é criptografado nem assinado** — alguém com
  acesso de escrita ao arquivo, no nível do sistema de arquivos, pode alterar
  o histórico diretamente, contornando a aplicação.
- **Não há agendamento automático de varreduras** — o operador decide quando
  rodar `scan`.

## Roadmap realista

- Agendamento opcional de varreduras via Tarefa Agendada do Windows,
  documentado como configuração externa (o programa em si continua
  disparado uma vez por execução).
- Comparação entre duas baselines não-adjacentes (hoje a comparação é sempre
  contra a baseline vigente de uma raiz).
- Suporte a mais de uma raiz monitorada simultânea em um único comando
  `scan` (hoje é um `--baseline-id` por vez, por design, para manter o
  escopo de cada varredura explícito).

## Autor

Luiz Henrique Martins.

Este projeto foi desenvolvido com implementação assistida por IA. O autor
está utilizando a documentação e o [LEARNING_NOTES.md](LEARNING_NOTES.md)
para estudar a arquitetura, os testes e as decisões de segurança antes de
apresentá-lo tecnicamente.

Outros projetos técnicos do mesmo autor:
[helpdesk-ticket-triage](https://github.com/alucarddocaps/helpdesk-ticket-triage),
[windows-workstation-diagnostic](https://github.com/alucarddocaps/windows-workstation-diagnostic).

## Licença

[MIT](LICENSE).
