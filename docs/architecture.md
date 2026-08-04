# Arquitetura

Este documento descreve como o Endpoint Integrity Monitor é organizado internamente:
os módulos, o fluxo de dados entre eles, o esquema do banco de dados e as decisões
de design que não são óbvias só de ler o código.

## Visão geral

O programa é uma CLI Python (stdlib apenas, sem dependências de execução) dividida
em módulos de responsabilidade única. Cada módulo pode ser lido, testado e
raciocinado isoladamente:

```
cli.py          → parsing de argumentos e impressão; delega tudo o mais
scanner.py      → caminhada no sistema de arquivos, hashing, comparação com baseline
hashing.py      → SHA-256 em blocos, tratamento defensivo de arquivos instáveis
events.py       → coleta somente-leitura de eventos do Windows via PowerShell
detections.py   → regras de detecção transparentes sobre changes + eventos
reports.py      → renderização de relatórios (terminal / JSON / HTML)
storage.py      → schema SQLite e todas as queries parametrizadas
demo.py         → dados sintéticos descartáveis para demonstrar o fluxo
models.py       → tipos de domínio (dataclasses/enums) compartilhados
```

Nenhum módulo além de `storage.py` conhece SQL. Nenhum módulo além de `events.py`
invoca `subprocess`. Nenhum módulo além de `cli.py` faz `print()` ou lê `sys.argv`.

## Fluxo de dados

```
baseline create  →  scanner.walk_and_hash()  →  storage.insert_baseline()
                                                        │
demo mutate / alterações reais no disco                │
                                                        ▼
scan             →  scanner.walk_and_hash()  →  scanner.compare_to_baseline()
                     events.collect_recent_events()      │
                                                        ▼
                  →  detections.evaluate_rules(changes, events)
                                                        │
                                                        ▼
                  →  storage.insert_changes() / insert_alerts() / insert_windows_events()
                                                        │
report            →  reports.build_report_data()  →  render_terminal/json/html()
```

Uma `scan` sempre recalcula o estado do disco do zero (`walk_and_hash`) — nunca
confia em cache. A comparação (`compare_to_baseline`) é uma função pura que recebe
os arquivos da baseline e o resultado da varredura atual e devolve uma lista de
`FileChange`; não tem efeito colateral e por isso é fácil de testar isoladamente.

## Caminhada no sistema de arquivos e limites de segurança

`scanner.walk_and_hash()` usa uma pilha explícita (não recursão) para evitar
estourar a pilha de chamadas em árvores de diretório profundas, e resolve a raiz
uma única vez com `Path.resolve()` no início.

Duas defesas trabalham juntas para impedir que a varredura saia da raiz monitorada:

- **`is_safe_relative_path()`** rejeita qualquer caminho relativo calculado que
  seja absoluto ou contenha um componente `..`. Como todo caminho é derivado de
  `entry.path` relativo à raiz já resolvida, isso é principalmente uma checagem
  de defesa em profundidade — mas barata e sem downside.
- **Links simbólicos e junctions nunca são seguidos**, em nenhuma direção.
  `entry.is_symlink()` é checado antes de decidir se uma entrada é tratada como
  arquivo ou diretório; se for um link, ele é registrado em
  `WalkResult.skipped_links` e a varredura não entra nele. Isso significa que um
  link dentro da raiz monitorada nunca pode fazer o programa ler ou hashear
  qualquer coisa fora da raiz configurada pelo operador.

Itens inacessíveis (permissão negada ao listar um diretório, por exemplo) são
registrados em `WalkResult.inaccessible` e a varredura continua — uma pasta
protegida não derruba o scan inteiro.

## Hashing e arquivos instáveis

`hashing.hash_file()` lê em blocos de 1 MiB (`CHUNK_SIZE`) para manter o uso de
memória previsível independentemente do tamanho do arquivo, e nunca lança exceção
para condições esperadas de sistema de arquivos — devolve um `HashResult` com um
campo `error` classificado (`not_found`, `permission_denied`, `locked`,
`unavailable`) em vez disso, para que uma varredura de milhares de arquivos possa
seguir adiante mesmo que um único arquivo esteja bloqueado.

Uma condição extra é verificada: o tamanho do arquivo é lido antes e depois da
leitura (`stat()` duas vezes) e comparado com o total de bytes efetivamente lidos.
Se algo mudou, o arquivo é marcado como `changed_during_hashing` em vez de receber
um hash — um hash calculado sobre um arquivo que mudou no meio da leitura não
representa nem o conteúdo antigo nem o novo, então relatar um hash nessa condição
seria enganoso.

## Comparação com a baseline e a correção de um bug real

`compare_to_baseline()` calcula quatro categorias por diferença de conjuntos:
`ADDED` (presente agora, ausente na baseline), `DELETED` (presente na baseline,
ausente agora), `MODIFIED` (presente nos dois, hash diferente) e `INACCESSIBLE`
(não pôde ser lido nesta varredura, com ou sem hash anterior conhecido).

Um arquivo que existe mas não pôde ser hasheado nesta rodada (bloqueado, ou
mudando enquanto era lido) aparece em `WalkResult.inaccessible` /
`WalkResult.changed_during_hashing`, e **não** em `WalkResult.files` — ou seja, do
ponto de vista do cálculo `baseline_paths - current_paths`, ele parece "ausente".
A primeira versão desta função contava esse caso como `DELETED`, e o gerava
*também* como `INACCESSIBLE` — um relatório dizendo que um arquivo bloqueado, mas
ainda presente no disco, havia sido "removido". Isso foi encontrado escrevendo um
teste dedicado (`test_compare_to_baseline_surfaces_inaccessible_and_unstable_files`)
antes de qualquer alteração — não por relato de usuário. A correção calcula um
conjunto `unresolved_paths` (caminhos já explicados pelos loops de inacessível/
instável) e o exclui do cálculo de `DELETED`, para que cada caminho apareça em
exatamente uma categoria por varredura.

## Baselines e sua linhagem

Uma baseline nunca é alterada depois de criada. `accept_baseline()` sempre faz uma
nova varredura completa do disco e insere uma **nova linha** em `baselines`, com
`derived_from_scan_id` apontando para o scan que o operador revisou e aceitou.
Isso preserva um histórico auditável de "o que o operador considerou normal, e
quando" — nunca reescreve silenciosamente o que uma baseline anterior dizia.

## Esquema do banco de dados (SQLite)

`storage.SCHEMA` define nove tabelas, todas criadas com `CREATE TABLE IF NOT
EXISTS` (idempotente — `init_db()` pode ser chamado toda vez sem efeito
colateral), com `PRAGMA foreign_keys = ON` ativado em toda conexão:

| Tabela | Papel |
|---|---|
| `monitored_roots` | Uma raiz monitorada por `root_path` único; guarda o `display_name` escolhido pelo operador (nunca exposto em relatórios em vez do caminho — é o inverso: o `display_name` é o que aparece, o `root_path` nunca é). |
| `baselines` | Uma geração de baseline por raiz; `exclusions_json` congela os padrões de exclusão usados; `derived_from_scan_id` liga uma baseline aceita ao scan que a originou. |
| `baseline_files` | Um `FileRecord` (caminho relativo, tamanho, mtime, SHA-256) por arquivo da baseline; `UNIQUE(baseline_id, relative_path)`. |
| `scans` | Uma execução de varredura contra uma baseline; `finished_at_utc` e `accepted_at_utc` ficam `NULL` até a etapa correspondente acontecer. |
| `changes` | Uma linha por `FileChange` detectada em um scan. |
| `windows_events` | Eventos do Windows coletados, com o timestamp de coleta separado do timestamp do evento. |
| `alerts` | Uma linha por `Alert` gerado pelas regras de detecção, incluindo os campos de contexto (`related_change_paths_json`, `related_event_ids_json`, `limitations`). |
| `audit_events` | Trilha de auditoria interna do próprio programa (ex.: "baseline_created", "baseline_accepted") — não deve ser confundida com os eventos do Windows. |
| `reports` | Registro de cada relatório gerado (formato, caminho, quando). |

Toda query neste projeto usa placeholders `?` — nenhuma linha constrói SQL por
interpolação de string de um valor vindo do usuário ou do sistema de arquivos.
Isso foi verificado com um teste dedicado que insere um caminho de arquivo
contendo caracteres especiais de SQL (aspas, ponto e vírgula) e confirma que ele
é armazenado e recuperado literalmente.

## Coleta de eventos do Windows: por que a classificação é independente de idioma

`events.py` invoca `Get-WinEvent` via `powershell.exe -NoProfile -NonInteractive
-Command`, sempre com uma lista explícita de argumentos (nunca `shell=True`) e um
timeout de 30 segundos.

O problema de design central aqui: `Get-WinEvent -FilterHashtable` lança uma
exceção tanto quando **o log existe mas não tem eventos correspondentes** quanto
quando **o log não existe ou é inacessível** — e o texto dessa exceção é
localizado para o idioma de exibição do Windows, então dar `grep` no texto do erro
para diferenciar os dois casos quebraria em um Windows em português, espanhol,
etc. O HResult da exceção também não diferencia os dois casos por si só.

A solução adotada:

1. O comando PowerShell captura a exceção e, no bloco `catch`, faz uma segunda
   chamada estrutural — `Get-WinEvent -ListLog '<nome>' -ErrorAction
   SilentlyContinue` — para descobrir se o log realmente existe, o que **não**
   depende de idioma.
2. O resultado (tipo da exceção, `HResult` numérico, e se o log existe) é
   serializado como JSON e impresso com um marcador fixo (`EIM_ERROR_JSON:`), para
   que o lado Python nunca precise fazer parsing de texto humano — só localizar o
   marcador e decodificar o JSON.
3. `_ACCESS_DENIED_HRESULT = -2147024891` é o HResult numérico do Win32
   `E_ACCESSDENIED` (`0x80070005`), que é constante independentemente do idioma
   do sistema. Se o HResult bater com esse valor, o resultado é classificado como
   `permission_denied`.
4. Caso contrário, `LogExists` decide entre `no_events` (log existe, filtro não
   encontrou nada) e `unavailable` (log não existe nesta máquina).

Cada log é consultado de forma independente e nunca derruba a coleta dos demais:
o status de cada um (`ok` / `no_events` / `permission_denied` / `unavailable`) é
reportado separadamente, porque o log de Segurança em particular costuma exigir
privilégio elevado ou associação ao grupo "Leitores de Log de Eventos", que uma
conta comum executando esta ferramenta pode não ter — isso é esperado, não é uma
falha do programa.

### IDs de evento monitorados

Este programa só coleta um conjunto pequeno e documentado de eventos Windows,
todos de longa data e publicamente documentados pela Microsoft (Windows Security
Auditing events, System/Service Control Manager events, e Microsoft Defender
Antivirus operational events). Nenhum outro log ou ID é consultado.

| Log | ID | Significado |
|---|---|---|
| Security | 4625 | Falha de logon de conta |
| Security | 4720 | Conta de usuário criada |
| Security | 4732 | Membro adicionado a um grupo local com privilégios de segurança |
| Security | 1102 | O log de auditoria foi limpo |
| System | 7045 | Um serviço foi instalado no sistema |
| System | 6008 | O desligamento anterior do sistema foi inesperado |
| System | 41 | O sistema reiniciou sem um desligamento limpo (Kernel-Power) |
| Microsoft-Windows-Windows Defender/Operational | 1116 | Microsoft Defender detectou malware ou software potencialmente indesejado |
| Microsoft-Windows-Windows Defender/Operational | 1117 | Microsoft Defender tomou uma ação sobre uma detecção |

(Consulte a documentação da Microsoft sobre eventos de auditoria de segurança do
Windows e sobre eventos operacionais do Microsoft Defender Antivirus para o
significado oficial e completo de cada ID.)

## Regras de detecção

Todas as regras vivem em `detections.py`, cada uma implementando exatamente um
comportamento documentado, com seu próprio limiar declarado no texto do alerta.
Nenhuma regra produz uma pontuação de risco ou usa a palavra "malware" /
"comprometido" como conclusão — cada uma descreve uma observação (uma contagem,
um padrão, uma coincidência de horário) e deixa a interpretação para quem lê o
relatório. Ver `docs/threat-model.md` para o raciocínio de por que cada regra
existe e quais são suas limitações conhecidas.

## Relatórios e o limite de privacidade

`reports.py` monta cada relatório **apenas** a partir de `ScanSummary`,
`FileChange`, `Alert` e `WindowsEvent` — nenhum desses tipos carrega caminho
absoluto, nome de usuário, hostname, IP, endereço MAC, variável de ambiente ou
credencial (ver `models.py`). `ScanSummary.monitored_root_display_name` é o rótulo
escolhido pelo operador em `baseline create --name`, nunca o `root_path` real; e
todo `FileChange.relative_path` já é relativo à raiz monitorada desde que sai de
`scanner.walk_and_hash()` — o caminho absoluto nunca entra no fluxo de dados do
relatório.

O relatório HTML é um único arquivo autocontido: sem folhas de estilo externas,
scripts, fontes ou requisições de rede. Todo valor dinâmico passa por
`html.escape()` (função auxiliar `_e()`) antes de ser inserido na página — testado
diretamente com conteúdo hostil (`<script>`, `<img onerror>`) em caminhos de
arquivo e em motivos de alerta.

## CLI

`cli.py` é deliberadamente fino: constrói o `ArgumentParser`, decodifica os
argumentos e chama a função do módulo correspondente — nenhuma lógica de negócio
vive aqui. Duas decisões notáveis:

- Comandos destrutivos (`demo reset`, `baseline accept`) pedem confirmação
  interativa (`s/N`) a menos que `--yes` seja passado.
- `main()` reconfigura `stdout`/`stderr` para UTF-8 no início, porque o console
  do Windows por padrão usa um codepage legado que corrompe o texto acentuado em
  português que a CLI imprime.
