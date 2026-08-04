# Notas de estudo

Este documento é um registro honesto do que este projeto faz, como foi
construído e o que o autor estudou a partir dele.

**Sobre autoria**: a implementação deste projeto foi feita com assistência
de IA (Claude Code). O autor, Luiz Henrique Martins, estudou a arquitetura
resultante — os módulos, o esquema de banco, as decisões de segurança e os
testes — mas não escreveu manualmente cada linha nem afirma ter chegado a
cada decisão de forma independente. Este arquivo existe justamente para
documentar esse estudo, e não para simular uma autoria não estudada.

## O que a aplicação faz, em uma frase

Registra uma baseline SHA-256 de um diretório, compara o estado atual do
disco contra essa baseline, coleta um pequeno conjunto documentado de
eventos do Windows na mesma janela de tempo, e aplica regras de detecção
transparentes sobre o resultado — tudo somente leitura, tudo local.

## Mapa dos arquivos

| Arquivo | O que faz |
| --- | --- |
| `src/endpoint_integrity/models.py` | Dataclasses imutáveis (`frozen=True, slots=True`) e os dois enums (`ChangeType`, `AlertLevel`, ambos `enum.StrEnum`). Nenhuma lógica, só tipos. |
| `src/endpoint_integrity/hashing.py` | `hash_file()`: SHA-256 em blocos de 1 MiB. Nunca levanta exceção para condição de arquivo esperada — devolve `HashResult` com `error` classificado. |
| `src/endpoint_integrity/scanner.py` | Caminhada no sistema de arquivos (`walk_and_hash`), comparação baseline-vs-atual (`compare_to_baseline`), criação e aceitação de baseline. |
| `src/endpoint_integrity/events.py` | Coleta somente leitura de eventos do Windows via `subprocess` + `powershell.exe`/`Get-WinEvent`, com classificação de erro independente de idioma. |
| `src/endpoint_integrity/detections.py` | As 7 regras de detecção transparentes. Nenhum outro módulo decide o que é um alerta. |
| `src/endpoint_integrity/storage.py` | SQLite puro (`sqlite3` da stdlib). Todo SQL é parametrizado; nenhuma consulta é montada por f-string com dado externo. |
| `src/endpoint_integrity/reports.py` | Monta `ReportData` a partir de `ScanSummary`/`FileChange`/`Alert`/`WindowsEvent` e renderiza em terminal, JSON ou HTML autocontido. |
| `src/endpoint_integrity/demo.py` | Cria/modifica/remove uma árvore de arquivos sintética para demonstração, sem tocar em dado real. |
| `src/endpoint_integrity/cli.py` | `argparse` com os 8 comandos. Cada função `cmd_*` é uma casca fina sobre os módulos acima. |

## Esquema do banco de dados

Nove tabelas, todas em `storage.SCHEMA`, com `PRAGMA foreign_keys = ON`:

```sql
monitored_roots (id, display_name, root_path UNIQUE, created_at_utc)

baselines (
  id, monitored_root_id -> monitored_roots(id),
  created_at_utc, exclusions_json, derived_from_scan_id -> scans(id)
)

baseline_files (
  id, baseline_id -> baselines(id) ON DELETE CASCADE,
  relative_path, size, mtime_utc, sha256,
  UNIQUE(baseline_id, relative_path)
)

scans (
  id, baseline_id -> baselines(id),
  started_at_utc, finished_at_utc, accepted_at_utc
)

changes (
  id, scan_id -> scans(id) ON DELETE CASCADE,
  relative_path, change_type, old_sha256, new_sha256, detail, detected_at_utc
)

windows_events (
  id, log_name, event_id, time_created_utc, provider, level, summary, collected_at_utc
)

alerts (
  id, scan_id -> scans(id) ON DELETE CASCADE,
  rule_name, level, reason, time_window_start_utc, time_window_end_utc,
  related_change_paths_json, related_event_ids_json, limitations, created_at_utc
)

audit_events (id, event_type, detail, created_at_utc)

reports (id, scan_id -> scans(id), format, created_at_utc, path)
```

Por que `baselines` nunca é atualizada em linha (`UPDATE`), só recebe
`INSERT`: aceitar um scan como nova baseline (`scanner.accept_baseline`)
sempre re-varre o disco do zero e insere uma **nova** linha em
`baselines`, com `derived_from_scan_id` apontando para o scan que a
originou. Isso preserva a linhagem completa — "o que era considerado
normal, e a partir de qual revisão" — em vez de sobrescrever silenciosamente
o que veio antes.

`windows_events` não tem chave estrangeira para `scans`: a coleta de
eventos roda em uma janela de tempo (`--hours`), não por scan específico,
então os eventos são armazenados de forma independente e correlacionados
com um scan apenas no momento em que `detections.evaluate_rules` roda
sobre uma janela de tempo compartilhada.

## Como a varredura de arquivos funciona

`scanner.walk_and_hash()` usa uma pilha explícita (`stack: list[Path]`) em
vez de `os.walk()` ou recursão, para poder decidir, entrada por entrada,
antes de descer em um diretório:

1. `entry.is_symlink()` → adicionado a `skipped_links`, nunca seguido.
2. Caminho relativo passa por `is_safe_relative_path()` — rejeita
   qualquer coisa com `..` ou componente vazio, para que um nome de
   arquivo malicioso nunca consiga escapar da raiz monitorada quando
   rejuntado a um caminho absoluto depois.
3. Cada arquivo é lido por `hashing.hash_file()`, que:
   - re-verifica `stat().st_size` antes e depois da leitura;
   - se o tamanho mudou ou a contagem de bytes lidos não bate, marca
     `changed_during_hashing=True` em vez de devolver um hash que pode
     estar corrompido por uma escrita concorrente.

`compare_to_baseline()` categoriza cada caminho relativo em exatamente uma
de quatro categorias (`ADDED`, `MODIFIED`, `DELETED`, `INACCESSIBLE`) —
nunca duas ao mesmo tempo. Ver a seção de bug real abaixo para o motivo de
essa garantia ter precisado de um `unresolved_paths` explícito.

## Como a coleta de eventos do Windows evita depender de texto localizado

`events.py` nunca decide "esse log não existe" ou "acesso negado" lendo o
texto da mensagem de erro do PowerShell — esse texto muda conforme o
idioma de exibição do Windows. Em vez disso:

1. O comando PowerShell sempre captura a exceção e emite um marcador
   estruturado (`EIM_ERROR_JSON:` seguido de JSON) com `ExceptionType`,
   `HResult` e um segundo campo, `LogExists`, calculado por uma chamada
   estrutural separada (`Get-WinEvent -ListLog`).
2. Python nunca faz *string matching* na mensagem de exceção. Ele decide
   pela combinação de `HResult` (comparado ao valor numérico fixo de
   *access denied*, `-2147024891`) e `LogExists` (booleano) — ambos
   independentes de idioma.
3. Isso resolve um caso genuinamente ambíguo: "nenhum evento correspondeu
   ao filtro" e "esse log não existe nesta máquina" lançam o mesmo tipo de
   exceção genérica do .NET no PowerShell, com o mesmo HResult — só o
   `LogExists` estrutural desambigua os dois casos.

## Decisões de segurança e por quê

- **`subprocess.run([...])` com lista de argumentos, nunca `shell=True`**
  — elimina a classe inteira de injeção de comando por construção, não
  por escaping manual de uma string.
- **Timeout de 30s em toda chamada de PowerShell** — uma consulta de
  evento presa nunca trava o programa inteiro.
- **SQL sempre parametrizado (`?`)** — nenhuma consulta em `storage.py` é
  montada por f-string ou `.format()` com dado externo.
- **Relatórios construídos só a partir de `ScanSummary`/`FileChange`/
  `Alert`/`WindowsEvent`** — nenhum desses tipos carrega caminho absoluto,
  usuário ou hostname, então é estruturalmente impossível um relatório
  vazar esses dados, não apenas uma questão de disciplina ao escrever o
  template.
- **`html.escape` em todo valor dinâmico do relatório HTML** — mesma
  disciplina do autoescape do Jinja2 no projeto irmão, aplicada
  manualmente porque este projeto não usa nenhum motor de template.
- **Links simbólicos nunca seguidos, em nenhuma direção** — decidido em
  `walk_and_hash` antes de qualquer `stat()`/leitura acontecer sobre o
  alvo do link.

## Falhas reais encontradas durante o desenvolvimento

Estas não são falhas hipotéticas de exemplo — foram encontradas rodando
código real contra testes reais, durante a construção deste projeto.

### 1. Arquivo inacessível era reportado duas vezes (como removido *e* inacessível)

`compare_to_baseline()` originalmente calculava "removido" como
`baseline_paths - current_paths` — qualquer caminho que estava na baseline
mas não apareceu em `current.files`. O problema: um arquivo que existe mas
não pôde ser lido (permissão negada, bloqueado, ou mudando durante a
própria leitura) também não aparece em `current.files`, porque
`walk_and_hash` só popula `files` para leituras bem-sucedidas — ele vai
parar em `current.inaccessible` ou `current.changed_during_hashing`
separadamente.

Sem tratar isso, um único arquivo bloqueado gerava **dois** registros de
`FileChange` contraditórios no mesmo scan: um dizendo "removido" (hash
antigo, hash novo nulo) e outro dizendo "inacessível" — para um arquivo
que, na realidade, nunca deixou de existir. Isso foi encontrado por um
teste (`test_compare_to_baseline_surfaces_inaccessible_and_unstable_files`)
que verificava a contagem exata de mudanças e falhava com um `DELETED`
extra e inesperado.

A correção foi construir um conjunto `unresolved_paths` (união dos
caminhos em `current.inaccessible` e `current.changed_during_hashing`) e
excluí-lo explicitamente do cálculo de `DELETED`:

```python
unresolved_paths = {rel for rel, _ in current.inaccessible} | set(current.changed_during_hashing)

for rel in sorted(baseline_paths - current_paths - unresolved_paths):
    ...  # só agora isso é de fato DELETED
```

Isso segue a investigação de causa raiz descrita em
[docs/architecture.md](docs/architecture.md): o bug não estava em nenhuma
regra de detecção nem no hashing — estava na lógica de conjuntos que
decidia qual das quatro categorias um caminho ausente de `current.files`
deveria receber, e a correção trata a causa (uma categoria estava
implicitamente sendo tratada como duas mutuamente exclusivas quando não
eram) em vez de suprimir um dos dois `FileChange` depois de gerados.

## Tópicos para estudar mais

- Estratégias de retomada/checkpoint para varreduras muito grandes (hoje
  cada `scan` é atômico: começa do zero, termina do zero, sem estado
  intermediário salvo).
- Diferença prática entre `os.scandir()` e `pathlib.Path.iterdir()` para
  varreduras de diretório de grande volume, e por que `scandir` foi
  escolhido aqui (menos chamadas de sistema por entrada, já expõe
  `is_symlink()`/`stat()` sem uma segunda chamada).
- Formas mais robustas de correlação temporal do que uma janela fixa de
  minutos (ex.: ordenação causal por número de sequência de evento em vez
  de timestamp de parede).
- Assinatura ou verificação de integridade do próprio banco SQLite local,
  e os trade-offs de cada abordagem (ver "Modelo de confiança" em
  [docs/threat-model.md](docs/threat-model.md)).

## Dez perguntas de entrevista sobre este projeto

1. **Por que a baseline nunca é atualizada em uma linha existente, só
   recebe novos `INSERT`?**
   Para preservar linhagem: cada geração de baseline fica registrada
   permanentemente, com `derived_from_scan_id` apontando para o scan que a
   originou. Sobrescrever a baseline anterior destruiria o histórico de "o
   que era considerado normal, e quando isso mudou".

2. **Um arquivo bloqueado por outro processo (ex.: aberto por um editor)
   aparece como "removido" no relatório?**
   Não — esse foi exatamente o bug real encontrado durante o
   desenvolvimento (ver seção acima). Ele aparece como `INACCESSIBLE`,
   nunca como `DELETED`, porque `compare_to_baseline` exclui
   explicitamente os caminhos inacessíveis do cálculo de remoção.

3. **Como o programa decide se um log de eventos do Windows não existe
   nesta máquina versus se o usuário atual não tem permissão para lê-lo?**
   Nunca por texto de erro (que muda com o idioma do Windows). Uma
   segunda consulta estrutural, `Get-WinEvent -ListLog`, devolve um
   booleano `LogExists`; combinado com o `HResult` numérico da exceção
   original, os dois casos são distinguíveis de forma determinística.

4. **Por que `hash_file()` nunca levanta exceção para um arquivo
   inacessível?**
   Porque uma varredura real precisa continuar processando os outros
   milhares de arquivos mesmo que um esteja bloqueado. `HashResult.error`
   carrega a classificação (`not_found`, `permission_denied`, `locked`,
   `unavailable`), e o chamador decide o que fazer — nesse caso,
   registrar como `INACCESSIBLE` e seguir para o próximo arquivo.

5. **O que impede um nome de arquivo malicioso (ex.: contendo `..`) de
   fazer a varredura ler algo fora da raiz monitorada?**
   `is_safe_relative_path()` rejeita qualquer caminho relativo cujo
   componente seja `..` ou vazio, ou que comece com uma barra — verificado
   antes de qualquer leitura ou hash daquela entrada, então um caminho
   assim nunca chega a ser rejuntado a um caminho absoluto.

6. **Por que os links simbólicos são ignorados em vez de seguidos com
   alguma validação de destino?**
   Porque validar "o destino ainda está dentro da raiz" de forma
   totalmente segura contra corridas (TOCTOU) é significativamente mais
   difícil do que simplesmente nunca seguir o link — e o programa não
   precisa seguir links para cumprir seu objetivo de monitorar um
   diretório específico.

7. **Uma regra de detecção pode saber que um arquivo é malware?**
   Não — nenhuma regra analisa conteúdo de arquivo além do hash SHA-256
   usado para comparação de igualdade. `executable_shaped_file_added`, por
   exemplo, olha só a extensão do nome do arquivo; o próprio texto do
   alerta declara essa limitação e nunca usa a palavra "malware".

8. **Por que a correlação entre uma alteração de arquivo e um evento do
   Windows usa uma janela de tempo fixa em vez de alguma lógica mais
   sofisticada?**
   Simplicidade e transparência: uma janela de 15 minutos é fácil de
   explicar, testar e justificar no texto do próprio alerta. O alerta
   deixa explícito que proximidade de horário não é uma prova de
   causalidade — a regra existe para ajudar a montar uma linha do tempo,
   não para afirmar uma conclusão.

9. **Como o relatório HTML garante que não vai vazar um caminho absoluto
   ou nome de usuário da máquina?**
   Estruturalmente: `reports.py` só recebe `ScanSummary`, `FileChange`,
   `Alert` e `WindowsEvent` como entrada, e nenhum desses tipos carrega
   esse dado — `FileChange.relative_path` é sempre relativo à raiz
   monitorada, e o nome de exibição da raiz é o rótulo escolhido pelo
   operador (`--name`), não o caminho real do disco.

10. **O que aconteceria se `Get-WinEvent` devolvesse um XML malformado?**
    `_parse_events_xml` usa uma expressão regular para encontrar blocos
    `<Event>...</Event>` e faz o parse de cada um individualmente com
    `xml.etree.ElementTree`; um `ET.ParseError` em um bloco é capturado e
    esse bloco específico é simplesmente pulado (`continue`) — um evento
    malformado não derruba a coleta dos demais eventos daquele log.
