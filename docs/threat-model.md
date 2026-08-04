# Modelo de ameaças

Este documento descreve o que o Endpoint Integrity Monitor tenta detectar, o que
ele explicitamente não tenta fazer, e as limitações conhecidas de cada mecanismo
de detecção. O objetivo é que qualquer pessoa lendo um relatório gerado por esta
ferramenta saiba exatamente o que uma linha significa — e o que ela não significa.

## O que este programa é

Um monitor local, somente leitura, de integridade de arquivos para Windows:
compara o estado atual de um diretório contra uma baseline SHA-256 previamente
aceita, correlaciona isso com um pequeno conjunto documentado de eventos do
Windows, e aplica regras de detecção transparentes e sem pontuação de risco sobre
o resultado.

## O que este programa não é

- **Não é um antivírus nem um EDR.** Não faz análise de comportamento em tempo
  real, não intercepta chamadas de sistema, não bloqueia execução.
- **Não é uma ferramenta de resposta a incidentes automatizada.** Não remove,
  coloca em quarentena, nem modifica nenhum arquivo monitorado.
- **Não faz varredura de rede.** Toda a operação é local à máquina onde roda.
- **Não coleta credenciais, dados de navegador, nem valores de variáveis de
  ambiente.**
- **Não afirma "malware" ou "comprometido" em lugar nenhum.** Cada alerta declara
  uma observação factual (uma contagem, um padrão, uma coincidência de horário) e
  deixa a conclusão para o operador.

Essas exclusões são deliberadas e fazem parte do design, não lacunas a preencher
depois — ver a seção "Fronteiras de segurança" abaixo.

## Modelo de confiança

- A ferramenta roda com os privilégios da conta que a invoca. Se essa conta não
  tem acesso a um diretório ou a um log de eventos, a coleta correspondente falha
  de forma isolada e é reportada como tal (`permission_denied` /
  `inacessível`) — nunca derruba o restante da execução.
- A ferramenta **confia que o momento da criação da baseline reflete um estado
  íntegro do sistema**. Se um baseline for criado depois que um artefato malicioso
  já está presente, esse artefato se torna parte do "normal" e não será
  sinalizado até ser modificado novamente. Isso é uma limitação fundamental de
  qualquer sistema baseado em baseline, não específica desta implementação — está
  documentada aqui para que fique explícita.
- O SQLite local (`data/integrity.db`) não é criptografado nem assinado. Alguém
  com acesso de escrita a esse arquivo, no nível do sistema de arquivos, pode
  alterar baselines e histórico diretamente, contornando a aplicação. Isso está
  fora do escopo de mitigação deste projeto (mitigar isso exigiria permissões de
  SO, assinatura de banco, ou um serviço privilegiado separado — nenhum dos quais
  esta ferramenta se propõe a ser).

## Ativos e o que é observado

| Ativo | Como é observado | Onde |
|---|---|---|
| Conteúdo de arquivos na raiz monitorada | Hash SHA-256 comparado contra a baseline aceita | `scanner.compare_to_baseline` |
| Presença/ausência de arquivos | Diferença de conjuntos entre baseline e varredura atual | `scanner.compare_to_baseline` |
| Tentativas de logon malsucedidas | Contagem do evento Security 4625 na janela do scan | `detections._rule_repeated_failed_logons` |
| Detecções do Microsoft Defender | Presença dos eventos 1116/1117 no log operacional do Defender | `detections._rule_defender_detection` |
| Instalação de novos serviços Windows | Evento System 7045 | `detections._rule_service_installed` |
| Limpeza do log de auditoria | Evento Security 1102 | `detections._rule_audit_log_cleared` |
| Novos arquivos com extensão executável | Heurística de extensão de nome de arquivo sobre `ADDED` | `detections._rule_suspicious_added_executable` |
| Volume incomum de alterações em um único scan | Contagem de `changes` não-inacessíveis acima de um limiar | `detections._rule_mass_change_volume` |
| Coincidência de horário entre uma alteração de arquivo e um evento notável | Janela de correlação de 15 minutos | `detections._rule_integrity_change_near_event` |

## Regras de detecção: limiares e limitações declaradas

Cada regra é intencionalmente simples e documenta seu próprio limiar no texto do
alerta que gera (ver `detections.py`). Resumo:

| Regra | Limiar | Nível | Limitação conhecida |
|---|---|---|---|
| `repeated_failed_logons` | ≥ 5 eventos 4625 na janela | Atenção necessária | Contagem bruta; não distingue conta/origem — requer revisão manual do log de segurança. |
| `defender_detection_present` | ≥ 1 evento 1116/1117 | Atenção necessária | Só repassa o que já está no log do Defender; não é uma segunda opinião independente. |
| `service_installed` | ≥ 1 evento 7045 | Aviso | Instalação de serviço é rotina em atualizações legítimas — alta taxa de falso positivo por design (é um sinal fraco, não uma conclusão). |
| `audit_log_cleared` | ≥ 1 evento 1102 | Atenção necessária | Não identifica quem limpou o log nem por quê — só sinaliza que aconteceu. |
| `executable_shaped_file_added` | ≥ 1 arquivo `ADDED` com extensão executável | Aviso | Heurística de extensão de nome de arquivo apenas — não analisa conteúdo, não detecta um executável renomeado sem essa extensão, nem sinaliza um `.exe` malicioso disfarçado de `.txt`. |
| `mass_change_volume` | ≥ 50 alterações não-inacessíveis em um scan | Aviso | Não distingue uma atualização de software legítima de uma alteração em massa maliciosa — só sinaliza volume. |
| `integrity_change_near_notable_event` | Alteração de arquivo e evento notável a ≤ 15 minutos | Aviso | Proximidade de horário não é causalidade — dois eventos não relacionados podem coincidir por acaso; o próprio texto do alerta declara isso. |

Todas as regras são independentes entre si (`evaluate_rules` simplesmente
concatena o resultado de cada uma) e todas rodam sobre os dados de um único scan
— nenhuma mantém estado entre execuções além do que já está persistido em
`changes` e `windows_events`.

## Limitações conhecidas (fora das regras individuais)

- **TOCTOU (time-of-check to time-of-use):** um arquivo pode ser alterado entre o
  momento em que `hashing.hash_file()` termina de lê-lo e o momento em que o
  hash é comparado. O programa detecta e sinaliza separadamente o caso em que um
  arquivo muda *durante* a própria leitura (`changed_during_hashing`), mas não
  pode detectar uma alteração que acontece exatamente no instante entre duas
  varreduras completas.
- **A coleta de eventos do Windows é best-effort.** Um log inacessível
  (`permission_denied`) ou indisponível (`unavailable`) reduz a superfície de
  detecção silenciosamente para esse log específico — o relatório mostra o status
  de cada log individualmente para que isso seja visível, mas o programa não
  eleva privilégio automaticamente para contornar isso (e não deveria).
  Ver `docs/architecture.md` para o design de classificação de erro independente
  de idioma.
- **A correlação por horário (`integrity_change_near_notable_event`) é ingênua.**
  Ela não tenta nenhuma forma de causalidade, ordenação de processo, ou
  proveniência — é estritamente "esses dois timestamps estão próximos".
- **Este programa não tem proteção própria contra adulteração do seu banco de
  dados local** (ver "Modelo de confiança" acima).
- **A ferramenta não persiste ou reidentifica identidade de usuário/processo por
  trás de uma alteração de arquivo.** O sistema de arquivos do Windows não expõe
  isso de forma confiável sem auditoria de objeto habilitada previamente, o que
  está fora do escopo desta ferramenta (que não altera configurações do
  sistema).

## Fronteiras de segurança (o que o programa nunca faz)

Estas são invariantes de design, verificadas ao longo do desenvolvimento e
reforçadas por revisão manual do código antes de cada publicação:

- Nunca executa, abre com o aplicativo associado, modifica, exclui ou coloca em
  quarentena qualquer arquivo monitorado.
- Nunca altera configurações do Windows, firewall, serviços ou registro.
- Nunca desativa nenhum controle de segurança.
- Nunca solicita ou coleta credenciais.
- Nunca coleta dados de navegador nem valores de variáveis de ambiente.
- Nunca envia relatórios automaticamente nem gera telemetria de rede.
- Nunca varre redes arbitrárias — toda operação é local.
- Nunca lê pastas fora da raiz configurada explicitamente pelo operador.
- Nunca segue links simbólicos/junctions para fora da raiz monitorada (ver
  `docs/architecture.md`, seção "Caminhada no sistema de arquivos").
- Nunca rotula um arquivo como malicioso sem evidência, nem chama uma mudança de
  arquivo de "vulnerabilidade" — os dois são conceitos diferentes e o texto de
  alerta é escrito para não confundi-los.

## Fora de escopo (intencional)

- Análise estática ou dinâmica de binários.
- Assinatura de código / verificação de certificado de arquivos.
- Integração com feeds de inteligência de ameaças.
- Suporte a Linux/macOS (a coleta de eventos é específica do Windows Event Log via
  PowerShell; ver `README.md` para o status "em estudo" de portar o restante).
- Agendamento automático de varreduras (o operador decide quando rodar `scan`).
