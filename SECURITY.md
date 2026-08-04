# Política de Segurança

## Versões suportadas

Este é um projeto de portfólio/estudo com uma única linha de
desenvolvimento (`main`). Não há versões antigas mantidas em paralelo —
apenas a versão mais recente em `main` recebe correções.

| Versão | Suportada |
| ------ | --------- |
| `main` | Sim       |

## Como reportar uma vulnerabilidade

Se você encontrar uma vulnerabilidade de segurança neste projeto, por
favor **não abra uma issue pública**. Use a aba "Security" do repositório
no GitHub ("Report a vulnerability") para abrir um aviso privado, ou entre
em contato diretamente com o autor pelo e-mail listado no perfil do GitHub
[@alucarddocaps](https://github.com/alucarddocaps).

Ao reportar, inclua:

- passos para reproduzir o problema;
- impacto esperado (o que um atacante ou um uso indevido conseguiria
  fazer);
- versão/commit em que o problema foi observado.

### O que NUNCA enviar em um relatório

Nunca inclua no relatório (nem em anexos, nem em capturas de tela):

- chaves de API, tokens ou qualquer segredo real;
- dados pessoais reais (nomes, e-mails, telefones, endereços, caminhos de
  arquivo de uma máquina real);
- conteúdo real de um relatório gerado contra um diretório de produção.

Se a vulnerabilidade envolve exposição de dado sensível, descreva o tipo
de dado exposto e onde no código isso acontece, sem colar o valor real.

## Limites de segurança atuais (por design)

Este projeto é uma ferramenta de linha de comando local, single-user, sem
servidor de rede e sem autenticação, por decisão de escopo — não por
descuido. Isso significa que, hoje:

- **Não há controle de acesso próprio.** O programa roda com os
  privilégios da conta do sistema operacional que o invoca; qualquer
  processo com os mesmos privilégios dessa conta tem o mesmo acesso aos
  arquivos e ao banco local que o programa tem.
- **Não há criptografia em repouso.** O SQLite local
  (`data/integrity.db`) não é criptografado nem assinado — ver
  [docs/threat-model.md](docs/threat-model.md), seção "Modelo de
  confiança".
- **A coleta de eventos do Windows usa `subprocess` para invocar
  `powershell.exe`.** A lista de argumentos é sempre explícita (nunca
  `shell=True`, nunca concatenação de string vinda de entrada externa) e
  tem timeout de 30 segundos, mas o programa depende da integridade do
  próprio `powershell.exe` do sistema.
- **A ferramenta nunca deve rodar com privilégios administrativos como
  padrão.** Ela funciona com a conta comum do usuário; privilégio elevado
  só amplia o alcance de leitura de alguns logs (ex.: `Security`) e não é
  necessário para a maior parte do uso.

Essas limitações estão detalhadas, com mitigação e verificação, em
[docs/threat-model.md](docs/threat-model.md).

## Isto não é uma garantia de prontidão para produção

Este projeto é um estudo de portfólio. Ele segue boas práticas de
segurança defensiva (SQL parametrizado, `subprocess` sem `shell=True`,
escape de HTML em relatórios, nenhuma coleta de credencial/dado de
navegador/variável de ambiente, sem segredos versionados), mas **não
passou por auditoria de segurança profissional nem por teste de
penetração**, e não deve ser tratado como pronto para produção ou para
substituir uma ferramenta de EDR/resposta a incidentes real sem uma
revisão adicional própria do ambiente onde seria implantado.
