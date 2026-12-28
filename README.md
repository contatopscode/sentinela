# Sentinela

[![CI](https://github.com/contatopscode/sentinela/actions/workflows/ci.yml/badge.svg)](https://github.com/contatopscode/sentinela/actions/workflows/ci.yml) [![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue.svg)](LICENSE) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)

O Sentinela revisa projetos Python com verificações determinísticas de QA, segurança e performance. Em projetos JavaScript e TypeScript faz a varredura de segredos, aplica regras estruturais sem executar o código (eval, comandos de shell e SQL montados por interpolação, TLS desativado, CORS irrestrito, HTML sem sanitização, catch vazio, `await` em laço e complexidade acima de 15) e, em rotas Fastify, segue a entrada da requisição entre arquivos até SQL, comandos, `eval` e HTML e procura controles de acesso. Com autorização explícita, roda o script `test` do `package.json`, a verificação de tipos, o lint e a cobertura do projeto, e audita as dependências. Escopo, limites e exemplos estão em [docs/regras-js-ts.md](docs/regras-js-ts.md). Um classificador opcional só prioriza achados produzidos por essas ferramentas; o modo `fake` é o padrão e funciona sem chave ou acesso a provedor de modelos.

## Instalação

Requer Python 3.11 ou superior. O pacote se chama `sentinela-review` e **ainda não está no PyPI**;
o comando é `sentinela`.

```bash
python -m pip install "sentinela-review[analysis] @ git+https://github.com/contatopscode/sentinela.git"
sentinela --help
```

O guia [Instalação, CI e código não confiável](docs/instalacao.md) traz o passo a passo, os erros
comuns e o comando para revisar um projeto desconhecido em um container isolado.

A partir do código-fonte:

```bash
python -m pip install -e ".[analysis]"
```

Para desenvolver, instale também as ferramentas de qualidade e testes:

```bash
python -m pip install -e ".[dev,openai]"
```

Para habilitar a integração OpenAI, instale o extra opcional `openai`. O identificador do modelo e os preços atuais por mil tokens são configurados por ambiente; nenhum nome de modelo ou endpoint é fixado no código.

## Uso

```bash
# Análise estática local; não executa os testes do projeto analisado
sentinela review /caminho/do/projeto

# Autoriza explicitamente executar testes do projeto analisado
sentinela review /caminho/do/projeto --run-tests

# Autoriza explicitamente tipos (tsc), lint (ESLint) e cobertura (Vitest ou Jest) do projeto JS/TS
sentinela review /caminho/do/projeto --check typecheck --check lint --check coverage

# Autoriza explicitamente consultar a rede para auditar dependências
sentinela review /caminho/do/projeto --network-audit

# Saídas para terminal, integração contínua ou ferramentas SARIF
sentinela review /caminho/do/projeto --format json
sentinela review /caminho/do/projeto --format sarif

# Avaliação local, sem rede e com o classificador fake
sentinela eval

# Imagem não privilegiada; monte o alvo somente para leitura
docker build -t sentinela .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/workspace:ro" sentinela
```

Executar os testes significa executar código do repositório analisado. Use isolamento, como um container, ao revisar código não confiável. O Sentinela não altera esse repositório. Com `--run-tests` o Sentinela roda `pytest` em projeto Python e `npm test` em cada `package.json` com `scripts.test`. O `npm test` executa o comando que o projeto declarou (inclusive `pretest` e `posttest`), com o `.npmrc` do pacote valendo, e `--exclude` não filtra o que esse comando lê por dentro. A auditoria de dependências é opcional, acessa a rede e só roda com `--network-audit`. Código de teste pode realizar operações próprias; rode-o em ambiente isolado.

Ferramentas externas recebem um ambiente mínimo (`PATH`, `HOME`, locale e diretórios temporários): chaves como `OPENAI_API_KEY` ou `GITHUB_TOKEN` não são repassadas por variável de ambiente ao código analisado. Se os testes do alvo precisarem de alguma variável, autorize-a por nome em `SENTINELA_PASSTHROUGH_ENV` (lista separada por vírgulas). Proxy e certificados são repassados por padrão só à auditoria (`pip-audit` e `npm audit`); o `npm test` só os recebe se a variável for listada em `SENTINELA_PASSTHROUGH_ENV`. Os auditores não recebem `PYTHONPATH` nem `PYTHONHOME`, nem por `SENTINELA_PASSTHROUGH_ENV`.

### Tipos, lint e cobertura em JavaScript e TypeScript

`--check typecheck|lint|coverage` (repetível) ou `SENTINELA_CHECKS` (lista separada por vírgulas) executa o `tsc`, o ESLint e o Vitest ou Jest já instalados em `node_modules`; nada é baixado. Esses comandos carregam configurações, plugins e testes do projeto, portanto executam código dele: valem os mesmos cuidados do `--run-tests`. Eles não recebem proxy nem chaves, e a saída deles não entra no relatório, só arquivo, linha, código da regra e contagens.

A seção "Comandos da revisão" do Markdown, o campo `checks` do JSON e do SARIF e a interface local mostram cada comando detectado, inclusive o `npm test`, como concluído sem erros, com erros, com tempo esgotado, sem resultado, indisponível ou não habilitado. Ferramenta ausente, falha ao executar e timeout também viram aviso.

### Auditoria de dependências

`--network-audit` (o nome antigo `--network-pip-audit` continua aceito) audita os manifestos encontrados no repositório:

- `requirements*.txt`, com `pip-audit` em modo congelado (`--no-deps --disable-pip`): sem pip e sem executar código do repositório. Só versões fixadas com `==`; dependência editável ou por URL é ignorada com aviso, e uma dependência sem versão fixada faz o arquivo inteiro falhar com aviso. Arquivo com inclusão por `-r`/`--requirement` não é auditado (aviso), porque o modo congelado não resolve inclusões.
- `pyproject.toml` com `[project].dependencies`: o `pip-audit` resolve as dependências declaradas com pip em um venv temporário, sem instalar o projeto analisado. A resolução pode construir pacotes de terceiros distribuídos só como código-fonte, o que executa o código deles. Arquivo com dependência por URL, caminho ou opção do pip não é auditado.
- `package-lock.json`, com `npm audit` para cada um. O `npm` lê o `.npmrc` do diretório auditado (registry, proxy, `strict-ssl`): em repositório não confiável, use um ambiente sem credenciais do npm.

Ferramenta ausente, falha, timeout, resposta inválida e manifesto Python ilegível ou acima do limite de leitura viram avisos no relatório e não interrompem a revisão. Cada achado aponta para o manifesto de origem.

No Markdown, prováveis falsos positivos aparecem agrupados por regra; use `--show-false-positives` para listá-los. JSON e SARIF sempre trazem todos os achados.

Ambientes virtuais, `node_modules`, caches e `.git` ficam fora da análise. Para ignorar outros diretórios, use `--exclude CAMINHO` (repetível) ou `SENTINELA_EXCLUDE` (lista separada por vírgulas). Um nome simples vale em qualquer nível; um caminho com `/` é comparado a partir da raiz.

### Bloqueio e baseline

Por padrão a revisão só informa e sai com código 0. `--fail-on SEVERIDADE` (`critical`, `high`, `medium`, `low` ou `info`) reprova a execução quando há achado novo com essa severidade ou maior:

```bash
sentinela review . --write-baseline base.json            # grava os achados atuais
sentinela review . --fail-on high --baseline base.json   # reprova só o que for novo
```

- `SENTINELA_FAIL_ON` e `SENTINELA_BASELINE` fazem o mesmo por ambiente; a opção vence a variável, e `--fail-on none` desliga o bloqueio.
- Códigos de saída: `0` revisão feita e gate aprovado (ou desligado); `1` há achado novo; `2` erro de uso ou operacional (caminho, configuração, baseline ilegível ou acima de `SENTINELA_MAX_FILE_BYTES`, falha ao gravar baseline ou SARIF).
- Achado novo é o que está fora do baseline; sem baseline, todos contam. Achado marcado como falso positivo pelo classificador não bloqueia.
- O baseline identifica cada achado pelo id e por uma impressão digital do conteúdo (hash; nunca o texto do segredo); em chave privada, o bloco entra no hash do `BEGIN` até o `END` da mesma família (inclusive chave de uma linha, sem o texto posterior ao `END`), até 512 linhas. Várias chaves na mesma linha geram um achado por bloco, com sufixo `:2`, `:3`… a partir do segundo; na linha da chave só os marcadores `BEGIN` e `END` são mascarados para as demais regras, então cada segredo distinto na mesma linha (antes do `BEGIN`, depois do `END`, antes do `END` ou vários na mesma linha) tem achado próprio — os da mesma regra recebem sufixo `:2`, `:3`… no id — com impressão digital do valor que o disparou, e um placeholder antes não esconde um valor literal real. O mesmo trecho com o mesmo valor reconhecido por duas regras conta uma vez só; trechos sobrepostos com valores diferentes (como um token dentro de um valor maior) geram achados separados, cada um com o hash do seu valor. Um placeholder só é reconhecido no começo de palavra ou segmento, não no meio de um token maior, e um valor que contém token específico (AWS, GitHub) não é descartado como placeholder nem como referência (mesmo com prefixo ou símbolo como `env.`, `*`, `<` ou `{`, ou com `&` sem aspas, espaços e aspas escapadas entre aspas): o valor inteiro ganha achado próprio; parâmetros seguintes separados por `&`, `;` ou `,` ficam fora desse valor. Bloco maior, sem fechamento ou com outro `BEGIN` antes do `END` marca a varredura como incompleta e reprova o gate. Trocar um segredo por outro na mesma linha, ou o corpo de uma chave privada mantendo o cabeçalho, conta como achado novo; se a linha ou o conteúdo mudar, o achado pode voltar a bloquear.
- O arquivo guarda id, impressão digital, analisador, regra, arquivo e linha, nunca título nem evidência. `--write-baseline` prevalece sobre `--baseline` na mesma execução.
- Falha de analisador, ferramenta externa ou SARIF vira aviso no relatório e não reprova. Se o teto `SENTINELA_MAX_FINDINGS` (padrão 200) truncar o relatório, se algum arquivo de texto ficar fora da leitura (acima de `SENTINELA_MAX_FILE_BYTES` ou erro de leitura, aviso `Arquivo não lido:`) ou se um diretório não puder ser percorrido (aviso `Diretório não lido:`), o gate reprova com código 1 em vez de avaliar uma varredura incompleta: aumente o teto ou o limite de arquivo, ou reduza o ruído com `--exclude`. Binários são reconhecidos por byte nulo na amostra (primeiros 8192 bytes, ou até `SENTINELA_MAX_FILE_BYTES` em arquivo acima do limite) e ficam fora da varredura; um arquivo acima do limite sem byte nulo nessa amostra conta como texto omitido e reprova o gate.

#### Hook pre-push

Para bloquear o `git push` de um projeto analisado, crie o baseline uma vez, na raiz dele:

```bash
sentinela review . --write-baseline .git/sentinela-baseline.json
```

Depois crie o hook (se já existir um `pre-push`, acrescente o comando a ele em vez de sobrescrever, mantendo o `|| exit $?` para que um comando posterior bem-sucedido não esconda a falha do Sentinela):

```sh
cat > .git/hooks/pre-push <<'EOF'
#!/bin/sh
sentinela review . --fail-on high --baseline .git/sentinela-baseline.json || exit $?
EOF
chmod +x .git/hooks/pre-push
```

O hook roda na raiz do repositório e analisa os arquivos como estão no disco, não os commits enviados. Não inclua `--run-tests`, `--check` nem `--network-audit`: executar testes e acessar a rede não devem acontecer num gatilho automático. O que fica em `.git/` não é versionado; para versionar o baseline, use outro caminho. Em worktrees e submódulos `.git` é um arquivo, então também é preciso outro caminho.

### GitHub Action

A Action local publica um único comentário por Pull Request e o atualiza a cada execução. Em PRs de forks, sem permissão de escrita, o relatório fica apenas no resumo do job. O workflow que a chama precisa conceder apenas as permissões indicadas no plano: `contents: read` e `pull-requests: write`.

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v7
    with:
      persist-credentials: false
  - uses: contatopscode/sentinela@SHA_DO_COMMIT
```

Troque `SHA_DO_COMMIT` por um commit da `main`. Com `persist-credentials: false`, o token do checkout não fica gravado em `.git/config`, onde os testes do alvo poderiam lê-lo.

Por padrão, a Action não executa os testes do alvo nem consulta a rede para advisories. Ative essas opções deliberadamente ao usar os inputs `run-tests`, `checks` (por exemplo, `typecheck,lint`) e `audit-dependencies`. As dependências do projeto precisam estar instaladas antes. Não use `pull_request_target` para executar código de pull requests não confiáveis.

#### Code scanning (SARIF)

Com `upload-sarif: "true"`, os achados também vão para a aba **Security → Code scanning** do repositório, como alertas com linha e severidade. O job precisa de `security-events: write`. Em PRs de forks o upload é pulado. Vulnerabilidades de dependências apontam para o manifesto; achados sem arquivo entram como notificações da execução. O input `exclude` repassa diretórios a ignorar (`SENTINELA_EXCLUDE`), e o output `sarif-file` aponta o arquivo gerado.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v7
    with:
      persist-credentials: false
  - uses: contatopscode/sentinela@SHA_DO_COMMIT
    with:
      post-comment: "false"
      upload-sarif: "true"
```

Na CLI, `--sarif-output ARQUIVO` grava o SARIF junto com o relatório principal, sem repetir a análise.

## Analisadores

- **QA:** só roda testes com `--run-tests`, detectando o que o projeto declara:
  - `pytest`, quando há arquivo `test_*.py` ou `*_test.py`, ou configuração na raiz (`pytest.ini`; `[tool.pytest.ini_options]` no `pyproject.toml`; `[pytest]` ou `[tool:pytest]` no `setup.cfg` ou `tox.ini`);
  - `npm test`, para cada `package.json` com `scripts.test` preenchido. Pacote abaixo de outro que já declara o script não roda de novo, e `package.json` ilegível, inválido, acima de `SENTINELA_MAX_FILE_BYTES` ou sem o script é ignorado sem aviso. As dependências precisam estar instaladas antes (o Sentinela não roda `npm install`).

  Cada suíte que falha é repetida uma vez para identificar falha instável, e o timeout vale por suíte. Duração por teste existe só na suíte pytest. Arquivos alterados sem linhas cobertas vêm do pytest (requer `pytest-cov`) ou, em JS/TS, de `--check coverage`; as durações vêm do relatório JUnit gerado pelo pytest (o achado aponta para o arquivo coletado, com identificador opaco, e durações acima do tempo limite são descartadas), não do texto de saída. Sem suíte detectada, ou quando o pytest não coleta nenhum teste, o relatório traz um aviso. A saída dos testes não entra no relatório.

- **Segurança:** detecta padrões locais de segredos com evidência mascarada em qualquer arquivo de texto do repositório (sem declarações `.d.ts`, `.d.mts`, `.d.cts` nem `*.min.*`), incluindo formas sem aspas de `.env`, YAML e INI (`CHAVE=valor`, `chave: valor`) e de SQL (`PASSWORD 'valor'`). A evidência desses achados é só o marcador, sem o conteúdo da linha; referências e placeholders são ignorados (prefixo como `dev-` ou `test-` só conta quando o valor é uma frase de três ou mais palavras minúsculas, sem número) e, em código-fonte, valor sem aspas só conta se tiver número. Usa Bandit se instalado. `pip-audit` e `npm audit` consultam advisories apenas quando explicitamente autorizados.
- **Performance:** detecta laços aninhados como heurística, usa Radon para complexidade e mede duração de testes durante a execução QA autorizada.

Ferramentas externas ausentes não interrompem os outros analisadores; o relatório mostra avisos. Os analisadores podem ser selecionados por `SENTINELA_ANALYZERS` com uma lista separada por vírgulas (`qa,security,performance,architecture`).

### Cobertura da revisão

O relatório mostra segurança, dependências, qualidade e testes, arquitetura e performance como
**verificada**, **parcial** ou **não verificada**, com os motivos. Os estados descrevem as
verificações nativas executadas no perfil. Achados importados são agregados ao relatório sem
atribuir cobertura adicional ao perfil nativo. A matriz também está no JSON (`coverage`), no SARIF
(`runs[].properties.coverage`) e na interface local. Zero achados diz respeito às verificações
executadas. A análise de arquitetura mapeia declarações estáticas de rotas Fastify e pode ser
desativada omitindo `architecture` de `SENTINELA_ANALYZERS` na CLI.

### Plano de ação e comparação

O diagnóstico agrupa ocorrências da mesma prioridade e ordena o plano por severidade. Cada item
traz fonte, regra, arquivo e linha quando disponíveis, com evidência mascarada, impacto, correção
proposta e como validar. Sugestões de arquitetura aparecem como revisão manual. Elas ficam no
plano de ação e não alteram a política do gate.

Para comparar duas análises da mesma pasta e do mesmo perfil:

```bash
sentinela review . --save-review /tmp/sentinela-anterior.json
sentinela review . --compare-review /tmp/sentinela-anterior.json
```

O registro guarda identificadores e referências, sem trechos do código. A comparação mostra
prioridades novas, persistentes, resolvidas e não verificáveis. Para marcar um item como resolvido,
a verificação de origem precisa ter sido concluída no novo diagnóstico. A comparação mantém itens
pendentes quando a evidência da nova revisão é incompleta. O gate usa seu próprio baseline.

### Ferramentas externas e SARIF

O Sentinela agrega resultados de ferramentas que emitem SARIF 2.1.0 em vez de reimplementar regras para cada linguagem. Duas entradas:

- `--tool NOME` (repetível) ou `SENTINELA_TOOLS`, executando uma ferramenta do registro: `semgrep`, `trivy` e `ruff` (Python). É opt-in: as ferramentas precisam estar instaladas, e Semgrep e Trivy baixam regras ou bases da rede.
- `--sarif-input ARQUIVO` (repetível) ou `SENTINELA_SARIF_INPUT`, agregando um SARIF já gerado por qualquer outra ferramenta.

Cada resultado vira um achado com ferramenta, regra, arquivo, linha e severidade; supressões aceitas são descartadas. Quando a regra não declara analisador, as tags definem a área (segurança, performance ou qualidade). A mensagem passa pelo mascaramento antes de virar título e a evidência fica vazia; a máscara reconhece identificadores compostos (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`), valores sem aspas e valores entre aspas da mesma família (duplas, simples ou crase) com aspas escapadas — uma aspa escapada não encerra o valor, então o sufixo depois dela também é mascarado —, além de aspas sem fechamento, que mascaram o resto da linha, preferindo mascarar demais a vazar. URIs relativas são normalizadas, e a que aponta para fora da raiz fica só com o nome do arquivo. Ferramenta ausente, SARIF ilegível ou código de saída diferente de 0 viram aviso, sem derrubar o restante da revisão; com código de falha, a saída da ferramenta é descartada.

Adaptadores com linguagem declarada (hoje, o `ruff`) só rodam quando ela é detectada pela extensão dos arquivos; se a ferramenta habilitada não se aplica, o relatório avisa. Sem nenhuma linguagem detectada, a ferramenta pedida roda mesmo assim. Quando há ferramenta compatível com uma linguagem detectada e ainda não habilitada, o relatório a sugere, com o comando `--tool`: em `suggestions` no JSON e na seção "Sugestões" do Markdown.

O `ruff` usa a configuração do próprio repositório analisado, mas roda com `--no-cache`, `--no-fix` e `--no-fix-only`: não grava `.ruff_cache` nem aplica correções, mesmo que a configuração peça.

As exclusões (`--exclude` e `SENTINELA_EXCLUDE`) são repassadas às ferramentas de `--tool` (`--exclude` no Semgrep; `--skip-dirs` e `--skip-files` no Trivy; um `--extend-exclude` por entrada no Ruff) e também filtram os achados delas. Caracteres especiais de glob vão escapados com `\`, para valerem literalmente. Quando não há forma segura de repassar (`[` no Semgrep; vírgula ou aspas no Trivy; vírgula no Ruff; e, no Windows, qualquer entrada que precise de escape no Trivy ou no Ruff), o relatório traz um aviso: a ferramenta pode ler o caminho, embora os achados dele continuem filtrados. Os arquivos de `--sarif-input` entram como foram gerados.

Arquivos de texto acima de `SENTINELA_MAX_FILE_BYTES` (padrão 1 MiB) e arquivos binários ficam fora da varredura de segredos.

## Classificação e privacidade

`SENTINELA_CLASSIFIER` aceita `fake` (padrão) ou `openai`. O modo fake não faz chamadas externas. Para habilitar OpenAI, configure `OPENAI_API_KEY`, `SENTINELA_CLASSIFIER_MODEL`, `SENTINELA_INPUT_COST_PER_1K_USD` e `SENTINELA_OUTPUT_COST_PER_1K_USD`. Os preços devem refletir a tabela atual do provedor. `SENTINELA_MAX_COST_USD` define o teto estimado por execução. A estimativa usa o uso de tokens retornado pelo SDK e uma reserva baseada no tamanho da entrada e no limite de saída; não é uma garantia exata de cobrança.

Antes de qualquer chamada ao modelo, padrões comuns de chaves, tokens, atribuições de credenciais (inclusive entre aspas duplas, simples ou crase da mesma família, com aspas escapadas ou sem fechamento), valores sem separador a partir de 8 caracteres brutos (entre aspas — cada sequência escapada conta dois — ou tokens sem aspas com perfil de credencial) e sequências de alta entropia são mascarados. O trecho enviado é limitado por `SENTINELA_MAX_EVIDENCE_CHARS`. A resposta precisa validar contra o esquema Pydantic e conter exatamente os IDs enviados; respostas inválidas recebem até duas tentativas adicionais. Se ainda forem inválidas, os achados mantêm a severidade original e ficam marcados como não classificados.

`SENTINELA_MAX_FINDINGS`, `SENTINELA_MAX_FINDINGS_PER_CALL`, `SENTINELA_MAX_OUTPUT_TOKENS`, `SENTINELA_TOOL_TIMEOUT_SECONDS`, `SENTINELA_REQUEST_TIMEOUT_SECONDS` e `SENTINELA_MAX_REPORT_CHARS` ajustam os limites do processo e do relatório.

As decisões do modelo podem ser guardadas em cache SQLite local em `~/.cache/sentinela/decisions.sqlite3` (ou no caminho definido por `SENTINELA_CACHE_PATH`). O cache armazena decisões, não texto de código ou evidências. Não configure modo OpenAI se não quiser enviar achados já mascarados ao provedor.

## Avaliação

`eval/` contém 59 casos sintéticos de código (Python, TypeScript, SQL, YAML e `.env`), um gabarito e uma execução offline com ferramentas estáticas e o classificador fake. Na execução validada neste ambiente, os analisadores encontraram os resultados esperados nos 59 casos (precisão e cobertura do conjunto: 1,00), com custo externo zero. Latência e percentis são medidos a cada execução por `python eval/run_eval.py`.

O conjunto é pequeno e criado para validar o fluxo local; não representa uma avaliação independente de desempenho em repositórios reais nem mede qualidade de um modelo remoto. O JEV e o explicador ficaram fora desta versão: não há adaptador baseado em documentação verificada para o JEV, e o explicador é opcional no plano.

## Interface local

Com o Sentinela instalado, inicie a interface local:

```bash
python -m sentinela.local_ui
```

Abra o endereço impresso no terminal e escolha **Cadastrar projeto**. Informe um nome, o caminho
da pasta e, se necessário, uma exclusão por linha. O cadastro fica em
`~/.config/sentinela/projects.sqlite3` por padrão. Use `SENTINELA_PROJECTS_DB` para indicar outro
arquivo ou `XDG_CONFIG_HOME` para alterar a pasta de configuração.

Para analisar uma branch publicada, selecione **Repositório remoto**, cole a URL HTTPS de
clonagem do GitHub ou Forgejo, clique em **Buscar branches** e escolha a branch. O Git precisa
estar instalado. Para um repositório privado, configure o gerenciador de credenciais do Git
previamente. A análise baixa o commit mais recente da branch a cada solicitação, mostra a revisão
analisada e descarta a cópia temporária ao terminar.

A origem **Pasta local** analisa os arquivos atuais, incluindo alterações locais, sem rede.
As duas origens usam o classificador `fake`. Em **Opções da análise**, você pode informar um
SHA completo para uma origem remota, autorizar auditoria de dependências e selecionar ferramentas
externas instaladas. Testes, tipos, lint e cobertura são opcionais e disponíveis somente para
pastas locais confiáveis.
O Sentinela compara automaticamente com o último registro do mesmo projeto e perfil no SQLite
local. Na tela de resultados, **Baixar diagnóstico** salva o plano e a cobertura em Markdown.
A comparação separa as prioridades **resolvidas** (a verificação rodou de novo e não as encontrou)
das **não verificáveis** (a verificação não concluiu ou o achado foi descartado do relatório).

**Análises anteriores** lista as execuções do projeto selecionado e reabre o resultado completo de
cada uma. Ficam guardadas as 30 mais recentes por origem (pasta, ou URL e branch); mude o limite com
`SENTINELA_HISTORY_LIMIT` (1 a 1000). O resultado é gravado no mesmo SQLite, com as evidências
mascaradas, e não sai da máquina. O plano de ação e a lista de achados têm filtros por severidade e
texto; o plano também filtra por área e situação.

Use `Ctrl+C` no terminal para encerrar.
Para adicionar uma pasta só à sessão atual, passe o caminho ao iniciar, por exemplo
`python -m sentinela.local_ui . --exclude fixtures`.

A seção **Arquitetura** mapeia rotas Fastify em JavaScript/TypeScript, com seletor de módulo e
rota, locais de registro e declaração, importações relativas resolvidas, sinais de validação,
controle de acesso, destino do corpo e o caminho da entrada até operações sensíveis. Ela informa arquivos parcialmente analisados. Caminhos exibidos junto às rotas são os
declarados no código, sem inferir a composição de prefixos. A ausência de um sinal local pede
verificação de validações delegadas ou herdadas.

## Desenvolvimento

```bash
python -m pip install -e ".[dev,openai]"
pre-commit install

ruff check .
ruff format --check .
mypy src
pytest --cov=sentinela   # cobertura mínima: 80%
python eval/run_eval.py
```

O CI roda esses passos em Linux, macOS e Windows, com Python 3.11 a 3.13.

## Contribuindo

Contribuições são bem-vindas! Leia o [guia de contribuição](CONTRIBUTING.md) e o [código de conduta](CODE_OF_CONDUCT.md). Vulnerabilidades devem ser relatadas de forma privada, conforme a [política de segurança](SECURITY.md). As mudanças de cada versão estão no [CHANGELOG](CHANGELOG.md).

Veja [docs/architecture.md](docs/architecture.md) para contratos e limites. As regras do repositório estão em [AGENTS.md](AGENTS.md). O Sentinela é distribuído sob a licença [MIT](LICENSE).
