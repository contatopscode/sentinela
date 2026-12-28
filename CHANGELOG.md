# Changelog

Todas as mudanças relevantes deste projeto são registradas aqui.

O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o projeto adota o [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Não publicado]

### Segurança

- A revisão estática não executa mais programas plantados no projeto analisado quando `PATH` ou `PYTHONPATH` apontam para ele (no Windows, também pelo diretório atual).
- A Action não importa mais módulos Python do repositório revisado (um `pip/` ou `uuid.py` de um Pull Request era executado).

### Adicionado

- [Guia de instalação, CI e isolamento](docs/instalacao.md), job de CI que revisa um projeto em container sem rede, e mensagens claras para caminho inexistente e ferramenta ausente.
- Interface local: **Análises anteriores** reabre o resultado completo das execuções guardadas de cada projeto (`SENTINELA_HISTORY_LIMIT`, padrão 30), plano de ação e achados ganham filtros, e a comparação explica a diferença entre resolvidas e não verificáveis.
- Fluxo da entrada em rotas Fastify, entre arquivos, até SQL, comandos do sistema, `eval` e HTML (`request-to-sql`, `request-to-shell`, `request-to-eval`, `request-to-html`), com o caminho percorrido no achado.
- Controle de acesso por rota Fastify, com hooks herdados, plugins e decorators: prioridades `fastify-missing-access-control` e `fastify-object-access`, para revisão manual.
- Regras `jwt-unsigned-algorithm`, `sql-raw-interpolation` e `new Function` em `dynamic-eval`.
- `--check typecheck|lint|coverage` (ou `SENTINELA_CHECKS`, ou input `checks` da Action) executa `tsc`, ESLint e Vitest/Jest do projeto analisado, só com autorização.
- Situação de cada comando detectado (concluído, com erros, tempo esgotado, sem resultado, indisponível, não habilitado) no Markdown, no JSON, no SARIF e na interface local.
- [Documentação das regras JS/TS](docs/regras-js-ts.md) com escopo, limites e exemplos; eval ampliado para 59 casos, com pares positivo e negativo.
- Regras estruturais para JavaScript e TypeScript; o mapa de rotas reconhece `parse(schema, req.body)`.
- Gatilho de bloqueio: `--fail-on` (ou `SENTINELA_FAIL_ON`) faz o `review` sair com código 1 quando há achado novo com a severidade mínima, sem contar falsos positivos; com o gate ligado, relatório truncado por `SENTINELA_MAX_FINDINGS` e varredura incompleta também reprovam (fail-closed): arquivo de texto acima de `SENTINELA_MAX_FILE_BYTES` ou com erro de leitura e diretório que o percurso não conseguiu ler (via `onerror` do `os.walk`). Binários são reconhecidos por byte nulo nos primeiros 8192 bytes e, em arquivo acima do limite, até `SENTINELA_MAX_FILE_BYTES`; sem byte nulo nessa amostra, o arquivo acima do limite conta como texto omitido e reprova. O padrão continua sendo sair com 0.
- Baseline de achados conhecidos: `--write-baseline` grava os achados atuais (sem título nem evidência) e `--baseline` (ou `SENTINELA_BASELINE`) os desconsidera no bloqueio. Cada entrada guarda id e uma impressão digital por hash do conteúdo (o valor do segredo que casou a regra em segredos, o bloco da chave privada do `BEGIN` até o `END` da mesma família, inclusive chave de uma linha, sem o texto posterior ao `END`, limitado a 512 linhas), então substituir um segredo na mesma linha ou o corpo de uma chave vira achado novo sem guardar o valor em texto; cada segredo distinto na mesma linha gera um achado próprio (sufixo `:2`, `:3`… no id quando é a mesma regra; o mesmo trecho com o mesmo valor reconhecido por duas regras conta uma vez só, e trechos sobrepostos com valores diferentes, como um token dentro de um valor maior, geram achados separados com o hash do próprio valor), várias chaves na mesma linha geram um achado por bloco (sufixo `:2`, `:3`… no id), segredo na mesma linha dos marcadores (antes do `BEGIN`, depois do `END` ou antes do `END`) tem achado próprio e um placeholder antes não esconde um valor literal real (placeholder só é reconhecido no começo de palavra ou segmento, não no meio de um token maior, e valor que contém token específico (AWS, GitHub) não é descartado como placeholder nem como referência, mesmo com prefixo ou símbolo como env., * ou <, a captura entre aspas aceita espaços e aspas escapadas da mesma família, e o valor sem aspas aceita separador inicial (&, ; ou ,) sem engolir parâmetros seguintes), a deduplicação usa cursor e merge linear por valor, sem custo quadrático com milhares de segredos intercalados na mesma linha, e bloco maior, sem fechamento ou com outro `BEGIN` antes do `END` marca a varredura como incompleta e reprova o gate. Baseline ausente ou inválido é erro, com código 2.
- Receita de hook `pre-push` no README para projetos analisados, preservando o código de falha com `|| exit $?` inclusive quando acrescentada a um hook existente.
- QA agnóstico de linguagem: `--run-tests` detecta e roda o que o projeto declara, `pytest` (arquivo `test_*.py`/`*_test.py` ou configuração na raiz) e `npm test` (cada `package.json` com `scripts.test`, sem repetir pacotes abaixo de outro que já o declara). Achados da suíte npm apontam para o `package.json`, e não há cobertura nem duração para ela.
- Auditoria de dependências para Python (`requirements*.txt` em modo congelado, sem executar pip, e `pyproject.toml` com `[project].dependencies`) e Node (`package-lock.json`, com `npm audit`), ativada por `--network-audit` (`--network-pip-audit` continua aceito). Os achados apontam para o manifesto, e falha, timeout ou ferramenta ausente viram aviso.
- Na auditoria de dependências, `requirements*.txt` com inclusão `-r`/`--requirement` é recusado com aviso (o modo congelado não a lê), manifesto Python ilegível ou acima do limite de leitura gera aviso, os auditores não recebem `PYTHONPATH` nem `PYTHONHOME`, e nomes de pacote e IDs de vulnerabilidade vindos deles que pareçam segredo ou fujam do formato esperado (PYSEC, CVE, GHSA, OSV; nomes PEP 503 e npm) viram um identificador opaco com prefixo `~` e hash, sem colidir com valores literais.
- Opção `--exclude` (repetível) e variável `SENTINELA_EXCLUDE` (lista separada por vírgulas) para ignorar diretórios.
- Novas exclusões padrão: `node_modules`, `.tox`, `.nox`, `.eggs`, caches de ferramentas e `.claude/worktrees`.
- Eval ampliado de 12 para 22 casos (segredos, SQL, YAML, TLS, controles negativos e regressão de exclusões), com métricas por regra.
- Primeiro suporte a JavaScript e TypeScript: o coletor lista essas fontes (sem `.d.ts` nem `*.min.*`) e a varredura de segredos passa a cobri-las. Há 3 casos novos no eval (25 no total).
- Exclusões padrão para artefatos de front-end: `.next`, `.nuxt`, `.svelte-kit` e `.turbo`.
- Integração com o code scanning do GitHub: inputs `upload-sarif` e `exclude` e output `sarif-file` na Action, além de um workflow que revisa o próprio repositório.
- Opção `--sarif-output` para gravar o SARIF junto com o relatório principal.
- Coletor agnóstico de linguagem: a varredura de segredos passa a olhar qualquer arquivo de texto (binários, declarações `.d.ts` e `*.min.*` ficam fora), com teto por arquivo em `SENTINELA_MAX_FILE_BYTES`; o contexto registra as linguagens detectadas.
- Regras `credential-literal` e `sql-credential`: detectam segredo em forma literal sem aspas (`CHAVE=valor` em `.env`, `chave: valor` em YAML/INI) e em SQL (`PASSWORD 'valor'`). Referências (`${VAR}`, `$VAR`, `os.environ`, `process.env.X`), placeholders conhecidos (como `changeme`, `sample`) e caminhos ficam de fora para não gerar ruído. Prefixo de ambiente (`dev`, `test`, `local`, `ci`, `demo`) só descarta o valor quando ele é uma frase de três ou mais palavras minúsculas e sem número (`dev-owner-password`); o valor não precisa ter número. Em código-fonte e Markdown, valor sem aspas só conta se tiver número, e nome de campo entre aspas (`"refresh_token"`) é ignorado. Quatro casos novos no eval (29 no total).
- Agregador de SARIF 2.1.0: `--sarif-input ARQUIVO` agrega um SARIF de qualquer ferramenta e `--tool NOME` (opt-in, registro com `semgrep` e `trivy`) executa ferramentas que o emitem. Mensagens externas passam por mascaramento de texto livre (inclusive identificadores compostos como `DB_PASSWORD` e valores sem aspas), e falha de ferramenta ou SARIF ilegível vira aviso. As ferramentas de `--tool` recebem as exclusões do coletor (caracteres de glob escapados; entrada que não pode ser repassada com segurança gera aviso no relatório), só o código de saída 0 é aceito, URIs relativas ficam contidas na raiz e `security-severity` inválido é ignorado.
- Adaptador `ruff` (Python) em `--tool`, e sugestões no relatório (JSON e seção "Sugestões" do Markdown) de ferramentas compatíveis com a linguagem detectada e não habilitadas. Ferramenta habilitada que não se aplica ao repositório agora gera aviso em vez de ser ignorada em silêncio. O `ruff` recebe as exclusões escapadas (entrada com vírgula gera aviso) e roda com `--no-cache`, `--exit-zero`, `--no-fix` e `--no-fix-only`, sem escrever no repositório analisado. A detecção de linguagem usa todos os caminhos não excluídos, sem depender do limite de leitura de texto.

### Alterado

- Com `--run-tests`, o pytest só roda quando há teste ou configuração de pytest; sem nenhuma suíte, o relatório avisa. O código 5 do pytest (nenhum teste coletado) vira aviso em vez de falha.
- Os ids dos achados de suíte passam a incluir a suíte (ex.: `qa-failure:pytest`), os títulos deixam de citar Python e pytest, e os avisos de `pytest` e `pytest-cov` ausentes só aparecem quando há suíte pytest.
- `npm test` não recebe proxy nem certificados por padrão (só a auditoria os recebe; listar a variável em `SENTINELA_PASSTHROUGH_ENV` ainda a repassa) e, no timeout, encerra também os processos filhos (POSIX). As durações por teste vêm do relatório JUnit gerado pelo pytest (DTD recusado em qualquer codificação), não do texto de saída; o achado de duração aponta para o arquivo coletado com identificador opaco, sem copiar nomes de teste do XML, com arquivo resolvido por correspondência exata ou sufixo único, durações acima do tempo limite descartadas e limite de casos examinados no XML; repetição que não consegue iniciar preserva o `qa-failure` com aviso, e timeout na repetição vira `qa-timeout`.
- O mascaramento reconhece chaves com prefixo `sk-`: nomes de pacote e identificadores nesse formato viram identificador opaco na auditoria de dependências, e o valor não aparece no JSON, no SARIF nem no texto enviado ao classificador.
- A evidência dos achados de segredo da varredura local passa a ser só o marcador `[SEGREDO:mascarado]`: o resto da linha podia carregar pedaço do valor para o relatório e para o classificador.
- O coletor poda os diretórios excluídos antes de descer neles, em vez de listar tudo e filtrar depois, o que acelera repositórios com `node_modules`.
- SARIF passa a incluir `$schema`, versão da ferramenta, descrições e ajuda das regras, `ruleIndex`, tags e `security-severity` nas regras de segurança. Achados sem arquivo viram notificações da execução, e achados de arquivo inteiro apontam para a linha 1.

### Corrigido

- O `pip-audit` rodava sem alvo e auditava o ambiente do próprio Sentinela; agora audita os manifestos do repositório analisado.
- A saída do `pip-audit` 2.x (objeto com `dependencies`) era lida como lista e derrubava o analisador de segurança.
- Timeout e erro do `pip-audit` eram silenciados, e a mesma vulnerabilidade podia aparecer repetida.
- Exclusões passam a valer só sobre o caminho relativo à raiz analisada; antes, uma pasta `venv` acima do projeto fazia todos os arquivos serem ignorados.
- O Bandit recebe as mesmas exclusões do coletor; antes varria a raiz inteira.
- `sentinela eval` explica que o eval só existe em um clone do repositório, em vez de falhar com erro de arquivo.
- Segredo não vaza mais no relatório: o título que o Bandit devolve e o resto da linha da evidência passam pelo mascaramento do projeto. Antes, uma senha embutida aparecia no Markdown, no JSON e no SARIF, e a GitHub Action publicava o Markdown como comentário de PR.
- O teto de achados ordena por severidade antes de truncar. Antes, a janela era preenchida pelo analisador mais rápido e os achados graves eram descartados: com o teto em 12, o relatório mostrava 12 achados informativos e nenhum dos 18 graves.
- O classificador `fake` só marca exemplo pelo caminho do arquivo. Procurar a palavra na evidência descartava segredos reais, por exemplo um valor que contém `EXAMPLE`.
- O Radon recebe as mesmas exclusões do coletor. Antes varria `node_modules`, `.git` e ambientes virtuais e reportava achados em arquivos que o resto do Sentinela já considerava fora.
- Erro de rede, limite de taxa ou status do provedor do modelo sai como `sentinela: ...` com código 2, em vez de traceback cru.
- Cache hit não consome o teto de custo: um lote inteiro servido do cache não custa dinheiro e não pode ser cortado pelo orçamento.
- A chave do cache cobre todo o texto enviado ao provedor. Com `SENTINELA_MAX_EVIDENCE_CHARS` acima de 1000, dois achados que só diferem depois desse limite podiam compartilhar a mesma decisão.
- O fallback do classificador devolve o ID original do achado, e não o ID redigido enviado ao provedor.
- `--exclude` alcança um arquivo pelo nome, e não só um diretório; antes `--exclude setup.py` não tinha efeito nenhum.
- A repetição da suíte QA para caçar teste instável roda só com o tempo restante da etapa, e não com um timeout inteiro novo.
- `sentinela` sem comando mostra o uso e sai com código 2, em vez de imprimir nada e parecer que a revisão foi feita.
- Analisador desconhecido vira mensagem de erro, e não `KeyError` cru.
- O mascaramento de texto livre tratava a aspa escapada como fechamento: em um valor como `"início\" sufixo"`, o sufixo depois da aspa escapada ficava exposto no título de achado SARIF e no texto enviado ao classificador. Agora aspas escapadas da mesma família (duplas, simples e crase) fazem parte do valor, e a regra sem separador ("hardcoded password 'valor'") também mascara o valor completo e tokens sem aspas com perfil de credencial após o nome. Aspas sem fechamento mascaram o resto da linha, o mínimo de 8 caracteres da regra sem separador conta caracteres brutos (cada sequência escapada ocupa dois), e o `mask_text` aplica as mesmas regras de texto livre (inclusive crases, nomes delimitados com espaço e nomes curtos encadeados).

## [0.2.0] - 2026-11-20

### Adicionado

- `SENTINELA_PASSTHROUGH_ENV` para autorizar, por nome, variáveis repassadas às ferramentas externas.
- Opção `--show-false-positives` para listar cada provável falso positivo no relatório Markdown.
- Tabela de contagem por severidade no relatório Markdown.
- Licença MIT, guia de contribuição, política de segurança, código de conduta e templates de issue e pull request.
- CI em Linux, macOS e Windows com Python 3.11 a 3.13, cobertura mínima de 80% e verificação do pacote.
- Workflow de release com publicação no PyPI por trusted publishing.
- Dependabot e configuração de pre-commit.
- Marcador `py.typed` para consumidores com verificação de tipos.

### Alterado

- O pacote passa a ser distribuído no PyPI como `sentinela-review`; o comando e o módulo continuam `sentinela`.
- Ferramentas externas recebem um ambiente mínimo; credenciais do processo pai não chegam mais ao código analisado.
- Prováveis falsos positivos aparecem agrupados por regra no relatório Markdown.
- A GitHub Action mantém um único comentário por pull request e não falha em PRs de forks.

### Corrigido

- Caminhos dos achados no formato POSIX também no Windows (SARIF, falsos positivos e arquivos alterados no QA).

## [0.1.0] - 2026-11-19

### Adicionado

- Primeira versão: analisadores de QA, segurança e performance, classificador `fake` e OpenAI opcional, relatórios Markdown, JSON e SARIF, avaliação offline e GitHub Action.

[Não publicado]: https://github.com/contatopscode/sentinela/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/contatopscode/sentinela/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/contatopscode/sentinela/releases/tag/v0.1.0
