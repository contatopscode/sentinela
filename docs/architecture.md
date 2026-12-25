# Arquitetura

## Fluxo

1. `collector.py` valida a raiz e lista arquivos Python (`python_files`), JavaScript/TypeScript (`script_files`) e `package.json` (`package_json_files`) sem escrever no repositório analisado. Diretórios excluídos são podados antes da descida, e `script_files` por ora alimenta só a varredura de segredos. As linguagens detectadas vêm de todos os caminhos não excluídos, inclusive os grandes ou binários, que ficam fora da leitura de texto.
2. O orquestrador executa o QA primeiro (a performance usa as durações do pytest) e depois segurança e performance em paralelo. O QA permanece inativo sem `--run-tests`; com ele, `analyzers/suites.py` detecta as suítes sem executar nada (`pytest` por arquivo de teste ou configuração na raiz; `npm test` por `scripts.test` em `package.json`) e o `analyzers/qa.py` as roda em sequência, pytest primeiro. A auditoria de dependências (`pip-audit` e `npm audit` sobre os manifestos listados pelo coletor) permanece inativa sem `--network-audit`.
3. Analisadores determinísticos produzem `Finding`. Ferramentas externas ausentes viram avisos, e cada processo tem timeout.
4. O limite global de achados é aplicado. O classificador fake preserva severidade e aplica regras simples de falsos positivos.
5. A integração OpenAI, quando explicitamente selecionada, mascara e limita texto, envia o lote pela SDK oficial e valida o objeto de resposta contra `DecisionBatch`.
6. O relatório pode ser Markdown, JSON ou SARIF. Trechos de evidência não são incluídos na saída SARIF.
7. `gate.py` é a fronteira entre a revisão e o código de saída. Falsos positivos ficam fora e vale a severidade da decisão; `--fail-on` reprova achado fora do baseline no limiar ou acima. Saída 0: revisão feita e gate aprovado ou desligado; 1: gate reprovado; 2: erro de uso ou operacional. Com o gate ligado, relatório truncado pelo teto de achados e varredura incompleta também reprovam (fail-closed): o coletor registra em `omitted_files` arquivos de texto acima de `SENTINELA_MAX_FILE_BYTES` ou com erro de leitura (binários continuam fora mesmo acima do limite) e em `omitted_directories` diretórios que o percurso não leu, via `onerror` do `os.walk`; o orquestrador os expõe como avisos `Arquivo não lido:` e `Diretório não lido:`. O baseline guarda id, impressão digital, analisador, regra, arquivo e linha, sem título nem evidência; a impressão digital é um hash do conteúdo (texto bruto em segredos, Bandit e SARIF, bloco de chave privada do `BEGIN` até o `END` da mesma família inclusive na própria linha, sem o texto posterior ao `END`, limitado a 512 linhas, campos visíveis nos demais), então outro conteúdo na mesma linha é achado novo. Bloco de chave acima do teto, sem fechamento ou com outro cabeçalho antes do `END` entra como aviso `Arquivo não lido:` e reprova o gate (fail-closed), sem custo quadrático com muitos cabeçalhos. O teste de binário procura byte nulo nos primeiros 8192 bytes e, em arquivo acima de `SENTINELA_MAX_FILE_BYTES`, até esse limite; binário encontrado fica fora da varredura, e arquivo acima do limite sem byte nulo na amostra entra em `omitted_files` e reprova o gate.

## Contratos

- `Finding` é produzido pelos analisadores.
- `Decision` tem severidade, falso positivo, grupo de duplicidade, confiança e estado de validação.
- `Report` combina achados, decisões, sugestões, avisos e metadados da execução; as sugestões apontam ferramentas externas pela linguagem detectada.
- `Classifier` recebe achados em lote e devolve decisões; explicações em texto livre não fazem parte do contrato.

Saídas de modelo precisam conter uma decisão para cada ID enviado, sem IDs repetidos. Após três respostas inválidas no total, os achados mantêm sua severidade original com confiança zero e estado não classificado.

## Guardrails

- Processos externos usam argumentos separados, sem shell, com timeout e ambiente mínimo; variáveis extras só por `SENTINELA_PASSTHROUGH_ENV`. Proxy e certificados vão por padrão só para a auditoria (`pip-audit` e `npm audit`); o `npm test` só os recebe se a variável estiver listada em `SENTINELA_PASSTHROUGH_ENV`. Os auditores nunca recebem `PYTHONPATH` nem `PYTHONHOME`.
- O coletor nunca segue arquivos Python simbólicos nem varre `.git`, ambientes virtuais ou `site-packages`.
- Testes do alvo precisam de autorização explícita e devem rodar em isolamento para código não confiável.
- No QA, o `npm test --prefix <pacote>` parte de um diretório temporário; o script roda no diretório do pacote, com o `.npmrc` dele. No POSIX ele roda sem entrada padrão e em um grupo de processos próprio, encerrado inteiro no timeout. No Windows, caminho com metacaracteres do `cmd.exe` não é executado.
- Os ids dos achados de suíte levam a chave dela (`pytest`, `npm`, `npm:<diretório>`). Código 5 do pytest (nenhum teste coletado) vira aviso, não falha. A saída dos testes não entra em título, evidência nem aviso: as durações por teste vêm do XML JUnit gerado pelo pytest (lido com limite de tamanho, com DTD recusado em qualquer codificação pelo expat), e uma linha impressa pelos testes não vira identificador de achado. O arquivo do achado de duração é resolvido por correspondência exata ou sufixo único (ambiguidade descarta a duração), durações acima do tempo limite da suíte são descartadas, o identificador é opaco, sem copiar nomes de teste do XML, e o XML é examinado com limite de casos (inclusive os descartados) e um índice de módulos montado uma vez; valores plausíveis ainda vêm do projeto testado, então uma duração inflada por plugin só afeta a heurística de teste lento. Falha ao iniciar a repetição preserva o `qa-failure` já observado com um aviso, e timeout na repetição vira `qa-timeout`.
- O acesso de rede a advisories requer `--network-audit`. Os auditores rodam num diretório temporário, fora do repositório; `requirements*.txt` é auditado sem pip, e `pyproject.toml` com dependência por URL, caminho ou opção do pip é ignorado. `requirements*.txt` com inclusão `-r`/`--requirement` é recusado com aviso, assim como manifesto Python ilegível ou acima do limite de leitura. Nomes de pacote e IDs de vulnerabilidade devolvidos pelos auditores que pareçam segredo (inclusive chaves com prefixo `sk-`) ou fujam do formato esperado (PYSEC, CVE, GHSA, OSV; nomes PEP 503 e npm) viram um identificador opaco com prefixo `~` e hash em `id` e `rule`, sem colidir com valores literais.
- O modo fake não usa rede nem segredo.
- As chamadas ao modelo exigem escolha explícita do provedor, chave configurada, identificador de modelo e preços por token.
- O número de achados, tamanho dos trechos, lotes, tokens de saída, timeouts e tamanho do relatório têm limites configuráveis.
- O cache armazena somente decisões locais, indexadas por hash do achado mascarado, provedor e modelo.

## Limites conhecidos

O QA só conhece pytest e `npm test`; a suíte npm não produz cobertura nem duração por teste. Um `scripts.test` de modelo, que só termina em erro, é reportado como falha. No Windows, o timeout do `npm test` pode deixar processos filhos rodando. A varredura local de segredos cobre padrões comuns e heurísticas de entropia, não todos os formatos possíveis. Laços aninhados são uma pista estrutural, não uma medição de desempenho. O limite de custo é estimado com preços fornecidos pelo usuário e pode divergir da cobrança efetiva. A avaliação atual é um conjunto curto e sintético.
