# Regras para JavaScript e TypeScript

Escopo, limites e exemplos do que o Sentinela verifica em projetos JS/TS. Tudo nesta página é análise estática, exceto a seção [Tipos, lint e cobertura](#tipos-lint-e-cobertura), que executa ferramentas do projeto e exige autorização.

Um alerta pede confirmação no contexto. A ausência de alertas não prova que o código é seguro.

Cada regra marcada com ✔ tem um par `positive`/`negative` em `eval/cases/ts-*`, executado por `python eval/run_eval.py`.

## Fluxo da entrada em rotas Fastify

Parte do handler da rota e segue `request.body`, `query`, `params`, `headers` e `cookies` por atribuições, desestruturação, texto montado e chamadas a funções do projeto, inclusive em outros arquivos. O relatório mostra o caminho, por exemplo `src/server.ts:5 → src/service.ts:3`.

| Regra | Alerta quando a entrada chega a | Não alerta |
|---|---|---|
| `request-to-sql` ✔ | texto de `query`/`execute`, `sql.raw`, `unsafe`, `$queryRawUnsafe`, `$executeRawUnsafe` | parâmetros da consulta e template `` sql`...` `` |
| `request-to-shell` ✔ | `exec`/`execSync`, programa de `spawn`/`execFile`, ou argumentos deles com `shell` ligado | argumentos em lista, sem shell |
| `request-to-eval` ✔ | `eval` e `new Function` | — |
| `request-to-html` ✔ | `reply.type('text/html').send(...)` | valor passado por `DOMPurify.sanitize` |

```ts
// alerta: o texto da consulta muda com a entrada
app.get('/items', async (request) => list(request.query.sort));
const list = (sort) => db.query('SELECT id FROM items ORDER BY ' + sort);

// não alerta: só valores de uma lista fixa passam
const SORTS = ['id', 'name'];
if (!SORTS.includes(sort)) throw new Error('ordem inválida');
```

**Severidade:** alta. Média quando a entrada passou por `parse`/`safeParse` ou pelo `schema` da rota: validar o formato não garante que o valor seja inofensivo.

**O que encerra o fluxo:**

- conferência com `includes`/`has` em lista, `Set` ou `Object.keys`/`Object.values` de constantes escritos no código em `const`; lista carregada em tempo de execução, ou alterada no arquivo que a declara ou no que a usa, não conta;
- campo de um `z.object` (Zod) que só aceita `enum`, `literal`, `nativeEnum` de valores constantes, número, booleano, UUID ou lista desses tipos;
- conversão por função externa que não devolve o texto recebido, como `Number(...)`.

**Limites:**

- uma lista fixa alterada por outro arquivo, ou por uma função que a recebe como argumento, ainda é tratada como fixa;
- só Fastify, em módulos ES (`import`/`export`) e com a instância reconhecida: criada por `fastify()` ou recebida como parâmetro tipado ou por registro;
- para em chamadas que o código não resolve: dependência injetada, `require`, `this.repo` recebido no construtor, handler devolvido por uma fábrica. O estado de cada rota aparece como acompanhado, parcial ou não localizado;
- não cobre SSRF, caminho de arquivo, redirecionamento, NoSQL nem o que o banco devolve;
- `query`/`execute` só alertam com evidência de texto SQL;
- `enum` em JSON Schema do Fastify não encerra o fluxo: o alerta continua, com severidade média.

## Controle de acesso em rotas Fastify

Procura uma recusa explícita (401/403, `Unauthorized`/`Forbidden`) ou a verificação de um JWT na rota, no handler, nos hooks `onRequest`, `preParsing`, `preValidation` e `preHandler`, nos contextos pais e nos plugins que compartilham contexto (`fastify-plugin`). Um decorator só vale para as rotas que o enxergam. Rota registrada por mais de um caminho vale pelo menos protegido.

| Situação | Significado |
|---|---|
| Identificado | há recusa ou verificação de JWT no código |
| Só pelo nome | o nome do hook ou do pacote sugere controle, mas o corpo não foi lido |
| Inconclusivo | algo no caminho não pôde ser resolvido |
| Não identificado | o caminho foi lido e nenhum controle apareceu |

| Regra | Quando aparece no plano de ação | Severidade |
|---|---|---|
| `fastify-missing-access-control` ✔ | rota de escrita (`POST`, `PUT`, `PATCH`, `DELETE`, `ALL`) sem controle identificado | média se outras rotas do projeto têm controle; informativa se nenhuma tem ou se o caminho parece público (login, webhook, health) |
| `fastify-object-access` ✔ | rota de escrita autenticada, com parâmetro no caminho, sem papel identificado e sem uso da identidade no handler | informativa |
| `fastify-body-contract` ✔ | corpo lido sem schema nem `parse` localizado | informativa |

**Limites:** um controle identificado não prova que a regra está correta, que cobre o papel certo ou que o objeto pertence ao usuário. Esses itens ficam no plano de ação como revisão manual e não alteram o gate.

## Regras estruturais

Olham um trecho por vez, em qualquer arquivo JS/TS, sem seguir a origem do valor.

| Regra | Alerta | Severidade |
|---|---|---|
| `dynamic-eval` ✔ | `eval` ou `new Function` com valor que não é literal | alta |
| `shell-injection` ✔ | `exec`/`execSync` com comando interpolado | alta |
| `sql-interpolation` ✔ | texto SQL interpolado em `query`, `execute`, `raw` e similares | alta |
| `sql-raw-interpolation` ✔ | `sql.raw` com valor interpolado, fora de testes | média |
| `tls-verification-disabled` ✔ | `rejectUnauthorized: false` ou `NODE_TLS_REJECT_UNAUTHORIZED = 0` | alta |
| `cors-any-origin` ✔ | origem irrestrita com `credentials: true` | alta |
| `jwt-unsigned-algorithm` ✔ | `algorithms` com `none` ou `algorithm: 'none'` | alta |
| `unsafe-html` ✔ | `innerHTML`, `outerHTML` ou `dangerouslySetInnerHTML` com valor sem sanitização visível | média |
| `empty-catch`, `await-in-loop`, `high-cyclomatic-complexity` | catch vazio, `await` em laço, complexidade acima de 15 | conforme a regra |

Uma mesma linha pode ter um alerta estrutural e um de fluxo: o primeiro descreve o trecho; o segundo, que a entrada chega até ele.

## Tipos, lint e cobertura

Ligados por `--check` (repetível), `SENTINELA_CHECKS` ou pelas opções da interface. **Executam código do projeto** (configurações, plugins e testes): use só em projeto confiável ou isolado.

| Verificação | Comando | Detectada por | Achados |
|---|---|---|---|
| `typecheck` | `tsc --noEmit` | `tsconfig.json` ao lado de um `package.json` | `type-error`, um por arquivo |
| `lint` | `eslint .` | `eslint.config.*`, `.eslintrc*` ou `eslintConfig` no `package.json` | `lint-error`, um por arquivo, só para erros |
| `coverage` | `vitest run --coverage` ou `jest --coverage` | configuração ou dependência declarada | `coverage-failure` e `uncovered-file` |

Situações no relatório e na interface: concluída sem erros, encontrou erros, tempo esgotado, sem resultado, indisponível e não habilitada. Comando detectado e não autorizado aparece como "Não habilitada".

**Limites:**

- usa só o que está em `node_modules`; nada é instalado nem baixado. Vitest precisa de `@vitest/coverage-v8` ou `@vitest/coverage-istanbul`;
- o texto das ferramentas não entra no relatório: só arquivo, linha, código da regra e contagens;
- os resultados do Sentinela vão para uma pasta temporária, mas a ferramenta pode manter o próprio cache em `node_modules`, e testes ou plugins podem gravar o que quiserem;
- a cobertura mede os arquivos que os testes carregam. Arquivo nunca importado não aparece, salvo se o projeto o incluir na configuração;
- `uncovered-file` aponta arquivo alterado no Git sem nenhuma linha coberta; não há porcentagem mínima;
- outras ferramentas (Biome, `node --test`, Mocha) não são reconhecidas.
