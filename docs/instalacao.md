# Instalação, CI e código não confiável

## Instalar

Requisitos: Python 3.11 ou superior e Git. O pacote **ainda não está no PyPI**: instale pelo
GitHub.

```bash
python3 --version                 # precisa ser 3.11 ou superior
python3 -m venv ~/.venvs/sentinela
~/.venvs/sentinela/bin/python -m pip install "sentinela-review[analysis] @ git+https://github.com/contatopscode/sentinela.git"
~/.venvs/sentinela/bin/sentinela version
```

No Windows, o executável fica em `Scripts\sentinela.exe`. Para uma instalação reproduzível,
acrescente `@SHA_DO_COMMIT` ao fim do endereço Git.

Instale **fora** do projeto que será analisado: o ambiente do Sentinela é sempre confiável, e uma
instalação dentro do projeto deixa quem altera o projeto alterar também as ferramentas. O extra `analysis` traz Bandit, Radon,
pip-audit e pytest; sem ele a revisão roda, marca essas verificações como indisponíveis e avisa
o que falta.

Confira com um projeto:

```bash
~/.venvs/sentinela/bin/sentinela review /caminho/do/projeto
```

A seção "Cobertura da revisão" do relatório diz o que foi e o que não foi verificado.

### Problemas comuns

| Mensagem | O que fazer |
|---|---|
| `No matching distribution found for tree-sitter` | O Python é anterior a 3.11. |
| `Ferramenta opcional ausente: bandit` (ou `radon`) | Reinstale com `[analysis]`. |
| `... está dentro do projeto analisado e foi ignorada` | Instale a ferramenta fora do projeto. |
| `O caminho não existe` | Confira o caminho passado ao `review`. |
| `Arquivo não lido:` | Aumente `SENTINELA_MAX_FILE_BYTES` ou exclua o arquivo. |

## Integração contínua

Códigos de saída: `0` aprovado, `1` achado novo (com `--fail-on`), `2` erro de uso ou de
configuração. Veja [Bloqueio e baseline](../README.md#bloqueio-e-baseline).

### GitHub Actions

```yaml
permissions:
  contents: read
  pull-requests: write

jobs:
  sentinela:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: contatopscode/sentinela@SHA_DO_COMMIT
```

Troque `SHA_DO_COMMIT` por um commit da `main`. A Action não bloqueia o merge por severidade;
para isso, use a linha de comando abaixo.

### Outros sistemas de CI

Em um job com Python 3.11 ou superior e Git, fora da pasta do projeto revisado:

```bash
python -m venv "$HOME/sentinela"
"$HOME/sentinela/bin/python" -m pip install "sentinela-review[analysis] @ git+https://github.com/contatopscode/sentinela.git@SHA_DO_COMMIT"
"$HOME/sentinela/bin/sentinela" review "$PASTA_DO_PROJETO" --fail-on high
```

Se o job já começa dentro do repositório revisado, use `python -I -m venv` e
`python -I -m pip`: sem o `-I`, uma pasta `venv/` ou `pip/` do próprio repositório seria
executada no lugar do módulo.

## Código não confiável

A revisão padrão não executa o projeto: programas dele, `PATH` ou `PYTHONPATH` relativos
apontando para ele são ignorados. `--run-tests` e `--check` **executam o código** e anulam essa
proteção; não os use em código que você não confia, fora de um ambiente descartável.

A proteção vale contra o que o **conteúdo do projeto** controla. Ela não cobre uma máquina já
preparada para carregar código dele: o projeto instalado no Python do usuário (inclusive com
`pip install -e`) ou links e arquivos `.pth` criados fora do projeto que levam para dentro. Na
dúvida, use o container.

Para revisar um projeto desconhecido, rode em um container sem rede, sem escrita e sem
privilégios:

```bash
git clone https://github.com/contatopscode/sentinela.git
docker build -t sentinela sentinela
docker run --rm \
  --network none --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 1g \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=/caminho/do/projeto,dst=/workspace,readonly" \
  sentinela > relatorio.md
```

Limites dessa imagem: ela traz Python e o extra `analysis`, sem Node, Semgrep nem Trivy, e sem
Git (a revisão aparece como "Arquivos locais"). O relatório vai para a saída padrão. O
isolamento é o do Docker; para código hostil, use uma máquina descartável.

A interface local, iniciada com `python -m`, inclui o diretório atual nos imports do Python.
Não a inicie de dentro de um projeto não confiável, ou use `python -P -m sentinela.local_ui`.
