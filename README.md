<div align="center">

<img src="frontend/secscan.png" width="88" alt="">

# SecScan

**Encontra falhas de segurança em código e sites e explica, em português, como corrigir.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688?logo=fastapi&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-sem%20framework-F7DF1E?logo=javascript&logoColor=black)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
[![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-3ddc97)](LICENSE)

<img src="docs/demo.gif" width="860" alt="O SecScan varre um projeto de demonstração, mostra 16 problemas por gravidade e abre a explicação de um deles">

</div>

> **In English:** SecScan is a local application security tool for Windows. It combines Semgrep, Nuclei and OSV.dev with its own checks (secrets in Git history, Firebase and Supabase rules, website protections), then explains each finding in plain Portuguese, remembers triage decisions, compares scans and generates a client-ready report. Python, FastAPI, SQLite and vanilla JavaScript.

## O problema

Ferramentas de segurança costumam entregar uma lista longa, em inglês, para quem já é especialista. Quem desenvolve fica sem saber o que é grave, o que é alarme falso e por onde começar.

O SecScan junta várias análises num só lugar, mostra o risco e a correção de cada achado e deixa claro **o que não foi testado**. O Isaac, o robô do sistema, resume o resultado e indica o primeiro passo.

## O que ele faz

| | |
|---|---|
| **Código** | [Semgrep](https://semgrep.dev/) com `p/default`, `p/secrets` e regras próprias para senhas fixas |
| **Bibliotecas** | Falhas conhecidas no [OSV.dev](https://osv.dev), com a versão corrigida (npm, PyPI e Composer) |
| **Histórico do Git** | Chaves apagadas do arquivo que continuam nos commits |
| **Firebase e Supabase** | Regras abertas, tabelas sem RLS e segredos enviados ao navegador |
| **Site** | [Nuclei](https://github.com/projectdiscovery/nuclei), certificado, cabeçalhos, cookies, CORS e chaves no JavaScript |
| **Triagem e comparação** | Lembra alarmes falsos e mostra o que é novo ou sumiu desde a última varredura |
| **Testes guiados** | 12 roteiros manuais de permissões, pagamento e login |
| **Relatório** | Pronto para salvar em PDF, com os segredos encontrados ocultos |

<table>
<tr>
<td width="50%"><img src="docs/explicacao.png" alt="Painel que explica uma regra do Firebase aberta para qualquer pessoa"><br><b>Cada achado explicado:</b> o que é, o risco, onde está e como arrumar.</td>
<td width="50%"><img src="docs/relatorio.png" alt="Relatório de segurança com o resumo por gravidade e as análises feitas"><br><b>Relatório para o cliente:</b> resumo, cobertura e correções.</td>
</tr>
</table>

## Decisões de engenharia

- **Falha não vira "nada encontrado".** Se um motor quebra, expira ou o site bloqueia a varredura, a etapa aparece como incompleta. A comparação também não conta como resolvido o que não pôde ser testado.
- **O app se protege.** A API atende só no endereço local e confere `Host` e `Origin`, o que barra DNS rebinding e CSRF vindos de outros sites.
- **Correção automática conservadora.** Mostra a prévia, confere se o arquivo mudou, guarda um backup e recusa os casos que não sabe tratar. SQL Injection, por exemplo, só recebe orientação.
- **Achados com identidade estável.** Um alarme falso marcado hoje continua reconhecido mesmo que o código mude de linha.
- **Privacidade.** O código não é enviado a nenhum serviço. A consulta de bibliotecas manda só o nome e a versão, e dá para desligar.

```mermaid
flowchart LR
    UI[Interface<br>JavaScript] --> API[API local<br>FastAPI]
    API --> M[Motor de análise]
    M --> C[Código<br>Semgrep, OSV.dev, Git, regras de nuvem]
    M --> S[Site<br>Nuclei e verificações próprias]
    C --> R[Cobertura, triagem e comparação]
    S --> R
    R --> DB[(SQLite)]
    R --> REL[Relatório]
```

## Como executar

Precisa de Windows e Python 3.10 ou superior (testado no 3.12). Na pasta do projeto:

```powershell
cd backend
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

Depois, abra o **`SecScan.bat`**. Para encerrar, use o `SecScan-parar.bat`.

A varredura de site precisa também do Nuclei e dos templates dele (`nuclei -update-templates`). O app procura o executável no `PATH`, em `C:\nuclei` e na pasta Downloads.

Para experimentar, varra a pasta `exemplos-vulneraveis`, que tem código inseguro de propósito.

<details>
<summary><b>Configuração opcional</b></summary>

| Variável | Para quê | Padrão |
|----------|----------|--------|
| `SECSCAN_PORT` | Porta do app | `8710` |
| `SECSCAN_RULES` | Substitui todas as regras do Semgrep (lista separada por vírgula) | `p/default`, `p/secrets` e regras locais |
| `SECSCAN_TIMEOUT` | Limite da varredura de código, em segundos | `1800` |
| `SECSCAN_NUCLEI` | Caminho do `nuclei.exe` | busca automática |
| `SECSCAN_WEB_TIMEOUT` | Limite da varredura de site, em segundos | `900` |

</details>

<details>
<summary><b>O que a correção automática cobre</b></summary>

| Problema | Correção |
|----------|----------|
| Segredo fixo em Python (`NOME = "valor"`) | Troca por `os.environ["NOME"]` e adiciona `import os` se faltar |
| XSS por `\| safe` em template Jinja | Remove o `\| safe` |
| SQL Injection e demais | Só explicação e exemplo; a mudança é manual |

</details>

<details>
<summary><b>Estrutura do projeto</b></summary>

```
secscan/
├── SecScan.bat / SecScan-parar.bat   # abre e encerra o app
├── launcher.py                       # sobe a API e abre a janela
├── backend/
│   ├── app/
│   │   ├── main.py           # API FastAPI
│   │   ├── motor.py          # junta as etapas e registra a cobertura
│   │   ├── scanner.py        # Semgrep
│   │   ├── deps.py           # bibliotecas (OSV.dev)
│   │   ├── historico_git.py  # segredos nos commits
│   │   ├── nuvem.py          # regras do Firebase e Supabase
│   │   ├── site_passivo.py   # certificado, cabeçalhos, cookies, JavaScript
│   │   ├── dast.py           # Nuclei
│   │   ├── revisao.py        # triagem e comparação
│   │   ├── roteiro.py        # testes guiados
│   │   ├── relatorio.py      # relatório para o cliente
│   │   ├── ia.py             # catálogo de explicações
│   │   ├── fixer.py          # correção assistida
│   │   └── db.py             # SQLite
│   ├── rules/            # regras locais do Semgrep
│   ├── tests/
│   ├── data/             # banco e backups (gerados pelo app)
│   └── requirements.txt
├── frontend/             # HTML, CSS e JavaScript, sem build
└── exemplos-vulneraveis/ # código inseguro de propósito, para testar
```

</details>

## Testes

São 46 testes automáticos, que cobrem as análises, a API, a correção de arquivos e a migração do banco.

```powershell
cd backend
.\venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\venv\Scripts\python.exe -m unittest
```

## Limites conhecidos

- "Nada encontrado" significa que as regras atuais não acharam nada, não que o código ou o site é seguro.
- Não lê `yarn.lock`, `pnpm-lock.yaml` e outros formatos; quando os encontra, avisa na aba Cobertura.
- As regras do Firebase e do Supabase são lidas dos arquivos. O que foi mudado só no painel não aparece.
- A consulta ao OSV.dev envia o nome e a versão das bibliotecas. Dá para desligar antes de varrer.
- As regras locais de segredo olham atribuições a variáveis; não cobrem `.env`, JSON ou YAML.
- O histórico e os backups guardam trechos do seu código, inclusive segredos, em texto puro em `backend/data/`. Não compartilhe essa pasta.

## Uso responsável

Analise apenas sistemas seus ou com autorização por escrito do proprietário. No Brasil, invadir dispositivo informático é crime (Lei nº 12.737/2012). O SecScan é uma ferramenta de apoio e não substitui a análise de um especialista.

## Próximos passos

- [ ] Testes e varredura automáticos no GitHub Actions
- [ ] Leitura de `yarn.lock` e `pnpm-lock.yaml`
- [ ] Instalador para Windows

## Autor

Feito por **Lucas Rodrigues** ([@LucasRodrigues210598](https://github.com/LucasRodrigues210598)). Sugestões e problemas são bem-vindos nas [issues](https://github.com/LucasRodrigues210598/secscan/issues).

Distribuído sob a [licença MIT](LICENSE).
