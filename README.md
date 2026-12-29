# 🔐 SecScan MVP

**SecScan MVP** é uma ferramenta de análise de segurança de código (AppSec) desenvolvida para detectar vulnerabilidades, explicá-las em português e auxiliar o desenvolvedor na correção — com backup automático antes de qualquer alteração.

> ⚠️ Esta é uma ferramenta de apoio para profissionais de segurança e desenvolvedores. Não substitui análise manual especializada.

---

## 🚀 Funcionalidades

| Funcionalidade | Descrição |
|----------------|-----------|
| 🔍 **Código** | [Semgrep](https://semgrep.org/) com `p/default`, `p/secrets` e regras locais para senhas fixas |
| 📦 **Bibliotecas** | Procura falhas conhecidas no [OSV.dev](https://osv.dev) e sugere a versão corrigida (npm, PyPI e Composer) |
| 🕓 **Histórico do Git** | Acha chaves que já foram apagadas do arquivo, mas continuam nos commits |
| ☁️ **Firebase e Supabase** | Aponta regras de acesso abertas, tabelas sem RLS e segredos enviados ao navegador |
| 🌐 **Site** | [Nuclei](https://github.com/projectdiscovery/nuclei) (severidade média, alta e crítica), certificado, cabeçalhos, cookies, CORS e chaves no JavaScript |
| 🧭 **Cobertura** | Mostra o que foi e o que não foi testado, e avisa se o site bloqueou a varredura |
| ✅ **Triagem** | Marque alarme falso ou risco aceito, com motivo; o app lembra na próxima varredura |
| 🔁 **Comparação** | O que é novo e o que sumiu desde a última vez |
| 🧪 **Testes guiados** | 12 testes manuais de permissões, pagamento e login, que nenhuma ferramenta faz sozinha |
| 📄 **Relatório** | Página pronta para salvar em PDF, com os segredos ocultos |
| 🛠️ **Correção assistida** | Prévia, confirmação e backup em `backend/data/backups/` |
| 🤖 **Isaac** | O personagem do sistema: comenta o resultado e indica por onde começar |

### O que a correção automática cobre

| Problema | Correção |
|----------|----------|
| Segredo fixo em Python (`NOME = "valor"`) | Troca por `os.environ["NOME"]` e adiciona `import os` se faltar |
| XSS por `\| safe` em template Jinja | Remove o `\| safe` |
| SQL Injection e demais | Só explicação e exemplo; a mudança é manual |

---

## 📂 Estrutura do Projeto

```
secscan-mvp/
├── SecScan.bat / SecScan-parar.bat   # abre e encerra o app
├── launcher.py                       # sobe a API e abre a janela
├── backend/
│   ├── app/
│   │   ├── main.py       # API FastAPI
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
│   │   ├── ia.py         # catálogo de explicações
│   │   ├── fixer.py      # correção assistida
│   │   └── db.py         # SQLite
│   ├── rules/            # regras locais do Semgrep
│   ├── tests/
│   ├── data/             # banco e backups (gerados pelo app)
│   └── requirements.txt
├── frontend/             # HTML, CSS e JavaScript, sem build
└── exemplos-vulneraveis/ # código inseguro de propósito, para testar
```

---

## ⚡ Como executar

Precisa de Windows e Python 3.10 ou superior (testado no 3.12). Na pasta do projeto:

```powershell
cd backend
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

Depois, abra o **`SecScan.bat`**. Para encerrar, use o `SecScan-parar.bat`.

A varredura de site precisa também do Nuclei e dos templates dele (`nuclei -update-templates`). O app procura o executável no `PATH`, em `C:\nuclei` e na pasta Downloads.

### Configuração opcional (variáveis de ambiente)

| Variável | Para quê | Padrão |
|----------|----------|--------|
| `SECSCAN_PORT` | Porta do app | `8710` |
| `SECSCAN_RULES` | Substitui todas as regras do Semgrep (lista separada por vírgula) | `p/default`, `p/secrets` e regras locais |
| `SECSCAN_TIMEOUT` | Limite da varredura de código, em segundos | `1800` |
| `SECSCAN_NUCLEI` | Caminho do `nuclei.exe` | busca automática |
| `SECSCAN_WEB_TIMEOUT` | Limite da varredura de site, em segundos | `900` |

---

## 🧪 Testes

```powershell
cd backend
.\venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\venv\Scripts\python.exe -m unittest
```

---

## ⚠️ Limites conhecidos

- "Nada encontrado" significa que as regras atuais não acharam nada, não que o código ou o site é seguro.
- Não lê `yarn.lock`, `pnpm-lock.yaml` e outros formatos; quando os encontra, avisa na aba Cobertura.
- As regras do Firebase e do Supabase são lidas dos arquivos. O que foi mudado só no painel não aparece.
- A consulta ao OSV.dev envia o nome e a versão das bibliotecas. Dá para desligar antes de varrer.
- As regras locais de segredo olham atribuições a variáveis; não cobrem `.env`, JSON ou YAML.
- O histórico e os backups guardam trechos do seu código, inclusive segredos, em texto puro em `backend/data/`. Não compartilhe essa pasta.

---

## 🛡️ Segurança e Ética

- Esta ferramenta **não deve ser usada** para escanear sistemas, sites ou redes sem autorização por escrito do proprietário.
- No Brasil, a invasão de dispositivos informáticos é crime (Lei nº 12.737/2012).
- O SecScan destina-se a **desenvolvedores e profissionais de segurança** em ambientes próprios ou autorizados.
- A API só atende pelo endereço local e recusa pedidos vindos de outros sites.
- A correção automática é assistida: o usuário deve revisar e confirmar antes de aplicar.

---

## 📈 Roadmap / Melhorias planejadas

- [ ] Integração com IA real (LLM) para explicações dinâmicas
- [ ] Suporte a mais linguagens e regras do Semgrep
- [ ] Autenticação de usuários
- [ ] Docker para deploy fácil
- [ ] Integração com CI/CD (GitHub Actions, GitLab CI)

---

## 📄 Licença

Este projeto está sob a [licença MIT](LICENSE).
