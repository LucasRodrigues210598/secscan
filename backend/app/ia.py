"""Explicações em português simples, cobrindo qualquer regra do Semgrep."""

SEVERIDADE_LABEL = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Média",
    "low": "Baixa",
    "info": "Informativo",
}

CATALOGO = {
    "sql-injection": {
        "titulo": "Injeção de SQL",
        "o_que_e": "Dados digitados por alguém entram direto na consulta do banco, sem separar o código do dado. O banco então obedece a qualquer coisa que vier daquela entrada.",
        "risco": "Um atacante lê tabelas inteiras, pula a checagem de senha ou apaga dados só escrevendo `' OR 1=1 --` num formulário.",
        "como_arrumar": "Use consulta parametrizada: o SQL fica fixo e o valor vai numa lista separada. Nunca monte SQL com f-string, `+` ou `.format()`.",
        "exemplo_antes": 'query = f"SELECT * FROM users WHERE id = {user_id}"\ncursor.execute(query)',
        "exemplo_depois": 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    },
    "hardcoded-secret": {
        "titulo": "Segredo fixo no código",
        "o_que_e": "Uma senha, token ou chave de API foi escrita dentro do arquivo-fonte em vez de vir de fora (variável de ambiente ou gerenciador de segredos).",
        "risco": "Quem tiver acesso ao repositório — inclusive um clone antigo ou o histórico do Git — já tem a chave pronta para usar.",
        "como_arrumar": "Mova o valor para variável de ambiente, liste o `.env` no `.gitignore` e troque a chave vazada: apagar do arquivo não invalida a que já foi copiada.",
        "exemplo_antes": "API_KEY = '12345-SECRET-KEY'",
        "exemplo_depois": "import os\nAPI_KEY = os.environ['API_KEY']  # vem do ambiente, nunca do código",
    },
    "xss": {
        "titulo": "Cross-Site Scripting (XSS)",
        "o_que_e": "Texto enviado por usuário é colado na página como se fosse HTML. O navegador executa o que estiver ali.",
        "risco": "Quem injetar um script rouba a sessão de outra pessoa, muda o conteúdo da página ou age em nome dela enquanto estiver logada.",
        "como_arrumar": "Deixe o template escapar a saída (é o padrão do Jinja2 e do React). Só desative o escape quando o dado for HTML seu, confiável — e aí use o filtro restrito, não `|safe`.",
        "exemplo_antes": "<div>{{ usuario.nome | safe }}</div>",
        "exemplo_depois": "<div>{{ usuario.nome }}</div>  {# Jinja2 já escapa por padrão #}",
    },
    "command-injection": {
        "titulo": "Injeção de comando de sistema",
        "o_que_e": "Uma variável entra num comando de shell executado pelo servidor, geralmente com `shell=True`.",
        "risco": "Quem controla aquela variável executa qualquer comando na máquina com o usuário do processo — é acesso total ao servidor.",
        "como_arrumar": "Passe a lista de argumentos sem `shell=True` e valide o que é permitido. Se precisar de shell, use `shlex.quote` em cada peça.",
        "exemplo_antes": 'os.system(f"convert {arquivo} out.png")',
        "exemplo_depois": 'subprocess.run(["convert", arquivo, "out.png"], check=True, shell=False)',
    },
    "path-traversal": {
        "titulo": "Travessia de caminho (path traversal)",
        "o_que_e": "O programa monta um caminho de arquivo usando entrada do usuário, que pode incluir `../` para subir na árvore de diretórios.",
        "risco": "Em vez do arquivo da pasta, o usuário lê `/etc/passwd`, `.env`, chaves SSH ou qualquer coisa que o processo consiga ver.",
        "como_arrumar": "Resolva o caminho final com `Path.resolve()` e confirme que ele ainda está dentro da pasta permitida antes de abrir.",
        "exemplo_antes": "open(os.path.join(BASE, request.args['arquivo']))",
        "exemplo_depois": (
            "destino = (Path(BASE) / nome).resolve()\n"
            "if not destino.is_relative_to(Path(BASE).resolve()):\n"
            "    abort(403)"
        ),
    },
    "eval": {
        "titulo": "Execução de código dinâmico",
        "o_que_e": "O programa transforma texto em código executável com `eval`, `exec` ou equivalente.",
        "risco": "Texto de usuário vira programa rodando no servidor. Com `eval`, isso é execução remota de código.",
        "como_arrumar": "Troque por uma estrutura fechada: `dict` de opções, `ast.literal_eval` para dados, ou um parser próprio.",
        "exemplo_antes": "resultado = eval(expressao_usuario)",
        "exemplo_depois": "OPERACOES = {'soma': lambda a, b: a + b}\nresultado = OPERACOES[tipo](a, b)",
    },
    "deserialization": {
        "titulo": "Desserialização insegura",
        "o_que_e": "O programa reconstrói objetos Python (ou Java/.NET) a partir de dados externos usando um formato que executa código ao ser carregado.",
        "risco": "Um payload preparado roda código no servidor no instante em que é carregado, antes de qualquer validação sua.",
        "como_arrumar": "Use formatos de dados puros: `json` para tráfego, `yaml.safe_load` para configuração. Nunca carregue pickle de origem externa.",
        "exemplo_antes": "obj = pickle.loads(dados_da_requisicao)",
        "exemplo_depois": "obj = json.loads(dados_da_requisicao)",
    },
    "xxe": {
        "titulo": "Injeção de entidade XML externa (XXE)",
        "o_que_e": "O parser XML aceita entidades definidas dentro do próprio documento recebido.",
        "risco": "Permite ler arquivos do servidor e fazer o processo visitar endereços internos (SSRF) com um XML de poucas linhas.",
        "como_arrumar": "Desative entidades externas e DTD no parser, ou use um parser que já venha fechado por padrão.",
        "exemplo_antes": "xml = etree.fromstring(corpo_da_requisicao)",
        "exemplo_depois": "parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)\nxml = etree.fromstring(corpo_da_requisicao, parser)",
    },
    "ssrf": {
        "titulo": "SSRF — requisição forjada pelo servidor",
        "o_que_e": "O servidor faz uma requisição HTTP para uma URL que o usuário escolheu.",
        "risco": "O atacante usa seu servidor como proxy para alcançar redes internas, metadados de nuvem (169.254.169.254) e serviços sem autenticação.",
        "como_arrumar": "Aceite só uma lista de destinos permitidos. Se tiver que ser aberto, resolva o DNS primeiro e bloqueie IPs privados e de loopback.",
        "exemplo_antes": "requests.get(url_vinda_do_usuario)",
        "exemplo_depois": "if urlparse(url).hostname not in HOSTS_PERMITIDOS:\n    abort(400)\nrequests.get(url, timeout=5)",
    },
    "weak-crypto": {
        "titulo": "Criptografia fraca",
        "o_que_e": "Uso de algoritmo quebrado (MD5, SHA-1, DES, RC4) ou modo ECB, ou random comum para gerar token.",
        "risco": "Hash fraco é reversível por tabela; ECB vaza padrão dos dados; `random` é previsível, então tokens de recuperação podem ser adivinhados.",
        "como_arrumar": "Senha: `bcrypt`/`argon2`. Integridade: SHA-256. Sigilo: AES-GCM. Token: `secrets.token_urlsafe`.",
        "exemplo_antes": "token = str(random.randint(100000, 999999))",
        "exemplo_depois": "import secrets\ntoken = secrets.token_urlsafe(32)",
    },
    "insecure-tls": {
        "titulo": "Certificado TLS não verificado",
        "o_que_e": "A requisição HTTPS é feita com verificação de certificado desligada (`verify=False`).",
        "risco": "Qualquer máquina no caminho pode se passar pelo servidor e ler ou alterar o tráfego — o HTTPS deixa de proteger nada.",
        "como_arrumar": "Remova o `verify=False`. Se o problema é certificado interno, aponte para a CA da empresa em `verify='/caminho/ca.pem'`.",
        "exemplo_antes": 'requests.get("https://api.interna/dados", verify=False)',
        "exemplo_depois": 'requests.get("https://api.interna/dados", verify="/etc/ssl/cas-empresa.pem", timeout=10)',
    },
    "cors": {
        "titulo": "CORS liberado para qualquer origem",
        "o_que_e": "A API responde `Access-Control-Allow-Origin: *`, muitas vezes junto com credenciais liberadas.",
        "risco": "Uma página maliciosa aberta no navegador do usuário consegue chamar sua API autenticada e ler a resposta.",
        "como_arrumar": "Liste os domínios de origem permitidos. Nunca combine curinga com `allow_credentials=True`.",
        "exemplo_antes": 'CORSMiddleware, allow_origins=["*"], allow_credentials=True',
        "exemplo_depois": 'CORSMiddleware, allow_origins=["https://app.suaempresa.com.br"], allow_credentials=True',
    },
    "debug-mode": {
        "titulo": "Modo debug ativo em produção",
        "o_que_e": "O servidor está rodando com debug/traceback interativo ligado.",
        "risco": "A página de erro mostra variáveis, segredos e um console Python que executa código no servidor.",
        "como_arrumar": "Leia a configuração do ambiente e mantenha debug desligado por padrão; ligue apenas no ambiente de desenvolvimento.",
        "exemplo_antes": 'app.run(debug=True)\n# Django: DEBUG = True',
        "exemplo_depois": 'app.run(debug=os.getenv("FLASK_ENV") == "development")',
    },
    "insecure-cookie": {
        "titulo": "Cookie de sessão sem proteção",
        "o_que_e": "Cookie criado sem `HttpOnly`, `Secure` ou `SameSite`.",
        "risco": "Script na página lê o cookie (`HttpOnly` ausente) ou ele trafega em HTTP (`Secure` ausente) — a sessão é roubada.",
        "como_arrumar": "Marque as três flags em todo cookie de sessão e centralize isso na configuração do framework.",
        "exemplo_antes": 'response.set_cookie("session", token)',
        "exemplo_depois": 'response.set_cookie("session", token, secure=True, httponly=True, samesite="Lax")',
    },
    "open-redirect": {
        "titulo": "Redirecionamento aberto",
        "o_que_e": "Depois do login (ou em qualquer rota), a aplicação redireciona para a URL que veio no parâmetro.",
        "risco": "Phishing convincente: o link começa no seu domínio de confiança e termina num site falso que colhe credenciais.",
        "como_arrumar": "Só redirecione para destinos conhecidos: mapa de chaves ou validação de que o host é o seu.",
        "exemplo_antes": 'return redirect(request.args["destino"])',
        "exemplo_depois": 'DESTINOS = {"pedidos": "/pedidos"}\nreturn redirect(DESTINOS.get(request.args.get("destino", ""), "/"))',
    },
    "missing-auth": {
        "titulo": "Rota sem verificação de acesso",
        "o_que_e": "Um endpoint que mexe em dado sensível responde sem checar quem está chamando.",
        "risco": "Qualquer pessoa que descubra a URL usa a rota — e, se ela recebe um ID no caminho, percorre os registros de todos os clientes.",
        "como_arrumar": "Aplique autenticação na rota e valide, dentro dela, que o recurso pertence a quem pediu.",
        "exemplo_antes": '@app.get("/admin/usuarios")\ndef lista():\n    return db.usuarios.all()',
        "exemplo_depois": '@app.get("/admin/usuarios")\n@require_role("admin")\ndef lista(user=Depends(current_user)):\n    return db.usuarios.por_empresa(user.empresa_id)',
    },
    "ldap-injection": {
        "titulo": "Injeção LDAP",
        "o_que_e": "Entrada do usuário é concatenada no filtro de uma consulta LDAP/Active Directory.",
        "risco": "Permite contornar a autenticação ou enumerar usuários e estruturas do diretório da empresa.",
        "como_arrumar": "Escape os caracteres especiais do filtro (`* ( ) \\ NUL`) antes de montar a consulta.",
        "exemplo_antes": 'filtro = f"(uid={usuario})"',
        "exemplo_depois": 'from ldap3.utils.conv import escape_filter_chars\nfiltro = f"(uid={escape_filter_chars(usuario)})"',
    },
    "ssti": {
        "titulo": "Injeção de template (SSTI)",
        "o_que_e": "O texto do usuário é tratado como template e renderizado, em vez de virar só conteúdo. Em Jinja2, `{{ ''.__class__ }}` percorre objetos internos da aplicação.",
        "risco": "Em Jinja2 e Twig isso costuma virar execução de código no servidor — a rota mais direta para tomar a máquina no Flask/Django.",
        "como_arrumar": "Renderize sempre por nome de template fixo e passe o dado como contexto. Nunca monte o próprio template com o que veio do usuário.",
        "exemplo_antes": 'render_template_string("<h1>%s</h1>" % termo)',
        "exemplo_depois": 'render_template("resultado.html", termo=termo)',
    },
    "csrf": {
        "titulo": "Cross-Site Request Forgery (CSRF)",
        "o_que_e": "Uma rota que altera estado aceita o pedido sem um token que prove que ele nasceu na sua própria interface.",
        "risco": "Uma página aberta em outro canto do navegador do usuário consegue disparar ações em nome dele enquanto estiver logado.",
        "como_arrumar": "Ative o middleware de token CSRF do framework e mantenha os cookies com `SameSite=Lax` ou `Strict`.",
        "exemplo_antes": "app = Flask(__name__)  # nenhuma proteção de CSRF",
        "exemplo_depois": "CSRFProtect(app)  # flask-wtf, com {{ csrf_token() }} no formulário",
    },
    "redos": {
        "titulo": "Expressão regular montada com dado de fora (ReDoS)",
        "o_que_e": "O programa cria um `RegExp` a partir de texto que vem do usuário, em vez de usar um padrão fixo do próprio código.",
        "risco": "Duas frentes: quem escreve a expressão pode derrubar o servidor com um padrão que faz o motor de busca testar combinações sem fim (negação de serviço), e quem controla o padrão pode escapar de uma validação que deveria bloquear algo.",
        "como_arrumar": "Se o objetivo é procurar um texto, compare com `includes` ou escape o conteúdo antes de montar a expressão (`new RegExp(s.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&'))`). Se o padrão é seu, escreva ele fixo no código.",
        "exemplo_antes": "new RegExp(req.query.termo).test(texto)",
        "exemplo_depois": "const seguro = req.query.termo.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');\nnew RegExp(seguro).test(texto)  // ou: texto.includes(req.query.termo)",
    },
    "exfiltracao-de-dados": {
        "titulo": "Campos internos misturados na resposta",
        "o_que_e": "Um objeto que veio do usuário é juntado com `Object.assign` (ou spread) a um objeto que já tem campos sensíveis — senha, token, papel de acesso — e o resultado volta para a página.",
        "risco": "Depende do que sobra na mistura: quem chama a rota pode passar a ver o hash de senha ou o segredo de outro usuário, e no caminho inverso consegue criar um pedido com `role=admin` porque o campo foi aceito sem lista de permissão.",
        "como_arrumar": "Copie só o que é permitido, com uma lista explícita de campos. Nunca junte objeto do usuário com objeto interno e devolva o resultado.",
        "exemplo_antes": "res.json(Object.assign(usuario, req.body))",
        "exemplo_depois": "const { nome, email, telefone } = usuario;\nres.json({ nome, email, telefone })",
    },
}

# O rule_id do Semgrep varia por linguagem; o casamento usa o token mais específico.
TOKEN_FAMILIA = {
    # injeção de SQL
    "sql": "sql-injection", "sqli": "sql-injection", "raw-query": "sql-injection",
    "formatted-sql": "sql-injection",
    # segredos
    "secret": "hardcoded-secret", "api-key": "hardcoded-secret", "apikey": "hardcoded-secret",
    "credentials_hardcode": "hardcoded-secret", "hardcoded": "hardcoded-secret",
    "bearer-token": "hardcoded-secret", "password-hardcode": "hardcoded-secret",
    # xss
    "xss": "xss", "dangerously-set-inner-html": "xss", "mark_safe": "xss",
    "inner-html": "xss", "innerhtml": "xss", "raw-html": "xss", "autoescape": "xss",
    "direct-response-write": "xss", "response-write": "xss",
    # comandos de sistema
    "command-injection": "command-injection", "shell-injection": "command-injection",
    "system-call": "command-injection", "os-system": "command-injection", "popen": "command-injection",
    "child-process": "command-injection", "exec-command": "command-injection",
    "code-string-concat": "eval", "subprocess": "command-injection",
    # caminhos
    "path-traversal": "path-traversal", "traversal": "path-traversal",
    "arbitrary-file": "path-traversal", "absolute-path": "path-traversal",
    # código dinâmico
    "eval": "eval", "dynamic-code": "eval", "exec-detected": "eval",
    # desserialização
    "pickle": "deserialization", "yaml-load": "deserialization", "deserial": "deserialization",
    "object-injection": "deserialization",
    # xml
    "xxe": "xxe", "external-entity": "xxe",
    # ssrf / redirect
    "ssrf": "ssrf", "server-side-request": "ssrf",
    "open-redirect": "open-redirect", "redirect": "open-redirect",
    # cripto
    "md5": "weak-crypto", "sha1": "weak-crypto", "des-des": "weak-crypto", "ecb": "weak-crypto",
    "insecure-random": "weak-crypto", "weak-random": "weak-crypto", "random": "weak-crypto",
    # transporte
    "verify": "insecure-tls", "cert-validation": "insecure-tls", "tls": "insecure-tls", "ssl": "insecure-tls",
    # configuração exposta
    "cors": "cors", "debug": "debug-mode", "cookie": "insecure-cookie",
    # templates e CSRF
    "render-template-string": "ssti", "template-injection": "ssti", "template-string": "ssti",
    "ssti": "ssti", "csurf": "csrf", "csrf": "csrf",
    # acesso
    "ldap": "ldap-injection", "login_required": "missing-auth", "auth": "missing-auth",
    # expressões regulares
    "non-literal-regexp": "redos", "redos": "redos", "regexp-injection": "redos",
    "regex-injection": "redos", "catastrophic-backtracking": "redos",
    # campos internos na resposta
    "data-exfiltration": "exfiltracao-de-dados", "object-assign": "exfiltracao-de-dados",
    "mass-assign": "exfiltracao-de-dados",
}


# Risco real da família, independente do ERROR/WARNING do Semgrep.
SEVERIDADE_FAMILIA = {
    "ssti": "critical",
    "sql-injection": "critical",
    "command-injection": "critical",
    "eval": "critical",
    "deserialization": "critical",
    "hardcoded-secret": "high",
    "path-traversal": "high",
    "xxe": "high",
    "ssrf": "high",
    "ldap-injection": "high",
    "missing-auth": "high",
    "xss": "high",
    "weak-crypto": "high",
    "open-redirect": "medium",
    "insecure-tls": "medium",
    "cors": "medium",
    "debug-mode": "medium",
    "insecure-cookie": "low",
    "csrf": "medium",
    "redos": "medium",
    "exfiltracao-de-dados": "medium",
}


_TOKENS = sorted(TOKEN_FAMILIA, key=len, reverse=True)


def _match_catalogo(rule_id):
    alvo = (rule_id or "").lower()
    if alvo in CATALOGO:
        chave = alvo
    else:
        chave = next((TOKEN_FAMILIA[t] for t in _TOKENS if t in alvo), None)

    if not chave or chave not in CATALOGO:
        return None
    corpo = dict(CATALOGO[chave])
    corpo["severidade"] = SEVERIDADE_FAMILIA.get(chave)
    corpo["familia"] = chave
    return corpo


def _from_metadata(finding):
    """Segundo nível: usa a descrição e a correção que a própria regra do Semgrep traz."""
    message = (finding.get("message") or "").strip()
    fix = (finding.get("fix") or "").strip()
    cwe = finding.get("cwe") or []
    category = finding.get("category") or "outros"

    if message:
        o_que_e = message
    else:
        o_que_e = f"O Semgrep marcou este ponto pela regra {finding.get('rule_id', 'desconhecida')}."

    codes = [c.split(":")[0].strip() for c in cwe]
    risco = (
        f"Classificado como {SEVERITY_PT.get(category, category)} pela ferramenta"
        + (f", com fraqueza {', '.join(codes)}." if codes else ".")
    )
    como = fix and "Aplique a correção sugerida pela regra e teste de novo." or (
        "Reveja este trecho com quem conhece a regra antes de descartar: "
        "a ferramenta apontou um padrão perigoso, mas não conhece a sua arquitetura."
    )
    return {
        "titulo": _title_from_rule(finding.get("rule_id", "")),
        "o_que_e": o_que_e,
        "risco": risco,
        "como_arrumar": como,
        "exemplo_antes": finding.get("code_snippet") or "",
        "exemplo_depois": fix or "",
    }


SEVERITY_PT = {
    "security": "problema de segurança",
    "lint": "questão de estilo",
    "performance": "questão de performance",
    "best-practice": "boa prática",
    "correctness": "possível erro de lógica",
    "inventory": "inventário de código",
}


def _title_from_rule(rule_id):
    tail = (rule_id or "").split(".")[-1].replace("-", " ").replace("_", " ").strip()
    return tail.capitalize() or "Achado sem nome"


def summary(rule_id):
    """Resumo curto para a listagem, sem montar o painel inteiro."""
    corpo = _match_catalogo(rule_id)
    if corpo:
        return {"title": corpo["titulo"], "familia": corpo["familia"], "curada": True}
    return {"title": _title_from_rule(rule_id), "familia": None, "curada": False}


def explain(finding):
    rule_id = finding.get("rule_id", "")
    severity = finding.get("severity", "medium")
    curada = _match_catalogo(rule_id)

    if curada:
        corpo, origem = dict(curada), "curada"
    else:
        corpo, origem = _from_metadata(finding), "metadado"

    corpo["titulo"] = corpo.get("titulo") or _title_from_rule(rule_id)
    corpo["severidade"] = severity
    corpo["severidade_label"] = SEVERIDADE_LABEL.get(severity, severity.capitalize())
    corpo["regra"] = rule_id
    corpo["origem_explicacao"] = origem
    corpo["cwe"] = finding.get("cwe") or []
    corpo["referencias"] = finding.get("references") or []
    corpo["precisa_de_ia"] = origem == "metadado" and not corpo.get("exemplo_depois")
    return corpo
