"""Regras de acesso do Firebase e do Supabase, e segredos com prefixo que vai para o navegador."""
import re

from .comum import achado, contexto, etapa, ler_texto, percorrer

NOME = "Regras de acesso do Firebase e Supabase"
CODIGO = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".env"}
PUBLICA = re.compile(
    r"\b(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_\w*"
    r"(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|ACCESS_TOKEN|PASSWORD|SENHA)\w*")
# Nomes que contêm os termos acima, mas são públicos por definição.
PUBLICA_OK = re.compile(r"MAPBOX|RECAPTCHA_SITE", re.I)


def _sem_comentarios(texto, sql=False):
    """Troca comentários por espaços, mantendo a posição de cada linha."""
    padrao = r"/\*.*?\*/|--[^\n]*" if sql else r"/\*.*?\*/|(?<!:)//[^\n]*"
    return re.sub(padrao, lambda m: re.sub(r"[^\n]", " ", m[0]), texto, flags=re.S)


def _novo(regra, titulo, sev, msg, risco, como, arquivo, texto, pos, conf="HIGH", identidade=None):
    linhas = texto.split("\n")
    n = texto.count("\n", 0, pos) + 1
    return achado("nuvem", regra, titulo, sev, msg, risco, como, caminho=arquivo, linha=n,
                  trecho=linhas[n - 1].strip(), contexto=contexto(linhas, n), confianca=conf,
                  cwe=["CWE-284"], identidade=identidade)


COMO_FIREBASE = ("Exija login e confira o dono do registro. "
                 "Exemplo: `allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;`")


def _firebase_rules(arquivo, texto):
    limpo = _sem_comentarios(texto)
    for m in re.finditer(r"\ballow\s+([\w\s,]+?)\s*(?::\s*if\s+([^;]+?)\s*)?;", limpo):
        acoes = {a.strip() for a in m[1].split(",")}
        escreve = bool(acoes & {"write", "create", "update", "delete"})
        cond = re.sub(r"\s+", " ", m[2] or "true").strip("() ")
        if cond == "true":
            yield _novo(
                "firebase-aberto", "Firebase aberto para qualquer pessoa", "critical" if escreve else "high",
                f"A regra libera `{', '.join(sorted(acoes))}` sem nenhuma condição.",
                "Qualquer pessoa na internet pode " + ("alterar ou apagar" if escreve else "ler")
                + " estes dados, sem login. Se forem dados públicos de propósito, marque como risco aceito.",
                COMO_FIREBASE, arquivo, texto, m.start())
        elif re.fullmatch(r"request\.time < timestamp\.date\([\d, ]+\)?", cond):
            yield _novo(
                "firebase-modo-teste", "Firebase em modo de teste", "critical" if escreve else "high",
                "A regra libera tudo até uma data, que é o modo de teste do Firebase.",
                "Até a data, qualquer pessoa acessa os dados. Depois dela, o sistema para de funcionar.",
                COMO_FIREBASE, arquivo, texto, m.start())
        elif re.fullmatch(r"request\.auth(\.uid)? != null", cond):
            yield _novo(
                "firebase-qualquer-logado", "Qualquer usuário logado acessa os dados", "high" if escreve else "medium",
                "A regra só confere se há login, não de quem é o registro.",
                "Um cliente comum pode " + ("alterar" if escreve else "ver") + " registros de outros clientes.",
                COMO_FIREBASE, arquivo, texto, m.start(), "MEDIUM")


def _firebase_rtdb(arquivo, texto):
    for m in re.finditer(r'"\.(read|write)"\s*:\s*("?)(true|auth\s*!==?\s*null)\2', _sem_comentarios(texto)):
        escreve, aberto = m[1] == "write", m[3] == "true"
        yield _novo(
            "firebase-aberto" if aberto else "firebase-qualquer-logado",
            "Firebase aberto para qualquer pessoa" if aberto else "Qualquer usuário logado acessa os dados",
            {(1, 1): "critical", (0, 1): "high", (1, 0): "high", (0, 0): "medium"}[(escreve, aberto)],
            f"A regra `.{m[1]}` vale para " + ("qualquer pessoa." if aberto else "qualquer usuário logado."),
            "Pessoas sem relação com o registro podem " + ("alterá-lo." if escreve else "lê-lo."),
            "Limite ao dono do registro. Exemplo: `\"$uid\": {\".read\": \"auth.uid === $uid\"}`.",
            arquivo, texto, m.start(), "HIGH" if aberto else "MEDIUM")


def _tabela(nome):
    partes = [p.strip('" ') for p in nome.split(".")]
    return ("public", partes[0].lower()) if len(partes) == 1 else (partes[-2].lower(), partes[-1].lower())


def _supabase(arquivos):
    """As migrações valem em conjunto e em ordem: o RLS pode ser ligado num arquivo posterior."""
    alvo = r'((?:"?\w+"?\.)?"?\w+"?)'
    criadas, rls = {}, {}
    politicas = {}
    for arquivo, texto in sorted(arquivos, key=lambda a: a[0].name):
        limpo = _sem_comentarios(texto, sql=True)
        eventos = []
        for tipo, padrao in (
            ("cria", rf"\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?{alvo}\s*\("),
            ("apaga", rf"\bdrop\s+table\s+(?:if\s+exists\s+)?{alvo}"),
            ("liga", rf"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{alvo}\s+enable\s+row\s+level\s+security"),
            ("desliga", rf"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{alvo}\s+disable\s+row\s+level\s+security"),
        ):
            eventos += [(m.start(), tipo, m) for m in re.finditer(padrao, limpo, re.I)]
        eventos += [(m.start(), "politica", m) for m in re.finditer(
            rf'\bcreate\s+policy\s+("[^"]+"|\w+)\s+on\s+{alvo}([^;]*);', limpo, re.I)]
        eventos += [(m.start(), "sem_politica", m) for m in re.finditer(
            rf'\bdrop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+{alvo}', limpo, re.I)]
        for pos, tipo, m in sorted(eventos, key=lambda e: e[0]):
            if tipo in ("politica", "sem_politica"):
                chave = (_tabela(m[2]), m[1].strip('"'))
                if tipo == "politica":
                    politicas[chave] = (arquivo, texto, pos, m[3])
                else:
                    politicas.pop(chave, None)
                continue
            tab = _tabela(m[1])
            if tipo == "cria":
                criadas.setdefault(tab, (arquivo, texto, pos))
            elif tipo == "apaga":
                criadas.pop(tab, None)
                rls.pop(tab, None)
                for c in [c for c in politicas if c[0] == tab]:
                    politicas.pop(c)
            else:
                rls[tab] = tipo == "liga"

    for tab, (arquivo, texto, pos) in criadas.items():
        if tab[0] == "public" and not rls.get(tab):
            yield _novo(
                "supabase-sem-rls", f"Tabela {tab[1]} sem proteção por linha (RLS)", "critical",
                f"A tabela `{tab[1]}` fica exposta pela API do Supabase e o RLS não é ligado em nenhuma migração.",
                "Com a chave pública do site, qualquer pessoa pode ler e alterar a tabela inteira, "
                "a menos que o RLS tenha sido ligado pelo painel.",
                f"Rode `ALTER TABLE public.{tab[1]} ENABLE ROW LEVEL SECURITY;` e crie políticas que confiram o dono.",
                arquivo, texto, pos, "MEDIUM", identidade=tab[1])
    for (tab, nome), (arquivo, texto, pos, corpo) in politicas.items():
        if not re.search(r"\b(?:using|with\s+check)\s*\(\s*\(?\s*true\s*\)?\s*\)", corpo, re.I):
            continue
        if re.search(r"\bto\s+service_role\b", corpo, re.I):
            continue
        so_leitura = re.search(r"\bfor\s+select\b", corpo, re.I)
        so_logado = re.search(r"\bto\s+authenticated\b", corpo, re.I)
        yield _novo(
            "supabase-politica-aberta", f"Política aberta na tabela {tab[1]}",
            ("medium" if so_leitura else "high"),
            f"A política `{nome}` libera " + ("a leitura" if so_leitura else "a escrita") + " com a condição `true`, para "
            + ("qualquer usuário logado." if so_logado else "qualquer pessoa."),
            "Os registros de todos os clientes ficam acessíveis. Se a tabela for pública de propósito, "
            "como um catálogo, marque como risco aceito.",
            "Troque `true` por uma condição que confira o dono, como `auth.uid() = user_id`.",
            arquivo, texto, pos, "MEDIUM", identidade=f"{tab[1]}|{nome}")


def _variaveis_publicas(arquivo, texto):
    vistos = set()
    for m in PUBLICA.finditer(texto):
        if m[0] in vistos or PUBLICA_OK.search(m[0]):
            continue
        vistos.add(m[0])
        yield _novo(
            "segredo-vai-para-navegador", f"Segredo enviado ao navegador: {m[0]}", "high",
            f"O prefixo `{m[0].split('_')[0]}_` faz a ferramenta de build copiar o valor para o código público do site.",
            "Qualquer visitante pode abrir o código da página e copiar esse valor.",
            "Use a chave só no servidor, em uma variável sem esse prefixo, e troque a chave atual.",
            arquivo, texto, m.start(), "MEDIUM", identidade=m[0])


def analisar(raiz):
    achados, regras, migracoes, falhas = [], 0, [], []
    usa_firebase = usa_supabase = False
    for arquivo in percorrer(raiz):
        nome = arquivo.name
        eh_env = nome == ".env" or nome.startswith(".env.")
        eh_regra = nome.endswith(".rules") or (nome.endswith(".rules.json") or nome == "database-rules.json")
        eh_sql = arquivo.suffix == ".sql" and "migrations" in arquivo.parts
        if not (eh_env or eh_regra or eh_sql or arquivo.suffix in CODIGO or nome == "package.json"):
            continue
        texto = ler_texto(arquivo)
        if texto is None:
            if eh_regra or eh_sql:
                falhas.append(nome)
            continue
        if nome == "package.json":
            usa_firebase |= '"firebase' in texto
            usa_supabase |= '"@supabase/' in texto
        elif eh_regra:
            regras += 1
            achados += (_firebase_rtdb if nome.endswith(".json") else _firebase_rules)(arquivo, texto)
        elif eh_sql:
            if "supabase" in arquivo.parts:
                migracoes.append((arquivo, texto))
        else:
            achados += _variaveis_publicas(arquivo, texto)
    achados += _supabase(migracoes)
    unicos = list({a["fingerprint"]: a for a in achados}.values())

    partes, faltas = [], [f"{f} não pôde ser lido" for f in falhas]
    if regras:
        partes.append(f"{regras} arquivo(s) de regras do Firebase")
    elif usa_firebase:
        faltas.append("o projeto usa Firebase, mas as regras de acesso não estão na pasta")
    if migracoes:
        partes.append(f"{len(migracoes)} migração(ões) do Supabase")
    elif usa_supabase:
        faltas.append("o projeto usa Supabase, mas as migrações não estão na pasta")
    detalhe = ("Conferi " + " e ".join(partes) + "." if partes else "")
    if faltas:
        return unicos, etapa("nuvem", NOME, "parcial" if partes else "falhou",
                             (detalhe + " Não conferido: " + "; ".join(faltas) + ". Verifique no painel do serviço.").strip())
    if not partes:
        return unicos, etapa("nuvem", NOME, "nao_aplicavel", "O projeto não parece usar Firebase nem Supabase.")
    return unicos, etapa("nuvem", NOME, "ok", detalhe + " Vale para os arquivos; o painel pode estar diferente.")
