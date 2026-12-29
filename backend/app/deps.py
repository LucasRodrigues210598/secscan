"""Bibliotecas com falhas conhecidas, consultadas no OSV.dev.

Só saem da máquina o nome e a versão de cada biblioteca pública do lockfile.
"""
import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

from .comum import achado, etapa, percorrer

NOME = "Bibliotecas com falhas conhecidas"
API = "https://api.osv.dev/v1"
MAX_DETALHES = 300
NAO_SUPORTADOS = {"yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "Gemfile.lock", "go.sum",
                  "go.mod", "Cargo.lock", "pom.xml", "build.gradle"}
NIVEL = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
ORDEM = ["critical", "high", "medium", "low"]


def _npm(texto):
    dados = json.loads(texto)
    if "packages" in dados:
        for caminho, p in dados["packages"].items():
            if "node_modules/" not in caminho or p.get("link") or not p.get("version"):
                continue
            if str(p.get("resolved", "")).startswith(("git", "file:")):
                continue
            yield p.get("name") or caminho.rsplit("node_modules/", 1)[1], p["version"], bool(p.get("dev"))
        return
    pilha = [dados.get("dependencies") or {}]
    while pilha:
        for nome, p in pilha.pop().items():
            if re.match(r"\d", str(p.get("version", ""))):
                yield nome, p["version"], bool(p.get("dev"))
            pilha.append(p.get("dependencies") or {})


def _requirements(texto):
    for linha in texto.splitlines():
        m = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([0-9][\w.+!-]*)\s*(?:[;#\\].*|--hash.*)?$", linha)
        if m:
            yield m[1], m[2], False


def _toml(texto):
    if tomllib is None:
        raise ValueError("requer Python 3.11 ou superior")
    for p in tomllib.loads(texto).get("package", []):
        fonte = p.get("source") or {}
        if p.get("version") and not ({"editable", "virtual", "git", "path"} & set(fonte)):
            yield p["name"], p["version"], p.get("category") == "dev"


def _pipfile(texto):
    dados = json.loads(texto)
    for grupo, dev in (("default", False), ("develop", True)):
        for nome, p in (dados.get(grupo) or {}).items():
            if str(p.get("version", "")).startswith("=="):
                yield nome, p["version"][2:], dev


def _composer(texto):
    dados = json.loads(texto)
    for grupo, dev in (("packages", False), ("packages-dev", True)):
        for p in dados.get(grupo) or []:
            yield p["name"], p["version"].lstrip("v"), dev


def _leitor(nome):
    if nome in ("package-lock.json", "npm-shrinkwrap.json"):
        return "npm", _npm
    if re.fullmatch(r"requirements[\w.-]*\.txt", nome):
        return "PyPI", _requirements
    if nome in ("poetry.lock", "uv.lock"):
        return "PyPI", _toml
    if nome == "Pipfile.lock":
        return "PyPI", _pipfile
    if nome == "composer.lock":
        return "Packagist", _composer
    return None


def coletar(raiz):
    """(pacotes, avisos): pacotes[(ecossistema, nome, versão)] = {"dev", "arquivo"}"""
    pacotes, avisos, pastas_js, com_lock = {}, [], [], set()
    for arquivo in percorrer(raiz):
        if arquivo.name == "package.json":
            pastas_js.append(arquivo.parent)
        if arquivo.name in NAO_SUPORTADOS:
            com_lock.add(arquivo.parent)
            avisos.append(f"{arquivo.name} ainda não é suportado")
        leitor = _leitor(arquivo.name)
        if not leitor:
            continue
        com_lock.add(arquivo.parent)
        ecossistema, ler = leitor
        try:
            texto = arquivo.read_text(encoding="utf-8-sig")
            itens = list(ler(texto))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            avisos.append(f"{arquivo.name} não pôde ser lido ({exc})")
            continue
        if ecossistema == "PyPI" and ler is _requirements:
            soltas = sum(1 for l in texto.splitlines() if re.match(r"\s*[A-Za-z0-9]", l)) - len(itens)
            if soltas:
                avisos.append(f"{soltas} item(ns) sem versão exata em {arquivo.name}")
        for nome, versao, dev in itens:
            atual = pacotes.setdefault((ecossistema, nome, versao), {"dev": True, "arquivo": arquivo})
            if not dev:
                if atual["dev"]:
                    atual["arquivo"] = arquivo
                atual["dev"] = False
    sem_lock = [p for p in pastas_js if p not in com_lock and not any(m in com_lock for m in p.parents)]
    if sem_lock:
        avisos.append(f"{len(sem_lock)} package.json sem arquivo de versões travadas")
    return pacotes, avisos


def _pedir(caminho, corpo=None):
    dados = json.dumps(corpo).encode() if corpo is not None else None
    req = urllib.request.Request(API + caminho, data=dados, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def _consultar(chaves):
    """{chave: {ids}}, seguindo a paginação do OSV."""
    encontrados = {}
    pendentes = [(c, None) for c in chaves]
    while pendentes:
        lote, pendentes = pendentes[:500], pendentes[500:]
        consultas = []
        for (eco, nome, versao), pagina in lote:
            q = {"package": {"ecosystem": eco, "name": nome}, "version": versao}
            if pagina:
                q["page_token"] = pagina
            consultas.append(q)
        for (chave, _), r in zip(lote, _pedir("/querybatch", {"queries": consultas})["results"]):
            for v in r.get("vulns") or []:
                encontrados.setdefault(chave, set()).add(v["id"])
            if r.get("next_page_token"):
                pendentes.append((chave, r["next_page_token"]))
    return encontrados


def _versao(v):
    """Ordem numérica simples; a versão de pré-lançamento vem antes da final."""
    base, _, pre = v.lstrip("v").partition("-")
    nums = [int(n) for n in re.findall(r"\d+", base)][:4]
    return tuple(nums + [0] * (4 - len(nums))), pre == ""


def _corrigida(vuln, eco, nome, versao):
    opcoes = [
        ev["fixed"] for a in vuln.get("affected") or []
        if a.get("package", {}).get("ecosystem") == eco
        and re.sub(r"[-_.]+", "-", a["package"].get("name", "")).lower() == re.sub(r"[-_.]+", "-", nome).lower()
        for r in a.get("ranges") or [] if r.get("type") in ("SEMVER", "ECOSYSTEM")
        for ev in r.get("events") or [] if "fixed" in ev
    ]
    maiores = [v for v in opcoes if _versao(v) > _versao(versao)]
    return min(maiores, key=_versao) if maiores else None


def _nivel(vuln):
    if vuln["id"].startswith("MAL-"):
        return "critical"
    return NIVEL.get(str((vuln.get("database_specific") or {}).get("severity", "")).upper())


def _sem_repetidas(vulns):
    """O mesmo problema aparece como GHSA e PYSEC; fica a versão que informa a gravidade."""
    vistos, unicas = set(), []
    for v in sorted(vulns, key=lambda v: (_nivel(v) is None, v["id"])):
        nomes = {v["id"], *(v.get("aliases") or [])}
        if not v.get("withdrawn") and not nomes & vistos:
            unicas.append(v)
        vistos |= nomes
    return unicas


def _montar(chave, info, vulns):
    eco, nome, versao = chave
    niveis = [_nivel(v) or "medium" for v in vulns]
    pior = min(niveis, key=ORDEM.index)
    maliciosa = any(v["id"].startswith("MAL-") for v in vulns)
    if info["dev"] and not maliciosa:
        pior = ORDEM[min(ORDEM.index(pior) + 1, 3)]
    correcoes = [_corrigida(v, eco, nome, versao) for v in vulns]
    alvo = max((c for c in correcoes if c), key=_versao, default=None)
    if maliciosa:
        como = "Remova a biblioteca agora e troque todas as senhas e chaves que estavam nesta máquina."
    elif alvo and all(correcoes):
        como = f"Atualize {nome} para a versão {alvo} ou superior e teste o sistema."
    elif alvo:
        como = f"Atualize {nome} para {alvo} ou superior. Isso não resolve tudo: há falha sem correção publicada."
    else:
        como = f"Não há correção publicada. Avalie trocar {nome} por outra biblioteca."
    lista = "\n".join(
        f"{next((a for a in v.get('aliases') or [] if a.startswith('CVE-')), v['id'])}: "
        f"{v.get('summary') or (v.get('details') or 'sem descrição')[:160]}" for v in vulns)
    risco = ("Alguém publicou esta biblioteca para atacar quem a instala." if maliciosa else
             "As falhas são públicas, então qualquer pessoa pode procurar sistemas que ainda usam esta versão. "
             "O risco real depende de o seu sistema usar a parte afetada.")
    if info["dev"] and not maliciosa:
        risco += " Ela só é usada em desenvolvimento, por isso a gravidade foi reduzida em um nível."
    return achado(
        "dependencias", "biblioteca-maliciosa" if maliciosa else "biblioteca-vulneravel",
        f"{nome} {versao} " + ("é uma biblioteca maliciosa" if maliciosa else "tem falha conhecida"),
        pior, f"{len(vulns)} falha(s) conhecida(s) nesta versão.", risco, como,
        caminho=info["arquivo"], confianca="HIGH", cwe=["CWE-1395"],
        referencias=[f"https://osv.dev/vulnerability/{v['id']}" for v in vulns],
        provas={"Falhas": lista},
        # Uma falha nova na mesma biblioteca precisa reaparecer mesmo que as antigas tenham sido descartadas.
        identidade=f"{nome}|{versao}|{','.join(sorted(v['id'] for v in vulns))}",
    )


def analisar(raiz):
    pacotes, avisos = coletar(raiz)
    if not pacotes:
        if avisos:
            return [], etapa("dependencias", NOME, "falhou", "Nada foi conferido: " + "; ".join(sorted(set(avisos))) + ".")
        return [], etapa("dependencias", NOME, "nao_aplicavel", "Nenhum arquivo de versões encontrado.")
    try:
        encontrados = _consultar(list(pacotes))
        ids = sorted(set().union(*encontrados.values())) if encontrados else []
        with ThreadPoolExecutor(8) as pool:
            detalhes = dict(zip(ids, pool.map(lambda i: _pedir(f"/vulns/{i}"), ids[:MAX_DETALHES])))
    except (OSError, ValueError, KeyError) as exc:
        return [], etapa("dependencias", NOME, "falhou", f"Não consegui consultar o OSV.dev ({exc}).")
    if len(ids) > MAX_DETALHES:
        avisos.append(f"{len(ids) - MAX_DETALHES} falhas além do limite não foram detalhadas")
    achados = []
    for chave, seus in encontrados.items():
        vulns = _sem_repetidas([detalhes[i] for i in seus if i in detalhes])
        if vulns:
            achados.append(_montar(chave, pacotes[chave], vulns))
    detalhe = f"{len(pacotes)} bibliotecas conferidas no OSV.dev."
    if avisos:
        return achados, etapa("dependencias", NOME, "parcial", detalhe + " Atenção: " + "; ".join(sorted(set(avisos))) + ".")
    return achados, etapa("dependencias", NOME, "ok", detalhe)
