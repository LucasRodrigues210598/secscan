"""Conferência leve do site: poucas requisições, todas iguais às de um visitante comum."""
import hashlib
import http.client
import re
import secrets
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from .comum import achado, achar_segredos, etapa, mascarar

NOME = "Proteções do site"
AGENTE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
LIMITE_CORPO = 6_000_000
MAX_SCRIPTS = 15


class SemResposta(RuntimeError):
    pass


class Resposta:
    def __init__(self, url, status, cabecalhos, corpo):
        self.url, self.status, self.corpo = url, status, corpo
        self.cabecalhos = [(k.lower(), v) for k, v in cabecalhos]

    def get(self, nome, padrao=""):
        return next((v for k, v in self.cabecalhos if k == nome), padrao)

    def todos(self, nome):
        return [v for k, v in self.cabecalhos if k == nome]

    @property
    def texto(self):
        return self.corpo.decode("utf-8", "replace")


def pedir(url, verificar=False, **extras):
    """GET sem seguir redirecionamento."""
    p = urlsplit(url)
    caminho = (p.path or "/") + (f"?{p.query}" if p.query else "")
    if p.scheme == "https":
        ctx = ssl.create_default_context()
        if not verificar:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        con = http.client.HTTPSConnection(p.hostname, p.port, timeout=15, context=ctx)
    else:
        con = http.client.HTTPConnection(p.hostname, p.port, timeout=15)
    try:
        con.request("GET", caminho, headers={"User-Agent": AGENTE, "Accept": "*/*",
                                             "Accept-Encoding": "identity", **extras})
        r = con.getresponse()
        return Resposta(url, r.status, r.getheaders(), r.read(LIMITE_CORPO))
    finally:
        con.close()


def abrir(url):
    """Abre a página seguindo redirecionamentos. Falha se o site não responde."""
    for _ in range(6):
        try:
            r = pedir(url)
        except (OSError, http.client.HTTPException, UnicodeError) as exc:
            raise SemResposta(f"O site não respondeu, então nada foi testado: {url} ({exc})") from exc
        destino = r.get("location")
        if r.status not in (301, 302, 303, 307, 308) or not destino:
            return r
        url = urljoin(url, destino)
        if urlsplit(url).scheme not in ("http", "https"):
            break
    raise SemResposta("O site redireciona sem parar, então nada foi testado.")


def bloqueado(r):
    """Reconhece as páginas de bloqueio mais comuns no lugar do site."""
    if r.get("x-vercel-mitigated") or r.get("cf-mitigated"):
        return True
    if r.status in (403, 429, 503):
        return True
    return bool(re.search(r"<title>\s*(?:just a moment|attention required|vercel security checkpoint|access denied)",
                          r.texto[:5000], re.I))


def _certificado(p):
    if p.scheme != "https":
        return
    porta = p.port or 443
    try:
        with socket.create_connection((p.hostname, porta), timeout=15) as s, \
                ssl.create_default_context().wrap_socket(s, server_hostname=p.hostname) as t:
            dias = int((ssl.cert_time_to_seconds(t.getpeercert()["notAfter"]) - time.time()) // 86400)
    except ssl.SSLCertVerificationError as exc:
        yield ("certificado-invalido", "Certificado HTTPS inválido", "high",
               f"O navegador não confia no certificado: {exc.verify_message}.",
               "O visitante vê um aviso de perigo, e alguém na mesma rede pode se passar pelo site.",
               "Emita um certificado válido para este domínio (Let's Encrypt é gratuito).", "CWE-295")
        return
    except OSError:
        return
    if dias < 10:
        yield ("certificado-vencendo", f"Certificado HTTPS vence em {dias} dia(s)", "medium",
               "A renovação automática pode ter falhado.", "Quando vencer, o navegador bloqueia o acesso ao site.",
               "Confira a renovação automática do certificado.", "CWE-298")


def _cabecalhos(r):
    https = r.url.startswith("https://")
    csp = r.get("content-security-policy").lower()
    if https and not r.get("strict-transport-security"):
        yield ("sem-hsts", "HTTPS não é obrigatório para o navegador", "low",
               "Falta o cabeçalho Strict-Transport-Security.",
               "Na primeira visita em uma rede insegura, alguém pode manter a pessoa na versão sem proteção.",
               "Envie `Strict-Transport-Security: max-age=31536000; includeSubDomains`.", "CWE-319")
    if "html" not in r.get("content-type"):
        return
    if not csp:
        yield ("sem-csp", "Sem política de conteúdo (CSP)", "low",
               "Falta o cabeçalho Content-Security-Policy.",
               "Se houver uma falha de XSS, nada limita o que o script invasor pode fazer.",
               "Defina uma CSP. Comece com `Content-Security-Policy-Report-Only` para não quebrar o site.", "CWE-1021")
    if "frame-ancestors" not in csp and not r.get("x-frame-options"):
        yield ("sem-protecao-frame", "O site pode ser aberto dentro de outro", "low",
               "Faltam X-Frame-Options e `frame-ancestors`.",
               "Uma página falsa pode esconder o seu site por baixo e enganar a pessoa para clicar onde não quer.",
               "Envie `X-Frame-Options: DENY`.", "CWE-1021")
    if r.get("x-content-type-options").lower() != "nosniff":
        yield ("sem-nosniff", "O navegador pode adivinhar o tipo dos arquivos", "info",
               "Falta `X-Content-Type-Options: nosniff`.",
               "Um arquivo enviado por usuário pode ser interpretado como script.",
               "Envie `X-Content-Type-Options: nosniff`.", "CWE-430")


def _cookies(r):
    for bruto in r.todos("set-cookie"):
        nome = bruto.split("=", 1)[0].strip()
        if not re.search(r"sess|auth|token|jwt|sid$", nome, re.I) or re.search(r"csrf|xsrf", nome, re.I):
            continue
        marcas = {p.split("=")[0].strip().lower() for p in bruto.split(";")[1:]}
        faltam = [n for n in ("HttpOnly", "Secure", "SameSite") if n.lower() not in marcas
                  and not (n == "Secure" and r.url.startswith("http://"))]
        if faltam:
            yield ("cookie-sem-protecao", f"Cookie {nome} sem proteção", "medium" if "HttpOnly" in faltam else "low",
                   f"Falta marcar: {', '.join(faltam)}.",
                   "Esse cookie parece ser de login. Sem as marcas, fica mais fácil roubar a sessão de alguém.",
                   f"Inclua {', '.join(faltam)} ao criar o cookie.", "CWE-1004")


def _cors(url):
    origem = "https://secscan-teste.invalid"
    r = pedir(url, Origin=origem)
    if r.get("access-control-allow-origin") == origem and r.get("access-control-allow-credentials").lower() == "true":
        yield ("cors-aberto", "Outros sites podem agir com o login do usuário", "high",
               "O site aceita qualquer origem junto com os cookies da pessoa.",
               "Uma página maliciosa pode ler dados da conta de quem estiver logado.",
               "Aceite só uma lista fixa de origens.", "CWE-942")


def _sem_https(p):
    if p.scheme != "https" or p.port not in (None, 443):
        return
    try:
        r = pedir(f"http://{p.hostname}/")
    except (OSError, http.client.HTTPException):
        return  # porta 80 fechada: não há versão insegura
    if 200 <= r.status < 300:
        yield ("http-sem-redirecionar", "O site também abre sem HTTPS", "medium",
               "A versão `http://` responde em vez de levar para a versão segura.",
               "Quem entrar por ela envia tudo sem proteção, inclusive senhas.",
               "Redirecione todo acesso HTTP para HTTPS.", "CWE-319")


def _scripts(pagina):
    """Procura chaves secretas no que o próprio site entrega a qualquer visitante."""
    base = urlsplit(pagina.url)
    urls = []
    for m in re.finditer(r"""<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*["']?([^"'\s>]+\.m?js(?:\?[^"'\s>]*)?)""",
                         pagina.texto, re.I):
        u = urljoin(pagina.url, m[1].replace("&amp;", "&"))
        if urlsplit(u)[:2] == base[:2] and u not in urls:
            urls.append(u)
    lidos, falhos = [pagina], 0
    for u in urls[:MAX_SCRIPTS]:
        try:
            r = pedir(u)
            if r.status == 200:
                lidos.append(r)
            else:
                falhos += 1
        except (OSError, http.client.HTTPException):
            falhos += 1
    achados = [
        achado("site", "segredo-no-site", f"Chave secreta publicada no site: {tipo}", "critical",
               f"O arquivo público do site contém uma {tipo}.",
               "Qualquer visitante pode copiar essa chave e usá-la em seu nome.",
               "Revogue a chave agora e gere outra, usada só no servidor.",
               caminho=r.url, cwe=["CWE-200"], provas={"Valor (oculto)": mascarar(valor)},
               identidade=f"{tipo}|{mascarar(valor)}")
        for r in lidos for tipo, valor in set(achar_segredos(r.texto))
    ]
    return achados, len(lidos) - 1, falhos + max(0, len(urls) - MAX_SCRIPTS)


def responde_tudo(pagina):
    """Sites de página única devolvem a mesma página para endereços que não existem."""
    p = urlsplit(pagina.url)
    r = pedir(f"{p.scheme}://{p.netloc}/secscan-{secrets.token_hex(6)}")
    return r.status == 200 and hashlib.sha256(r.corpo).digest() == hashlib.sha256(pagina.corpo).digest()


def analisar(pagina):
    p = urlsplit(pagina.url)
    itens, pulados = [], []
    for rotulo, passo in (("certificado", lambda: _certificado(p)), ("cabeçalhos", lambda: _cabecalhos(pagina)),
                          ("cookies", lambda: _cookies(pagina)), ("CORS", lambda: _cors(pagina.url)),
                          ("redirecionamento", lambda: _sem_https(p))):
        try:
            itens += list(passo())
        except (OSError, http.client.HTTPException):
            pulados.append(rotulo)
    achados = [
        achado("site", regra, titulo, sev, msg, risco, como, caminho=f"{p.scheme}://{p.netloc}/",
               cwe=[cwe], identidade=f"{regra}|{titulo if 'cookie' in regra else ''}")
        for regra, titulo, sev, msg, risco, como, cwe in itens]
    do_js, lidos, perdidos = _scripts(pagina)
    achados += do_js
    if perdidos:
        pulados.append(f"{perdidos} arquivo(s) JavaScript")
    detalhe = f"Certificado, cabeçalhos, cookies e {lidos} arquivo(s) JavaScript da página inicial conferidos."
    if pulados:
        return achados, etapa("site", NOME, "parcial", detalhe + " Não conferido: " + ", ".join(pulados) + ".")
    return achados, etapa("site", NOME, "ok", detalhe)
