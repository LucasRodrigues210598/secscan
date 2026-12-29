"""Junta as etapas de análise e registra o que foi, e o que não foi, testado."""
import hashlib
import http.client
import logging
import re
from pathlib import Path

from . import dast, deps, historico_git, nuvem, scanner, site_passivo
from .comum import etapa

log = logging.getLogger("uvicorn.error")
ORDEM = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONF = {"HIGH": 0, "MEDIUM": 1, None: 1, "LOW": 2}


def _semgrep(raiz):
    r = scanner.scan(raiz)
    for f in r["findings"]:
        f["etapa"] = "codigo"
    detalhe = f"{r['files_scanned']} arquivo(s) lidos pelo Semgrep."
    if not r["files_scanned"]:
        return r, etapa("codigo", "Código do programa", "nao_aplicavel", "O Semgrep não encontrou arquivos que saiba analisar.")
    if r["issues"]:
        return r, etapa("codigo", "Código do programa", "parcial",
                        detalhe + f" {len(r['issues'])} aviso(s) de trecho que ele não conseguiu interpretar.")
    return r, etapa("codigo", "Código do programa", "ok", detalhe)


def _nuclei(url, tudo_responde):
    nome = "Endereços e painéis expostos"
    r = dast.scan(url)
    for f in r["findings"]:
        f["etapa"] = "exposicao"
    n, erros = r["requests"], r["errors"]
    if not n:
        raise RuntimeError("O Nuclei terminou sem fazer nenhum teste.")
    detalhe = f"{n} testes feitos pelo Nuclei, {erros} sem resposta útil."
    motivos = []
    if erros > n * 0.6:
        motivos.append("a maioria dos testes falhou")
    try:
        if site_passivo.bloqueado(site_passivo.abrir(url)):
            motivos.append("o site passou a bloquear os acessos durante a varredura")
    except site_passivo.SemResposta:
        motivos.append("o site parou de responder durante a varredura")
    if motivos:
        return r, etapa("exposicao", nome, "parcial", detalhe + " Resultado incompleto: " + "; ".join(motivos) + ".")
    if tudo_responde:
        detalhe += (" O site devolve a página inicial para qualquer endereço, o que é comum em sites de página única; "
                    "por isso esta etapa tem alcance menor.")
    return r, etapa("exposicao", nome, "ok", detalhe)


def _rodar(chave, nome, passo):
    """Uma etapa com defeito não derruba as outras, mas aparece como falha."""
    try:
        return passo()
    except Exception as exc:
        log.exception("Etapa %s falhou", chave)
        return None, etapa(chave, nome, "falhou", str(exc)[:600] or type(exc).__name__)


def _chaves(achados, raiz):
    """Identidade que sobrevive a mudança de linha, para comparar varreduras e lembrar decisões."""
    vezes = {}
    for f in achados:
        caminho = f["path"]
        if raiz:
            try:
                caminho = Path(caminho).relative_to(Path(raiz).resolve()).as_posix()
            except ValueError:
                pass
        essencia = f.pop("identidade", None) or re.sub(r"\s+", " ", f.get("code_snippet") or "").strip()
        base = f"{f['etapa']}|{f['rule_id']}|{caminho.lower() if raiz else caminho}|{essencia}"
        vezes[base] = vezes.get(base, 0) + 1
        f["chave"] = hashlib.sha256(f"{base}|{vezes[base]}".encode("utf-8", "replace")).hexdigest()[:24]


def _relatorio(motor, versao, achados, cobertura, arquivos, avisos, raiz=None):
    if all(e["status"] in ("falhou", "pulado", "nao_aplicavel") for e in cobertura) \
            and any(e["status"] == "falhou" for e in cobertura):
        raise RuntimeError("Nenhuma análise funcionou. " + " ".join(
            f"{e['nome']}: {e['detalhe']}" for e in cobertura if e["status"] == "falhou"))
    achados.sort(key=lambda f: (f["path"], f["line"]))
    _chaves(achados, raiz)
    achados.sort(key=lambda f: (ORDEM.get(f["severity"], 9), CONF.get(f["confidence"], 1), f["path"], f["line"]))
    return {"engine": motor, "engine_version": versao, "findings": achados, "coverage": cobertura,
            "files_scanned": arquivos, "issues": avisos}


def varrer_codigo(raiz, progresso=lambda nome: None, consultar_osv=True):
    raiz = str(Path(raiz).resolve())
    achados, cobertura = [], []
    progresso("Código do programa")
    r, e = _rodar("codigo", "Código do programa", lambda: _semgrep(raiz))
    r = r or {"findings": [], "files_scanned": 0, "issues": [], "engine_version": None}
    achados += r["findings"]
    cobertura.append(e)
    if consultar_osv:
        passos = [("dependencias", deps)]
    else:
        passos = []
        cobertura.append(etapa("dependencias", deps.NOME, "pulado", "Você desligou a consulta ao OSV.dev."))
    for chave, modulo in passos + [("historico", historico_git), ("nuvem", nuvem)]:
        progresso(modulo.NOME)
        novos, e = _rodar(chave, modulo.NOME, lambda m=modulo: m.analisar(raiz))
        achados += novos or []
        cobertura.append(e)
    return _relatorio("semgrep", r["engine_version"], achados, cobertura, r["files_scanned"], r["issues"], raiz)


def varrer_site(url, progresso=lambda nome: None):
    url = dast.normalizar_url(url)
    achados, cobertura = [], []
    progresso(site_passivo.NOME)
    pagina = site_passivo.abrir(url)
    if site_passivo.bloqueado(pagina):
        raise RuntimeError(f"O site respondeu com um bloqueio ou erro (código {pagina.status}), então nada foi testado. "
                           "Se o site é seu, libere o seu acesso na hospedagem e tente de novo.")
    novos, e = _rodar("site", site_passivo.NOME, lambda: site_passivo.analisar(pagina))
    achados += novos or []
    cobertura.append(e)
    try:
        tudo_responde = site_passivo.responde_tudo(pagina)
    except (OSError, http.client.HTTPException):
        tudo_responde = False
    progresso("Endereços e painéis expostos")
    r, e = _rodar("exposicao", "Endereços e painéis expostos", lambda: _nuclei(url, tudo_responde))
    achados += r["findings"] if r else []
    cobertura.append(e)
    return _relatorio("nuclei", None, achados, cobertura, 1, [])
