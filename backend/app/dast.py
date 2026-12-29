"""Varredura de site com Nuclei. Falha do motor vira erro, nunca "nada encontrado"."""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

NUCLEI_TIMEOUT = int(os.environ.get("SECSCAN_WEB_TIMEOUT", "900"))
TEMPLATES = ["http/exposed-panels/", "http/misconfiguration/", "http/exposures/"]
SEVERIDADES = "medium,high,critical"  # .git exposto, por exemplo, é "medium" no Nuclei
SEVERIDADES_VALIDAS = {"critical", "high", "medium", "low", "info"}


def find_nuclei():
    """Ordem: SECSCAN_NUCLEI, PATH, pastas comuns e Downloads do usuário."""
    configurado = os.environ.get("SECSCAN_NUCLEI")
    if configurado:
        return configurado if Path(configurado).is_file() else None
    no_path = shutil.which("nuclei")
    if no_path:
        return no_path
    if os.name != "nt":
        return None
    candidatos = [Path(r"C:\nuclei\nuclei.exe"), Path(r"C:\Program Files\nuclei\nuclei.exe")]
    candidatos += sorted((Path.home() / "Downloads").glob("nuclei*/nuclei.exe"), reverse=True)
    return next((str(c) for c in candidatos if c.is_file()), None)


def normalizar_url(url):
    url = (url or "").strip().strip('"')
    if "://" not in url:
        url = "https://" + url
    try:
        partes = urlsplit(url)
        partes.port  # levanta ValueError se a porta for inválida
    except ValueError:
        raise ValueError("Endereço inválido. Ex.: https://exemplo.com.br") from None
    if partes.scheme not in ("http", "https") or not partes.hostname or re.search(r"\s", url):
        raise ValueError("Endereço inválido. Ex.: https://exemplo.com.br")
    return url


def montar_comando(binario, url):
    cmd = [binario, "-u", url]
    for template in TEMPLATES:
        cmd += ["-t", template]
    return cmd + [
        "-severity", SEVERIDADES, "-jsonl", "-silent", "-no-color", "-omit-template",
        "-disable-update-check", "-no-interactsh", "-no-stdin", "-timeout", "10",
        "-stats", "-stats-json", "-stats-interval", "5",
    ]


def _lista(valor):
    if not valor:
        return []
    return [str(v) for v in valor] if isinstance(valor, list) else [str(valor)]


def _achado(item, url):
    info = item.get("info") or {}
    template = item.get("template-id") or "desconhecido"
    local = item.get("matched-at") or item.get("host") or url
    matcher = item.get("matcher-name") or ""
    severidade = str(info.get("severity") or "info").lower()
    bruto = f"{template}|{local}|{matcher}"
    return {
        "title": info.get("name") or template,
        "familia": None,
        "curada": False,
        "fingerprint": hashlib.sha256(bruto.encode("utf-8")).hexdigest()[:16],
        "rule_id": template,
        "severity": severidade if severidade in SEVERIDADES_VALIDAS else "info",
        "category": "web",
        "confidence": None,
        "message": (info.get("description") or matcher or "Sem descrição no template.").strip(),
        "fix": (info.get("remediation") or "").strip() or None,
        "cwe": [c.upper() for c in _lista((info.get("classification") or {}).get("cwe-id"))],
        "references": _lista(info.get("reference"))[:4],
        "path": local,
        "file_name": urlsplit(url).netloc,
        "line": 0,
        "end_line": 0,
        "code_snippet": "",
        "context": [],
        "evidence": {
            "risco": "O endereço está acessível a qualquer pessoa. O impacto depende do que ele mostra: confira abrindo.",
            "Requisição": (item.get("request") or "")[:2000],
            "Resposta": (item.get("response") or "")[:2000],
        },
        "identidade": f"{template}|{matcher}",
    }


def _contagem(stderr):
    """Última linha de estatística: quantos testes foram feitos e quantos falharam."""
    for linha in reversed((stderr or "").splitlines()):
        if linha.startswith("{") and '"requests"' in linha:
            try:
                dados = json.loads(linha)
                return int(dados["requests"]), int(dados.get("errors", 0))
            except (ValueError, KeyError):
                continue
    return 0, 0


def scan(url):
    """Varre a URL e devolve o relatório no mesmo formato do scanner de código."""
    url = normalizar_url(url)
    nuclei = find_nuclei()
    if not nuclei:
        raise RuntimeError(
            "Nuclei não encontrado. Baixe em https://github.com/projectdiscovery/nuclei/releases "
            "e deixe no PATH, ou aponte o executável na variável SECSCAN_NUCLEI."
        )
    try:
        proc = subprocess.run(
            montar_comando(nuclei, url), stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=NUCLEI_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"A varredura do site passou de {NUCLEI_TIMEOUT}s e foi interrompida.") from None

    if proc.returncode != 0:
        detalhe = (proc.stderr or proc.stdout or "").strip()[-1500:]
        raise RuntimeError(f"O Nuclei falhou (código {proc.returncode}): {detalhe or 'sem detalhes'}")

    feitos, erros = _contagem(proc.stderr)
    achados = {}
    for linha in proc.stdout.splitlines():
        if not linha.strip():
            continue
        try:
            item = json.loads(linha)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Saída do Nuclei ilegível: {linha[:200]}") from exc
        achado = _achado(item, url)
        achados.setdefault(achado["fingerprint"], achado)

    return {
        "engine": "nuclei",
        "engine_version": None,
        "findings": list(achados.values()),
        "files_scanned": 1,
        "issues": [],
        "requests": feitos,
        "errors": erros,
    }
