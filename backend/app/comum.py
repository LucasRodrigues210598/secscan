"""Peças usadas por todas as etapas de análise."""
import hashlib
import os
import re
from pathlib import Path

PASTAS_IGNORADAS = {
    "node_modules", ".git", "venv", ".venv", "env", "__pycache__", ".next", ".nuxt", "dist",
    "build", "vendor", "site-packages", ".pytest_cache", ".mypy_cache", "coverage", ".cache",
}
LIMITE_ARQUIVO = 2_000_000


def achado(etapa, regra, titulo, severidade, mensagem, risco, como, *, caminho="", linha=0,
           trecho="", contexto=None, confianca="HIGH", cwe=(), referencias=(), provas=None,
           identidade=None):
    """Monta um achado no formato do banco. `identidade` é o que o reconhece em outra varredura."""
    bruto = f"{regra}|{caminho}|{linha}|{identidade or trecho}"
    return {
        "etapa": etapa, "title": titulo, "familia": None, "curada": True,
        "fingerprint": hashlib.sha256(bruto.encode("utf-8", "replace")).hexdigest()[:16],
        "rule_id": regra, "severity": severidade, "category": "security", "confidence": confianca,
        "message": mensagem, "fix": como, "cwe": list(cwe), "references": list(referencias)[:4],
        "path": str(caminho), "file_name": os.path.basename(str(caminho)) or str(caminho),
        "line": linha, "end_line": linha, "code_snippet": trecho, "context": contexto or [],
        "evidence": {"risco": risco, **(provas or {})}, "identidade": identidade,
    }


def etapa(chave, nome, status, detalhe):
    """status: ok | parcial | falhou | pulado | nao_aplicavel"""
    return {"etapa": chave, "nome": nome, "status": status, "detalhe": detalhe}


def percorrer(raiz):
    """Arquivos do projeto, sem dependências nem saída de build, e sem seguir links."""
    for pasta, subpastas, nomes in os.walk(raiz):
        subpastas[:] = [s for s in subpastas if s not in PASTAS_IGNORADAS]
        for nome in nomes:
            arquivo = Path(pasta) / nome
            if not arquivo.is_symlink():
                yield arquivo


def ler_texto(arquivo):
    try:
        if arquivo.stat().st_size > LIMITE_ARQUIVO:
            return None
        return arquivo.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def contexto(linhas, n, janela=3):
    return [{"number": i, "text": linhas[i - 1], "highlight": i == n}
            for i in range(max(1, n - janela), min(len(linhas), n + janela) + 1)]


# Só formatos inconfundíveis. A chave web do Firebase (AIza...) fica de fora: ela é pública por projeto.
FORMATOS_SEGREDO = [
    ("chave privada", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("chave de acesso da AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("chave secreta da Stripe", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("token do GitHub", re.compile(r"\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})\b")),
    ("access token do Mercado Pago", re.compile(r"\bAPP_USR-\d{10,}-\d{6}-[0-9a-f]{32}-\d+\b")),
    ("token do Slack", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{20,}\b")),
    ("chave do SendGrid", re.compile(r"\bSG\.[\w-]{20,}\.[\w-]{40,}")),
    ("chave da OpenAI ou Anthropic", re.compile(r"\bsk-(?:proj-|ant-|svcacct-)[\w-]{30,}")),
    ("chave secreta do Supabase", re.compile(r"\bsb_secret_[\w-]{20,}")),
    ("token de bot do Telegram", re.compile(r"\b\d{8,10}:AA[\w-]{33}\b")),
]
_JWT = re.compile(r"\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{10,}")


def achar_segredos(texto):
    """Devolve (tipo, valor) para cada segredo de formato conhecido."""
    import base64
    import json
    for tipo, padrao in FORMATOS_SEGREDO:
        for m in padrao.finditer(texto):
            yield tipo, m[0]
    for m in _JWT.finditer(texto):
        try:
            corpo = json.loads(base64.urlsafe_b64decode(m[1] + "=" * (-len(m[1]) % 4)))
        except ValueError:
            continue
        # A chave "anon" do Supabase é pública; a "service_role" ignora todas as regras de acesso.
        if isinstance(corpo, dict) and corpo.get("role") == "service_role":
            yield "chave service_role do Supabase", m[0]


def mascarar(valor):
    if valor.startswith("-----"):
        return valor
    return f"{valor[:6]}…{valor[-3:]} ({len(valor)} caracteres)"
