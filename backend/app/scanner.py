"""Varredura de segurança com Semgrep."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import ia

EXCLUDES = [
    "node_modules", ".git", "venv", ".venv", "env", "__pycache__",
    ".next", ".nuxt", "dist", "build", "vendor", "site-packages",
    ".pytest_cache", "mypy_cache", "target/debug", "coverage", ".cache",
]

SEMGREP_TIMEOUT = int(os.environ.get("SECSCAN_TIMEOUT", "1800"))
LOCAL_RULES = Path(__file__).resolve().parent.parent / "rules" / "segredos.yaml"
# SECSCAN_RULES aceita lista separada por vírgula e substitui o conjunto inteiro.
RULES_CONFIG = os.environ.get("SECSCAN_RULES") or f"p/default,p/secrets,{LOCAL_RULES}"
# Em paralelo (-j padrão) o Semgrep deixa de reportar achado que acharia em série,
# sem erro nenhum. Medido em um projeto real: 1 achado vs 2.
JOBS = os.environ.get("SECSCAN_JOBS", "1")


def configs():
    return [c.strip() for c in RULES_CONFIG.split(",") if c.strip()]


def _config_label(cfg):
    return "regras locais" if cfg == str(LOCAL_RULES) else cfg


def _rule_id(raw):
    """Regra de arquivo vem prefixada com o caminho no disco; sobra só o nome."""
    ultimo = (raw or "").split(".")[-1]
    return ultimo if ultimo.startswith("secscan-") else (raw or "desconhecida")


def _candidates():
    scripts = "Scripts" if os.name == "nt" else "bin"
    suffix = ".exe" if os.name == "nt" else ""
    names = [f"semgrep{suffix}"]
    roots = [Path(sys.prefix), Path(getattr(sys, "base_prefix", sys.prefix)), Path.cwd()]
    for root in roots:
        for name in names:
            yield root / scripts / name


def find_semgrep():
    """Retorna o executável do Semgrep ou None."""
    local = next((str(p) for p in _candidates() if p.exists()), None)
    return local or shutil.which("semgrep")


def engine_status():
    binary = find_semgrep()
    if not binary:
        return {
            "installed": False,
            "binary": None,
            "version": None,
            "hint": "Rode: backend\\venv\\Scripts\\python.exe -m pip install semgrep",
        }
    return {
        "installed": True,
        "binary": binary,
        "version": _version(binary),
        "configs": [_config_label(c) for c in configs()],
        "offline_rules": os.environ.get("SECSCAN_RULES", "") != "",
    }


def _version(binary):
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() or None
    except Exception:
        return None


def _fingerprint(rule_id, file_path, line, snippet):
    raw = f"{rule_id}|{os.path.normcase(file_path)}|{line}|{snippet.strip()[:200]}"
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _file_lines(file_path):
    try:
        return Path(file_path).read_text(encoding="utf-8-sig", errors="replace").split("\n")
    except OSError:
        return []


def _context_lines(lines, line, window=3):
    start = max(1, line - window)
    end = min(len(lines), line + window)
    return [
        {"number": i, "text": lines[i - 1], "highlight": i == line}
        for i in range(start, end + 1)
    ]


def _severity(rule):
    """Gravidade da família, um nível abaixo quando a própria regra tem confiança baixa."""
    extra = rule.get("extra", {}) or {}
    meta = extra.get("metadata", {}) or {}
    sev = (extra.get("severity") or "WARNING").upper()
    conf = (meta.get("confidence") or "").upper()
    category = (meta.get("category") or "").lower()

    if category in ("lint", "performance", "best-practice", "inventory", "correctness"):
        return "info"

    catalogo = ia._match_catalogo(_rule_id(rule.get("check_id", "")))
    if catalogo and catalogo.get("severidade"):
        base = catalogo["severidade"]
        # Segredo não desce: o custo de ignorar uma chave real é alto demais.
        if conf == "LOW" and catalogo["familia"] != "hardcoded-secret":
            return {"critical": "high", "high": "medium", "medium": "low"}.get(base, base)
        return base

    base = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(sev, "low")
    if base == "medium" and conf == "HIGH":
        return "high"
    if base == "high" and conf == "LOW" and not meta.get("cwe"):
        return "medium"
    return base


def _cwe_list(meta):
    cwe = meta.get("cwe") or meta.get("CWE") or ""
    if isinstance(cwe, list):
        parts = [str(c) for c in cwe]
    else:
        parts = str(cwe).split(",")
    return [p.strip() for p in parts if p.strip()]


def _clean_path(raw, target):
    if not raw:
        return raw
    p = Path(raw)
    if not p.is_absolute():
        p = Path(target) / p
    try:
        return str(p.resolve())
    except Exception:
        return str(p)


def scan(target_path):
    """Varre a pasta e devolve o relatório. Nunca devolve achado inventado."""
    binary = find_semgrep()
    if not binary:
        raise RuntimeError(
            "Semgrep não está instalado no ambiente. Instale com "
            "python -m pip install semgrep antes de escanear."
        )

    cmd = [
        binary, "scan", "--json", "--quiet", "--metrics=off",
        "--timeout", "180", "--max-target-bytes", "1000000", "-j", JOBS,
    ]
    for cfg in configs():
        cmd += ["--config", cfg]
    for pattern in EXCLUDES:
        cmd += ["--exclude", pattern]
    cmd.append(target_path)

    proc = subprocess.run(
        cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=SEMGREP_TIMEOUT, env={**os.environ, "PYTHONUTF8": "1"},
    )

    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(detail or "O Semgrep terminou sem produzir resultado.")

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Saída do Semgrep ilegível: {exc}")

    findings = []
    for rule in data.get("results", []):
        extra = rule.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        line = rule.get("start", {}).get("line", 0)
        end_line = rule.get("end", {}).get("line", line)
        file_path = _clean_path(rule.get("path", ""), target_path)
        lines = _file_lines(file_path)
        # Sem login, o Semgrep devolve "requires login" em extra.lines; lemos do arquivo.
        snippet = "\n".join(lines[max(line - 1, 0):end_line])[:4000]
        rule_id = _rule_id(rule.get("check_id", ""))
        severity = _severity(rule)
        resumo = ia.summary(rule_id)
        findings.append({
            "title": resumo["title"],
            "familia": resumo["familia"],
            "curada": resumo["curada"],
            "fingerprint": _fingerprint(rule_id, file_path, line, snippet),
            "rule_id": rule_id,
            "short_rule": rule_id.split(".")[-1],
            "severity": severity,
            "category": (meta.get("category") or "outros").lower(),
            "confidence": (meta.get("confidence") or "").upper() or None,
            "message": (extra.get("message") or "Sem descrição na regra.").strip(),
            "fix": (extra.get("fix") or "").strip() or None,
            "cwe": _cwe_list(meta),
            "technology": [t for t in (meta.get("technology") or []) if isinstance(t, str)][:6],
            "references": [r for r in (meta.get("references") or []) if isinstance(r, str)][:4],
            "path": file_path,
            "file_name": os.path.basename(file_path),
            "line": line,
            "end_line": end_line,
            "code_snippet": snippet,
            "context": _context_lines(lines, line),
        })

    # A mesma regra pode marcar a linha duas vezes; o banco guarda uma só.
    findings = list({f["fingerprint"]: f for f in findings}.values())

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (severity_rank.get(f["severity"], 9), f["path"], f["line"]))

    scanned = data.get("paths", {}).get("scanned") or []
    issues = []
    for e in data.get("errors") or []:
        kind = e.get("type")
        if isinstance(kind, list):
            kind = kind[0] if kind else "unknown"
        issues.append({
            "kind": str(kind or "unknown"),
            "path": e.get("path") or "",
            "message": (e.get("message") or "").strip().splitlines()[0] if e.get("message") else "",
        })

    return {
        "engine": "semgrep",
        "engine_version": _version(binary),
        "configs": [_config_label(c) for c in configs()],
        "findings": findings,
        "files_scanned": len(scanned),
        "issues": issues,
        "semgrep_exit": proc.returncode,
    }
