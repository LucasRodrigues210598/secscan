"""Persistência local em SQLite (biblioteca padrão, sem dependência extra)."""
import json
import sqlite3
from contextlib import contextmanager
import threading
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DB_PATH = DATA_DIR / "secscan.db"
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'code',
    status TEXT NOT NULL,
    engine TEXT,
    engine_version TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    duration_s REAL,
    files_scanned INTEGER DEFAULT 0,
    total_findings INTEGER DEFAULT 0,
    counts_json TEXT,
    issues_json TEXT,
    coverage_json TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT,
    title TEXT,
    familia TEXT,
    curada INTEGER DEFAULT 0,
    severity TEXT,
    category TEXT,
    confidence TEXT,
    message TEXT,
    fix TEXT,
    cwe_json TEXT,
    references_json TEXT,
    path TEXT,
    file_name TEXT,
    line INTEGER,
    end_line INTEGER,
    code_snippet TEXT,
    context_json TEXT,
    evidence_json TEXT,
    etapa TEXT,
    chave TEXT,
    PRIMARY KEY (scan_id, fingerprint, line)
);
CREATE TABLE IF NOT EXISTS triagem (
    alvo TEXT NOT NULL,
    chave TEXT NOT NULL,
    status TEXT NOT NULL,
    nota TEXT NOT NULL,
    atualizado TEXT NOT NULL,
    PRIMARY KEY (alvo, chave)
);
CREATE TABLE IF NOT EXISTS roteiro (
    alvo TEXT NOT NULL,
    item TEXT NOT NULL,
    status TEXT NOT NULL,
    nota TEXT NOT NULL,
    atualizado TEXT NOT NULL,
    PRIMARY KEY (alvo, item)
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


def _conn():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


@contextmanager
def _db():
    """Transação com conexão fechada: o app fica horas aberto."""
    conn = _conn()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init():
    """Cria o schema e completa colunas de um banco de versão anterior."""
    with _lock, _db() as conn:
        conn.executescript(SCHEMA)
        have = {r["name"] for r in conn.execute("PRAGMA table_info(findings)")}
        for col, decl in (("title", "TEXT"), ("familia", "TEXT"), ("curada", "INTEGER DEFAULT 0"),
                          ("evidence_json", "TEXT"), ("etapa", "TEXT"), ("chave", "TEXT")):
            if col not in have:
                conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {decl}")
        scan_cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
        if "issues_json" not in scan_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN issues_json TEXT")
        if "coverage_json" not in scan_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN coverage_json TEXT")
        if "kind" not in scan_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN kind TEXT NOT NULL DEFAULT 'code'")


def _now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def start_scan(scan_id, path, kind="code"):
    with _lock, _db() as conn:
        conn.execute(
            "INSERT INTO scans (id, path, kind, status, created_at) VALUES (?, ?, ?, 'running', ?)",
            (scan_id, str(path), kind, _now()),
        )


def fail_scan(scan_id, error, duration_s):
    with _lock, _db() as conn:
        conn.execute(
            "UPDATE scans SET status='error', error=?, finished_at=?, duration_s=? WHERE id=?",
            (str(error)[:2000], _now(), duration_s, scan_id),
        )


def finish_scan(scan_id, report, duration_s):
    issues = report.get("issues", [])
    findings = report.get("findings", [])
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    with _lock, _db() as conn:
        conn.execute(
            """UPDATE scans SET status='done', finished_at=?, duration_s=?, engine=?,
               engine_version=?, files_scanned=?, total_findings=?, counts_json=?,
               issues_json=?, coverage_json=?, error=NULL
               WHERE id=?""",
            (_now(), duration_s, report.get("engine"), report.get("engine_version"),
             report.get("files_scanned", 0), len(findings), json.dumps(counts),
             json.dumps(issues), json.dumps(report.get("coverage") or []), scan_id),
        )
        for f in findings:
            conn.execute(
                """INSERT OR IGNORE INTO findings
                   (scan_id, fingerprint, rule_id, title, familia, curada, severity, category,
                    confidence, message, fix, cwe_json, references_json, path, file_name, line,
                    end_line, code_snippet, context_json, evidence_json, etapa, chave)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (scan_id, f["fingerprint"], f["rule_id"], f.get("title", ""),
                 f.get("familia"), 1 if f.get("curada") else 0, f["severity"], f["category"],
                 f.get("confidence"), f["message"], f.get("fix"), json.dumps(f.get("cwe") or []),
                 json.dumps(f.get("references") or []), f["path"], f["file_name"], f["line"],
                 f["end_line"], f.get("code_snippet", ""), json.dumps(f.get("context") or []),
                 json.dumps(f.get("evidence") or {}), f.get("etapa"), f.get("chave")),
            )


def abandon_running():
    """Varredura 'running' sem processo ativo só existe se o backend caiu no meio."""
    with _lock, _db() as conn:
        conn.execute(
            "UPDATE scans SET status='error', error=?, finished_at=? WHERE status='running'",
            ("a varredura foi interrompida porque o servidor local foi fechado", _now()),
        )


def _row_to_scan(row, findings=None):
    scan = {
        "id": row["id"],
        "path": row["path"],
        "kind": row["kind"],
        "status": row["status"],
        "engine": row["engine"],
        "engine_version": row["engine_version"],
        "created_at": row["created_at"],
        "finished_at": row["finished_at"],
        "duration_s": row["duration_s"],
        "files_scanned": row["files_scanned"],
        "total_findings": row["total_findings"],
        "counts": json.loads(row["counts_json"] or "{}"),
        "issues": json.loads(row["issues_json"] or "[]") if row["issues_json"] else [],
        "coverage": json.loads(row["coverage_json"] or "[]"),
        "error": row["error"],
    }
    if findings is not None:
        scan["findings"] = findings
    return scan


def _row_to_finding(row):
    return {
        "fingerprint": row["fingerprint"],
        "rule_id": row["rule_id"],
        "title": row["title"],
        "familia": row["familia"],
        "curada": bool(row["curada"]),
        "severity": row["severity"],
        "category": row["category"],
        "confidence": row["confidence"],
        "message": row["message"],
        "fix": row["fix"],
        "cwe": json.loads(row["cwe_json"] or "[]"),
        "references": json.loads(row["references_json"] or "[]"),
        "path": row["path"],
        "file_name": row["file_name"],
        "line": row["line"],
        "end_line": row["end_line"],
        "code_snippet": row["code_snippet"],
        "context": json.loads(row["context_json"] or "[]"),
        "evidence": json.loads(row["evidence_json"] or "{}"),
        "etapa": row["etapa"],
        "chave": row["chave"],
    }


def delete_scan(scan_id):
    with _lock, _db() as conn:
        conn.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))


def list_scans(limit=50):
    with _lock, _db() as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_row_to_scan(r) for r in rows]


def get_scan(scan_id):
    with _lock, _db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            return None
        findings = [_row_to_finding(f) for f in conn.execute(
            """SELECT * FROM findings WHERE scan_id=?
               ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                      WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                        path, line""",
            (scan_id,),
        ).fetchall()]
    return _row_to_scan(row, findings)


def alvo_de(scan):
    """O mesmo projeto escrito com outra caixa ou barra final é o mesmo alvo."""
    return f"{scan['kind']}|{scan['path'].rstrip('/' + chr(92)).lower()}"


def anterior(scan):
    """Última varredura concluída do mesmo alvo, antes desta."""
    with _lock, _db() as conn:
        linhas = conn.execute(
            "SELECT id, path, kind FROM scans WHERE status='done' AND kind=? AND id<>? AND created_at<=? "
            "AND rowid < (SELECT rowid FROM scans WHERE id=?) ORDER BY rowid DESC",
            (scan["kind"], scan["id"], scan["created_at"], scan["id"])).fetchall()
    alvo = alvo_de(scan)
    return next((get_scan(r["id"]) for r in linhas if alvo_de(r) == alvo), None)


def _anotar(tabela, coluna, alvo, chave, status, nota):
    with _lock, _db() as conn:
        if status is None:
            conn.execute(f"DELETE FROM {tabela} WHERE alvo=? AND {coluna}=?", (alvo, chave))
        else:
            conn.execute(
                f"INSERT OR REPLACE INTO {tabela} (alvo, {coluna}, status, nota, atualizado) VALUES (?,?,?,?,?)",
                (alvo, chave, status, nota, _now()))


def _anotacoes(tabela, coluna, alvo):
    with _lock, _db() as conn:
        return {r[coluna]: {"status": r["status"], "nota": r["nota"], "atualizado": r["atualizado"]}
                for r in conn.execute(f"SELECT * FROM {tabela} WHERE alvo=?", (alvo,))}


def salvar_triagem(alvo, chave, status, nota):
    _anotar("triagem", "chave", alvo, chave, status, nota)


def triagem(alvo):
    return _anotacoes("triagem", "chave", alvo)


def salvar_roteiro(alvo, item, status, nota):
    _anotar("roteiro", "item", alvo, item, status, nota)


def roteiro(alvo):
    return _anotacoes("roteiro", "item", alvo)
