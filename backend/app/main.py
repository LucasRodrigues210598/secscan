"""SecScan — API local que serve a interface e o motor de varredura."""
import logging
import threading
import time
import uuid
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import dast, db, fixer, ia, motor, relatorio, revisao, roteiro, scanner

RAIZ = Path(__file__).resolve().parents[2]
FRONTEND_DIR = RAIZ / "frontend"
EXEMPLOS_DIR = RAIZ / "exemplos-vulneraveis"
HOSTS_LOCAIS = {"127.0.0.1", "localhost"}

log = logging.getLogger("uvicorn.error")

app = FastAPI(title="SecScan — Análise de segurança de código", version="1.0.0")
db.init()
db.abandon_running()

_ACTIVE = {}  # scan_id -> etapa em andamento
_FIX_LOCK = threading.Lock()


@app.middleware("http")
async def so_local(request: Request, call_next):
    """Barra outros sites: o Host impede DNS rebinding e o Origin impede CSRF."""
    host = request.headers.get("host", "")
    try:
        nome = urlsplit(f"//{host}").hostname
    except ValueError:
        nome = None
    if nome not in HOSTS_LOCAIS:
        return JSONResponse({"detail": "Acesso permitido apenas pelo endereço local."}, 403)
    origem = request.headers.get("origin")
    if origem is not None and origem != f"{request.url.scheme}://{host}":
        return JSONResponse({"detail": "Origem não permitida."}, 403)
    return await call_next(request)


class ScanRequest(BaseModel):
    path: str = Field(..., description="Pasta absoluta a varrer")
    consultar_osv: bool = True


class ExplainRequest(BaseModel):
    finding: dict


class FixRequest(BaseModel):
    """O arquivo e a linha vêm do banco, nunca de quem chama."""
    scan_id: str
    fingerprint: str


class WebScanRequest(BaseModel):
    url: str
    autorizado: bool = False


class TriagemRequest(BaseModel):
    chave: str
    status: Literal["aberto", "falso_positivo", "risco_aceito"]
    nota: str = Field("", max_length=500)


class RoteiroRequest(BaseModel):
    item: str
    status: Literal["pendente", "passou", "falhou", "nao_se_aplica"]
    nota: str = Field("", max_length=500)


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/api/engine")
def engine():
    return {
        **scanner.engine_status(),
        "nuclei": dast.find_nuclei(),
        "sample_path": str(EXEMPLOS_DIR) if EXEMPLOS_DIR.is_dir() else None,
    }


def _iniciar(alvo, kind, varrer):
    scan_id = uuid.uuid4().hex[:12]
    db.start_scan(scan_id, alvo, kind)
    _ACTIVE[scan_id] = "Preparando"
    threading.Thread(target=_run_scan, args=(scan_id, alvo, varrer), daemon=True).start()
    return {"scan_id": scan_id, "status": "running", "path": alvo, "kind": kind}


def _run_scan(scan_id, alvo, varrer):
    started = time.time()
    try:
        report = varrer(alvo, lambda nome: _ACTIVE.__setitem__(scan_id, nome))
        db.finish_scan(scan_id, report, round(time.time() - started, 1))
    except Exception as exc:  # motor ausente, timeout, saída inválida
        log.exception("Varredura %s falhou", scan_id)
        db.fail_scan(scan_id, exc, round(time.time() - started, 1))
    finally:
        _ACTIVE.pop(scan_id, None)


@app.post("/api/scan")
def start_scan(req: ScanRequest):
    alvo = Path(req.path.strip().strip('"'))
    if not alvo.is_absolute():
        raise HTTPException(400, "Informe o caminho completo da pasta. Ex.: C:\\projetos\\meuapp")
    if not alvo.exists():
        raise HTTPException(400, f"Caminho não existe: {alvo}")
    if not alvo.is_dir():
        raise HTTPException(400, "Informe uma pasta, não um arquivo. Ex.: C:\\projetos\\meuapp")
    return _iniciar(str(alvo), "code", lambda a, p: motor.varrer_codigo(a, p, req.consultar_osv))


@app.post("/api/scan-web")
def start_web_scan(req: WebScanRequest):
    if not req.autorizado:
        raise HTTPException(400, "Confirme que o site é seu ou que você tem autorização por escrito.")
    try:
        url = dast.normalizar_url(req.url)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return _iniciar(url, "web", motor.varrer_site)


@app.get("/api/scans")
def scans():
    return db.list_scans()


def _scan_ou_404(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Varredura não encontrada")
    return scan


@app.get("/api/scans/{scan_id}")
def scan_detail(scan_id: str):
    scan = _scan_ou_404(scan_id)
    scan["running"] = scan_id in _ACTIVE
    return revisao.completar(scan)


@app.post("/api/scans/{scan_id}/triagem")
def salvar_triagem(scan_id: str, req: TriagemRequest):
    scan = _scan_ou_404(scan_id)
    if not any(f["chave"] == req.chave for f in scan["findings"]):
        raise HTTPException(404, "Achado não encontrado nesta varredura")
    nota = req.nota.strip()
    if req.status != "aberto" and len(nota) < 5:
        raise HTTPException(400, "Escreva o motivo. Ele aparece no relatório.")
    db.salvar_triagem(db.alvo_de(scan), req.chave, None if req.status == "aberto" else req.status, nota)
    return {"ok": True}


@app.post("/api/scans/{scan_id}/roteiro")
def salvar_roteiro(scan_id: str, req: RoteiroRequest):
    scan = _scan_ou_404(scan_id)
    if req.item not in roteiro.IDS:
        raise HTTPException(404, "Teste não encontrado")
    db.salvar_roteiro(db.alvo_de(scan), req.item, None if req.status == "pendente" else req.status, req.nota.strip())
    return {"ok": True}


@app.get("/api/scans/{scan_id}/relatorio", response_class=HTMLResponse)
def ver_relatorio(scan_id: str, cliente: str = "", responsavel: str = ""):
    scan = _scan_ou_404(scan_id)
    if scan["status"] != "done":
        raise HTTPException(409, "A varredura ainda não terminou.")
    return HTMLResponse(relatorio.gerar(revisao.completar(scan), cliente[:120], responsavel[:120]),
                        headers={"Content-Security-Policy": relatorio.CSP, "Cache-Control": "no-store"})


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str):
    _scan_ou_404(scan_id)
    if scan_id in _ACTIVE:
        raise HTTPException(409, "Espere a varredura terminar antes de excluir.")
    db.delete_scan(scan_id)
    return {"deleted": scan_id}


@app.get("/api/scans/{scan_id}/status")
def scan_status(scan_id: str):
    scan = _scan_ou_404(scan_id)
    return {
        "scan_id": scan_id,
        "status": scan["status"],
        "running": scan_id in _ACTIVE,
        "etapa": _ACTIVE.get(scan_id),
        "elapsed_s": scan["duration_s"],
        "total_findings": scan["total_findings"],
        "files_scanned": scan["files_scanned"],
        "error": scan["error"],
    }


@app.post("/api/explain")
def explain(req: ExplainRequest):
    return ia.explain(req.finding)


def _achado_para_corrigir(req):
    scan = _scan_ou_404(req.scan_id)
    if scan["kind"] != "code":
        raise HTTPException(400, "Só achados de código podem ser corrigidos.")
    achado = next((f for f in scan["findings"] if f["fingerprint"] == req.fingerprint), None)
    if achado is None:
        raise HTTPException(404, "Achado não encontrado nesta varredura")
    return achado, scan["path"]


@app.post("/api/fix/preview")
def preview_fix(req: FixRequest):
    return fixer.planejar(*_achado_para_corrigir(req))


@app.post("/api/fix")
def fix_code(req: FixRequest):
    achado, raiz = _achado_para_corrigir(req)
    try:
        with _FIX_LOCK:
            return fixer.aplicar(achado, raiz)
    except fixer.CorrecaoIndisponivel as exc:
        raise HTTPException(400, str(exc)) from None
    except OSError as exc:
        raise HTTPException(500, f"Não consegui gravar o arquivo: {exc}") from exc


app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
