import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from app import db

# O módulo main abre o banco ao ser importado: desvia para um temporário antes disso.
_TMP = tempfile.TemporaryDirectory()
db.DATA_DIR = Path(_TMP.name)
db.DB_PATH = db.DATA_DIR / "teste.db"

from fastapi.testclient import TestClient  # noqa: E402

from app import dast, fixer, main, motor  # noqa: E402


def relatorio(arquivo):
    return {"engine": "semgrep", "engine_version": "1", "files_scanned": 1, "issues": [], "coverage": [{"etapa": "codigo", "nome": "Código", "status": "ok", "detalhe": "d"}],
            "findings": [{
        "etapa": "codigo", "chave": "k1",
        "fingerprint": "f1", "rule_id": "secscan-hardcoded-secret", "familia": "hardcoded-secret",
        "severity": "high", "category": "security", "message": "m", "path": str(arquivo),
        "file_name": arquivo.name, "line": 1, "end_line": 1,
        "context": [{"number": 1, "text": 'TOKEN = "abc12345"', "highlight": True}]}]}


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.api = TestClient(main.app, base_url="http://127.0.0.1:8710")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pasta = Path(tmp.name) / "p"
        self.pasta.mkdir()
        self.arquivo = self.pasta / "a.py"
        self.arquivo.write_bytes(b'TOKEN = "abc12345"\n')
        patch = mock.patch.object(fixer, "BACKUP_DIR", Path(tmp.name) / "b")
        patch.start()
        self.addCleanup(patch.stop)

    def esperar(self, scan_id):
        for _ in range(100):
            scan = self.api.get(f"/api/scans/{scan_id}").json()
            if not scan["running"]:
                return scan
            time.sleep(0.05)
        self.fail("a varredura não terminou")

    def varrer(self, rel=None):
        with mock.patch.object(motor, "varrer_codigo", return_value=relatorio(self.arquivo) if rel is None else rel):
            r = self.api.post("/api/scan", json={"path": str(self.pasta)})
            return self.esperar(r.json()["scan_id"])

    def test_bloqueia_outros_sites(self):
        self.assertEqual(self.api.get("/api/scans", headers={"host": "evil.example"}).status_code, 403)
        for origem in ("http://evil.example", "null", "http://127.0.0.1:3000"):
            r = self.api.post("/api/scan", json={"path": "x"}, headers={"origin": origem})
            self.assertEqual(r.status_code, 403)
        ok = {"origin": "http://127.0.0.1:8710"}
        self.assertEqual(self.api.get("/api/scans", headers=ok).status_code, 200)

    def test_corrige_pelo_achado_salvo(self):
        scan = self.varrer()
        corpo = {"scan_id": scan["id"], "fingerprint": "f1"}
        self.assertTrue(self.api.post("/api/fix/preview", json=corpo).json()["disponivel"])
        self.assertEqual(self.api.post("/api/fix", json=corpo).status_code, 200)
        self.assertIn(b"os.environ", self.arquivo.read_bytes())
        self.assertEqual(self.api.post("/api/fix", json=corpo).status_code, 400)

    def test_nao_aceita_caminho_de_quem_chama(self):
        r = self.api.post("/api/fix", json={"tipo": "hardcoded-secret", "file_path": str(self.arquivo),
                                            "line": 1, "code_snippet": ""})
        self.assertEqual(r.status_code, 422)

    def test_varredura_web_entra_no_historico(self):
        rel = {"engine": "nuclei", "findings": [dast._achado({"template-id": "t", "request": "GET /"}, "https://a.test")]}
        with mock.patch.object(motor, "varrer_site", return_value=rel):
            scan = self.esperar(self.api.post("/api/scan-web", json={"url": "a.test", "autorizado": True}).json()["scan_id"])
        self.assertEqual((scan["kind"], scan["status"]), ("web", "done"))
        self.assertEqual(scan["findings"][0]["evidence"]["Requisição"], "GET /")

    def test_site_exige_autorizacao(self):
        self.assertEqual(self.api.post("/api/scan-web", json={"url": "a.test"}).status_code, 400)

    def test_triagem_exige_motivo_e_vale_na_proxima_varredura(self):
        url = f"/api/scans/{self.varrer()['id']}/triagem"
        corpo = {"chave": "k1", "status": "falso_positivo", "nota": ""}
        self.assertEqual(self.api.post(url, json=corpo).status_code, 400)
        self.assertEqual(self.api.post(url, json={**corpo, "nota": "valor de teste"}).status_code, 200)
        self.assertEqual(self.varrer()["findings"][0]["triagem"]["nota"], "valor de teste")
        self.api.post(url, json={"chave": "k1", "status": "aberto"})
        self.assertIsNone(self.varrer()["findings"][0]["triagem"])

    def test_compara_com_a_anterior(self):
        self.varrer()
        vazio = {**relatorio(self.arquivo), "findings": []}
        self.assertEqual(len(self.varrer(vazio)["comparacao"]["resolvidos"]), 1)
        self.assertTrue(self.varrer()["findings"][0]["novo"])

    def test_etapa_que_falhou_nao_vira_resolvido(self):
        self.varrer()
        falhou = {**relatorio(self.arquivo), "findings": [],
                  "coverage": [{"etapa": "codigo", "nome": "Código", "status": "falhou", "detalhe": "d"}]}
        comp = self.varrer(falhou)["comparacao"]
        self.assertEqual((comp["resolvidos"], comp["sem_comparacao"]), ([], ["Código"]))

    def test_relatorio_escapa_html_e_esconde_segredo(self):
        rel = relatorio(self.arquivo)
        rel["findings"][0].update(title="<script>x</script>", code_snippet='TOKEN = "abc12345"')
        scan = self.varrer(rel)
        r = self.api.get(f"/api/scans/{scan['id']}/relatorio", params={"cliente": "<b>Loja</b>"})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("<script>x", r.text)
        self.assertNotIn("<b>Loja", r.text)
        self.assertNotIn("abc12345", r.text)
        self.assertNotIn(str(self.pasta.parent), r.text)
        self.assertIn("a.py:1", r.text)
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])

    def test_roteiro(self):
        scan = self.varrer()
        url = f"/api/scans/{scan['id']}/roteiro"
        self.assertEqual(self.api.post(url, json={"item": "preco", "status": "falhou", "nota": "n"}).status_code, 200)
        self.assertEqual(self.api.post(url, json={"item": "nao-existe", "status": "falhou"}).status_code, 404)
        item = next(i for i in self.varrer()["roteiro"] if i["id"] == "preco")
        self.assertEqual(item["status"], "falhou")

    def test_excluir(self):
        scan = self.varrer()
        self.assertEqual(self.api.delete(f"/api/scans/{scan['id']}").status_code, 200)
        self.assertEqual(self.api.get(f"/api/scans/{scan['id']}").status_code, 404)

    def test_migra_banco_antigo(self):
        antigo = db.DATA_DIR / "antigo.db"
        conn = sqlite3.connect(antigo)
        conn.executescript(db.SCHEMA.replace("    kind TEXT NOT NULL DEFAULT 'code',\n", "")
                           .replace("    evidence_json TEXT,\n    etapa TEXT,\n    chave TEXT,\n", "")
                           .replace("    coverage_json TEXT,\n", ""))
        conn.execute("INSERT INTO scans (id, path, status, created_at) VALUES ('a', 'p', 'done', 'x')")
        conn.commit()
        conn.close()
        with mock.patch.object(db, "DB_PATH", antigo):
            db.init()
            self.assertEqual(db.get_scan("a")["kind"], "code")
