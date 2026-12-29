import base64
import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from app import deps, historico_git, motor, nuvem, site_passivo

# Montada em pedaços para que nenhum verificador confunda o teste com uma chave real.
CHAVE = "sk_" + "live_" + "a1B2" * 7


def jwt(papel):
    parte = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return f"{parte({'alg': 'HS256', 'typ': 'JWT'})}.{parte({'role': papel, 'iss': 'supabase'})}.{'x' * 20}"


class ComPasta(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.raiz = Path(tmp.name).resolve()

    def criar(self, nome, texto):
        f = self.raiz / nome
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(texto, encoding="utf-8")
        return f


class NuvemTest(ComPasta):
    def regras(self):
        achados, e = nuvem.analisar(self.raiz)
        return [(a["rule_id"], a["severity"], a["line"]) for a in achados], e

    def test_firebase(self):
        self.criar("firestore.rules", """service cloud.firestore {
  // allow read, write: if true;
  match /a/{x} { allow read, write: if true; }
  match /b/{x} { allow read: if request.auth != null; }
  match /c/{x} { allow write: if request.time < timestamp.date(2027, 1, 1); }
  match /d/{x} { allow read: if request.auth != null && request.auth.uid == resource.data.dono; }
  match /e/{x} { allow read, write: if false; }
}""")
        achados, e = self.regras()
        self.assertEqual(achados, [("firebase-aberto", "critical", 3), ("firebase-qualquer-logado", "medium", 4),
                                   ("firebase-modo-teste", "critical", 5)])
        self.assertEqual(e["status"], "ok")

    def test_supabase_considera_todas_as_migracoes(self):
        self.criar("supabase/migrations/1.sql", """create table public.pedidos (id int);
create table if not exists "clientes" (id int);
-- create table public.comentada (id int);
create policy "ver" on public.pedidos for select using (true);
create policy "dono" on clientes for all using (auth.uid() = dono);
create policy "velha" on clientes for all using (true);""")
        self.criar("supabase/migrations/2.sql", """alter table public.pedidos enable row level security;
drop policy "velha" on public.clientes;""")
        achados, _ = self.regras()
        self.assertEqual(achados, [("supabase-sem-rls", "critical", 2), ("supabase-politica-aberta", "medium", 4)])

    def test_segredo_no_navegador(self):
        self.criar("src/a.ts", "const a = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY\nconst b = import.meta.env.VITE_SUPABASE_ANON_KEY")
        self.assertEqual([a[0] for a in self.regras()[0]], ["segredo-vai-para-navegador"])

    def test_avisa_quando_faltam_as_regras(self):
        self.criar("package.json", '{"dependencies":{"firebase":"11"}}')
        self.assertEqual(self.regras()[1]["status"], "falhou")


@unittest.skipUnless(shutil.which("git"), "Git não instalado")
class HistoricoTest(ComPasta):
    def git(self, *args):
        subprocess.run(["git", "-C", str(self.raiz), "-c", "user.name=t", "-c", "user.email=t@t.test", *args],
                       check=True, capture_output=True)

    def test_acha_segredo_ja_apagado_e_nao_o_expoe(self):
        self.git("init")
        f = self.criar("ação.js", f'const k = "{CHAVE}"\n')
        self.criar(".env", "A=1\n")
        self.criar(".env.example", "A=\n")
        self.git("add", "-A")
        self.git("commit", "-m", "um")
        f.write_text("const k = process.env.K\n", encoding="utf-8")
        self.git("commit", "-am", "dois")
        achados, e = historico_git.analisar(self.raiz)
        self.assertEqual(sorted(a["rule_id"] for a in achados), ["env-no-git", "segredo-no-historico"])
        self.assertNotIn(CHAVE, json.dumps(achados))
        self.assertIn("ação.js", next(a["path"] for a in achados if a["rule_id"] == "segredo-no-historico"))
        self.assertEqual((e["status"], e["detalhe"]), ("ok", "2 commit(s) lidos."))

    def test_sem_git(self):
        self.assertEqual(historico_git.analisar(self.raiz)[1]["status"], "nao_aplicavel")


class DepsTest(ComPasta):
    VULN = {"id": "GHSA-1", "aliases": ["CVE-1"], "summary": "Falha", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "a"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.10.0"}]},
                                     {"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.5"}]}]}]}

    def pedir(self, caminho, corpo=None):
        if corpo:
            return {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "PYSEC-1"}]} if q["package"]["name"] == "a" else {}
                                for q in corpo["queries"]]}
        return self.VULN if caminho.endswith("GHSA-1") else {"id": "PYSEC-1", "aliases": ["CVE-1"]}

    def analisar(self, dev=False):
        self.criar("package-lock.json", json.dumps({"packages": {
            "": {"name": "x"}, "node_modules/a": {"version": "1.9.0", "dev": dev}, "node_modules/b": {"version": "1.0.0"}}}))
        with mock.patch.object(deps, "_pedir", self.pedir):
            return deps.analisar(self.raiz)

    def test_une_repetidas_e_sugere_a_versao_mais_proxima(self):
        achados, e = self.analisar()
        self.assertEqual([(a["title"], a["severity"]) for a in achados], [("a 1.9.0 tem falha conhecida", "high")])
        self.assertIn("1 falha(s)", achados[0]["message"])
        self.assertIn("versão 1.10.0 ou", achados[0]["fix"])
        self.assertEqual(e["status"], "ok")

    def test_dependencia_de_desenvolvimento_desce_um_nivel(self):
        self.assertEqual(self.analisar(dev=True)[0][0]["severity"], "medium")

    def test_osv_fora_do_ar_e_falha(self):
        self.criar("requirements.txt", "a==1.0\nb>=2\n")
        with mock.patch.object(deps, "_pedir", side_effect=OSError("sem rede")):
            self.assertEqual(deps.analisar(self.raiz)[1]["status"], "falhou")

    def test_lock_nao_suportado_nao_passa_em_branco(self):
        self.criar("yarn.lock", "")
        self.assertEqual(deps.analisar(self.raiz)[1]["status"], "falhou")


class Falso(BaseHTTPRequestHandler):
    def do_GET(self):
        modo = self.server.modo
        corpo = f'<script src="/app.js"></script>'.encode()
        self.send_response(403 if modo == "bloqueio" else 200)
        if self.path == "/app.js":
            corpo = f'x="{jwt("anon")}";y="{jwt("service_role")}"'.encode()
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(corpo)))
        if modo == "seguro":
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
        else:
            self.send_header("Set-Cookie", "session=1; Path=/")
            if self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, *a):
        pass


class SiteTest(unittest.TestCase):
    def setUp(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Falso)
        self.srv.modo = "inseguro"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    def regras(self):
        return sorted(a["rule_id"] for a in site_passivo.analisar(site_passivo.abrir(self.url))[0])

    def test_site_inseguro(self):
        self.assertEqual(self.regras(), ["cookie-sem-protecao", "cors-aberto", "segredo-no-site", "sem-csp",
                                         "sem-nosniff", "sem-protecao-frame"])
        self.assertTrue(site_passivo.responde_tudo(site_passivo.abrir(self.url)))

    def test_site_configurado(self):
        self.srv.modo = "seguro"
        self.assertEqual(self.regras(), ["segredo-no-site"])

    def test_bloqueio_nao_vira_site_limpo(self):
        self.srv.modo = "bloqueio"
        with self.assertRaisesRegex(RuntimeError, "nada foi testado"):
            motor.varrer_site(self.url)

    def test_site_fora_do_ar(self):
        with self.assertRaisesRegex(RuntimeError, "nada foi testado"):
            motor.varrer_site("http://127.0.0.1:1")

    def test_bloqueio_no_meio_deixa_resultado_parcial(self):
        def nuclei(url):
            self.srv.modo = "bloqueio"
            return {"findings": [], "requests": 100, "errors": 5}
        with mock.patch.object(motor.dast, "scan", nuclei):
            r = motor.varrer_site(self.url)
        self.assertEqual(r["coverage"][-1]["status"], "parcial")


class ChaveTest(unittest.TestCase):
    def test_sobrevive_a_mudanca_de_linha(self):
        def chaves(linha):
            a = [{"etapa": "codigo", "rule_id": "r", "path": "x.py", "line": linha, "code_snippet": " a = 1"} for _ in "ab"]
            motor._chaves(a, None)
            return [f["chave"] for f in a]
        self.assertEqual(chaves(1), chaves(50))
        self.assertEqual(len(set(chaves(1))), 2)
