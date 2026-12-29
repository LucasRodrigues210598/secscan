import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import scanner


def regra(check_id, conf, sev="ERROR", cat="security"):
    return {"check_id": check_id, "extra": {"severity": sev, "metadata": {"confidence": conf, "category": cat}}}


class SeveridadeTest(unittest.TestCase):
    def test_confianca_baixa_desce_um_nivel(self):
        self.assertEqual(scanner._severity(regra("x.eval-detected", "MEDIUM")), "critical")
        self.assertEqual(scanner._severity(regra("x.eval-detected", "LOW")), "high")

    def test_segredo_nao_desce(self):
        self.assertEqual(scanner._severity(regra("x.detected-api-key", "LOW")), "high")

    def test_id_de_regra_local_perde_o_caminho(self):
        self.assertEqual(scanner._rule_id("C.a.b.secscan-hardcoded-secret"), "secscan-hardcoded-secret")
        self.assertEqual(scanner._rule_id("python.lang.x"), "python.lang.x")


@unittest.skipUnless(scanner.find_semgrep(), "Semgrep não instalado")
class SegredosTest(unittest.TestCase):
    """Roda o Semgrep de verdade, só com as regras locais (sem rede)."""

    def test_regras_locais(self):
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "açaí"
            pasta.mkdir()
            (pasta / "a.py").write_text(
                'API_KEY = "12345-SECRET-KEY"\n'          # 1 sim
                'DB_PASSWORD = "admin@zona2024"\n'        # 2 sim
                'import os\nTOKEN = os.getenv("TOKEN")\n'  # não
                'password = "changeme"\n'                 # não
                'TOKEN_URL = "https://a.test/token"\n'    # não
                'titulo = "texto-qualquer-aqui"\n',       # não
                encoding="utf-8")
            (pasta / "b.js").write_text('const AWS_SECRET = "AKIA-EXEMPLO-123";\n', encoding="utf-8")
            with mock.patch.object(scanner, "RULES_CONFIG", str(scanner.LOCAL_RULES)):
                r = scanner.scan(str(pasta))
        self.assertEqual([(f["file_name"], f["line"]) for f in r["findings"]],
                         [("a.py", 1), ("a.py", 2), ("b.js", 1)])
        self.assertEqual(r["findings"][0]["code_snippet"], 'API_KEY = "12345-SECRET-KEY"')
        self.assertEqual({f["familia"] for f in r["findings"]}, {"hardcoded-secret"})
