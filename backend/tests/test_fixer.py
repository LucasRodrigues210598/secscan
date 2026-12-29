import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import fixer


def achado(arquivo, linha, familia="hardcoded-secret"):
    texto = arquivo.read_text(encoding="utf-8-sig").split("\n")[linha - 1]
    return {"path": str(arquivo), "line": linha, "familia": familia,
            "context": [{"number": linha, "text": texto, "highlight": True}]}


class FixerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.raiz = Path(tmp.name) / "projeto"
        self.raiz.mkdir()
        self.backups = Path(tmp.name) / "backups"
        patch = mock.patch.object(fixer, "BACKUP_DIR", self.backups)
        patch.start()
        self.addCleanup(patch.stop)

    def arquivo(self, conteudo, nome="a.py"):
        destino = self.raiz / nome
        destino.write_bytes(conteudo)
        return destino

    def test_segredo_ganha_import_e_preserva_o_resto(self):
        original = b'"""doc"""\nfrom __future__ import annotations\nAPI_KEY = "abc12345"  # nota\n'
        a = self.arquivo(original)
        r = fixer.aplicar(achado(a, 3), self.raiz)
        self.assertEqual(a.read_bytes(), b'"""doc"""\nfrom __future__ import annotations\nimport os\n'
                                         b'API_KEY = os.environ["API_KEY"]  # nota\n')
        self.assertEqual(Path(r["backup"]).read_bytes(), original)
        self.assertEqual([p.name for p in self.raiz.iterdir()], ["a.py"])

    def test_preserva_crlf_bom_e_import_existente(self):
        a = self.arquivo(b'\xef\xbb\xbfimport os\r\nsenha = "\xc3\xa1bc12345"\r\n')
        fixer.aplicar(achado(a, 2), self.raiz)
        self.assertEqual(a.read_bytes(), b'\xef\xbb\xbfimport os\r\nsenha = os.environ["SENHA"]\r\n')

    def test_previa_nao_altera(self):
        a = self.arquivo(b'TOKEN = "abc12345"\n')
        self.assertTrue(fixer.planejar(achado(a, 1), self.raiz)["disponivel"])
        self.assertEqual(a.read_bytes(), b'TOKEN = "abc12345"\n')
        self.assertFalse(self.backups.exists())

    def recusa(self, finding):
        antes = Path(finding["path"]).read_bytes()
        self.assertFalse(fixer.planejar(finding, self.raiz)["disponivel"])
        with self.assertRaises(fixer.CorrecaoIndisponivel):
            fixer.aplicar(finding, self.raiz)
        self.assertEqual(Path(finding["path"]).read_bytes(), antes)

    def test_sql_e_so_sugestao(self):
        a = self.arquivo(b'query = f"SELECT * FROM users WHERE id = {user_id}"\n')
        self.recusa(achado(a, 1, "sql-injection"))

    def test_recusa_arquivo_alterado_depois_da_varredura(self):
        a = self.arquivo(b'TOKEN = "abc12345"\n')
        f = achado(a, 1)
        a.write_bytes(b'x = 1\nTOKEN = "abc12345"\n')
        self.recusa(f)

    def test_recusa_arquivo_fora_da_pasta(self):
        fora = self.raiz.parent / "fora.py"
        fora.write_bytes(b'TOKEN = "abc12345"\n')
        self.recusa(achado(fora, 1))

    def test_recusa_formas_complexas(self):
        self.recusa(achado(self.arquivo(b'TOKEN = f"abc{1}"\n'), 1))
        self.recusa(achado(self.arquivo(b'const TOKEN = "abc12345";\n', "a.js"), 1))

    def test_xss_remove_safe(self):
        a = self.arquivo(b"<p>{{ nome | safe }}</p>\n", "a.html")
        fixer.aplicar(achado(a, 1, "xss"), self.raiz)
        self.assertEqual(a.read_bytes(), b"<p>{{ nome }}</p>\n")
