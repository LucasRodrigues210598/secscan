import json
import subprocess
import unittest
from unittest import mock

from app import dast


class DastTest(unittest.TestCase):
    def rodar(self, code=0, out="", err=""):
        with mock.patch.object(dast, "find_nuclei", return_value="nuclei"), \
             mock.patch.object(dast.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], code, out, err)):
            return dast.scan("exemplo.test")

    def test_falha_do_motor_nao_vira_site_limpo(self):
        with self.assertRaisesRegex(RuntimeError, "flag provided"):
            self.rodar(2, err="flag provided but not defined: -json")

    def test_saida_ilegivel_e_erro(self):
        with self.assertRaises(RuntimeError):
            self.rodar(out="lixo")

    def test_converte_achado_e_remove_repetido(self):
        linha = json.dumps({"template-id": "git-config", "matched-at": "https://exemplo.test/.git/config",
                            "info": {"name": "Git exposto", "severity": "high",
                                     "classification": {"cwe-id": ["cwe-200"]}, "reference": None}})
        r = self.rodar(out=linha + "\n" + linha + "\n")
        self.assertEqual(len(r["findings"]), 1)
        self.assertEqual(r["findings"][0]["severity"], "high")
        self.assertEqual(r["findings"][0]["cwe"], ["CWE-200"])

    def test_conta_testes_e_erros(self):
        r = self.rodar(err='aviso\n{"requests":"10","errors":"1"}\n{"requests":"337","errors":"132"}\n')
        self.assertEqual((r["requests"], r["errors"]), (337, 132))

    def test_url(self):
        self.assertEqual(dast.normalizar_url("exemplo.com"), "https://exemplo.com")
        for ruim in ("", "file:///c:/x", "http://", "http://a b", "http://a:xx"):
            with self.assertRaises(ValueError):
                dast.normalizar_url(ruim)

    @unittest.skipUnless(dast.find_nuclei(), "Nuclei não instalado")
    def test_nuclei_instalado_aceita_as_opcoes(self):
        cmd = dast.montar_comando(dast.find_nuclei(), "http://127.0.0.1:1") + ["-tl"]  # só lista
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertGreater(len(r.stdout.splitlines()), 10)
