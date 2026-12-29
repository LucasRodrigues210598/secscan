"""Segredos em qualquer commit: apagar do arquivo não apaga do histórico."""
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

from .comum import achado, achar_segredos, etapa, mascarar

NOME = "Senhas e chaves no histórico do Git"
TEMPO_MAX = 180
# O repositório varrido pode não ser confiável: nada da configuração dele deve executar programas.
SEGURO = ["-c", "core.fsmonitor=false", "-c", "log.showSignature=false", "-c", "core.quotePath=false"]
AMBIENTE = {"GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": ""}
EXEMPLOS_ENV = re.compile(r"\.(example|sample|template|exemplo|dist)$", re.I)


def _git(raiz, *args):
    return [shutil.which("git"), "-C", str(raiz), *SEGURO, *args]


def _ler(raiz, *args):
    return subprocess.run(_git(raiz, *args), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60, env={**os.environ, **AMBIENTE})


def _env_no_git(raiz):
    saida = _ler(raiz, "ls-files", "-z", "--", ".").stdout
    for nome in filter(None, saida.split("\0")):
        base = os.path.basename(nome)
        if re.match(r"\.env($|\.)", base) and not EXEMPLOS_ENV.search(base):
            yield achado(
                "historico", "env-no-git", f"Arquivo {base} guardado no Git", "high",
                "O arquivo de configurações secretas está versionado junto com o código.",
                "Quem tiver uma cópia do repositório lê as senhas e chaves que estiverem nele.",
                f"Rode `git rm --cached {nome}`, inclua `{base}` no .gitignore e troque as chaves que ele contém.",
                caminho=Path(raiz) / nome, confianca="MEDIUM", cwe=["CWE-538"], identidade=nome)


def analisar(raiz):
    if not shutil.which("git"):
        return [], etapa("historico", NOME, "pulado", "O Git não está instalado.")
    r = _ler(raiz, "rev-parse", "--is-shallow-repository")
    if r.returncode != 0:
        if "not a git repository" in r.stderr:
            return [], etapa("historico", NOME, "nao_aplicavel", "A pasta não usa Git.")
        return [], etapa("historico", NOME, "falhou", f"O Git recusou a leitura: {r.stderr.strip()[:200]}")
    raso = r.stdout.strip() == "true"

    achados = {a["fingerprint"]: a for a in _env_no_git(raiz)}
    proc = subprocess.Popen(
        _git(raiz, "log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
             "--no-renames", "--format=%x01%H %as", "--", "."),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, encoding="utf-8", errors="replace", env={**os.environ, **AMBIENTE})
    estourou = threading.Event()
    relogio = threading.Timer(TEMPO_MAX, lambda: (estourou.set(), proc.kill()))
    relogio.start()
    commit = data = arquivo = ""
    commits, segredos = 0, {}
    try:
        for linha in proc.stdout:
            if linha.startswith("\x01"):
                commit, _, data = linha[1:].strip().partition(" ")
                commits += 1
            elif linha.startswith("+++ "):
                arquivo = linha[4:].strip().removeprefix("b/")
            elif linha.startswith("+") and len(linha) < 100_000:
                for tipo, valor in achar_segredos(linha):
                    # O log vem do mais novo para o mais antigo: a última gravação é a origem.
                    segredos[(tipo, valor, arquivo)] = (commit, data)
        proc.wait()
    finally:
        relogio.cancel()
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    for (tipo, valor, arq), (commit, data) in segredos.items():
        caminho = Path(raiz) / arq
        try:
            ainda = valor in caminho.read_text(encoding="utf-8", errors="replace")
        except OSError:
            ainda = False
        a = achado(
            "historico", "segredo-no-historico", f"Segredo no histórico: {tipo}", "critical",
            f"Uma {tipo} entrou no Git em {data} (commit {commit[:8]}) e "
            + ("continua no arquivo atual." if ainda else "ainda pode ser recuperada, mesmo fora do arquivo atual."),
            "Quem tiver o repositório, inclusive uma cópia antiga, consegue ler e usar essa chave.",
            "Primeiro, revogue a chave no serviço e gere outra: é isso que resolve. "
            "Limpar o histórico vem depois e não protege as cópias que já existem.",
            caminho=caminho, cwe=["CWE-798"], provas={"Valor (oculto)": mascarar(valor), "Commit": f"{commit} de {data}"},
            identidade=f"{tipo}|{mascarar(valor)}|{arq}")
        achados[a["fingerprint"]] = a

    detalhe = f"{commits} commit(s) lidos."
    if estourou.is_set():
        return list(achados.values()), etapa("historico", NOME, "parcial", detalhe + f" Parei após {TEMPO_MAX}s; o resto não foi lido.")
    if proc.returncode != 0:
        return list(achados.values()), etapa("historico", NOME, "falhou", detalhe + " O Git parou com erro.")
    if raso:
        return list(achados.values()), etapa("historico", NOME, "parcial", detalhe + " O repositório foi baixado sem o histórico completo.")
    return list(achados.values()), etapa("historico", NOME, "ok", detalhe)
