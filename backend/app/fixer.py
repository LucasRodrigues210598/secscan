"""Correção assistida. Só altera o que dá para provar que continua válido; o resto é sugestão.

Fluxo: `planejar` calcula a mudança sem tocar em nada; `aplicar` refaz o plano,
guarda o backup fora do projeto varrido e troca o arquivo de forma atômica.
"""
import ast
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime
from pathlib import Path

BACKUP_DIR = Path(__file__).resolve().parent.parent / "data" / "backups"
BOM = b"\xef\xbb\xbf"
EXT_TEMPLATE = {".html", ".htm", ".jinja", ".jinja2", ".j2"}


class CorrecaoIndisponivel(Exception):
    """A correção automática não é segura para este achado."""


def _arquivo_do_achado(finding, raiz):
    arquivo = Path(finding["path"]).resolve()
    if not arquivo.is_relative_to(Path(raiz).resolve()):
        raise CorrecaoIndisponivel("O arquivo está fora da pasta varrida.")
    if not arquivo.is_file():
        raise CorrecaoIndisponivel("O arquivo não existe mais.")
    return arquivo


def _conferir_linha(finding, linhas):
    """O arquivo pode ter mudado depois da varredura; nesse caso a linha não vale mais."""
    n = finding["line"]
    vista = next((c["text"] for c in finding.get("context") or [] if c.get("highlight")), None)
    if n < 1 or n > len(linhas) or vista is None:
        raise CorrecaoIndisponivel("O arquivo mudou desde a varredura. Varra de novo antes de corrigir.")
    if linhas[n - 1].decode("utf-8").rstrip("\r\n") != vista.lstrip("\ufeff").rstrip("\r\n"):
        raise CorrecaoIndisponivel("O arquivo mudou desde a varredura. Varra de novo antes de corrigir.")


def _importa_os(arvore, antes_da_linha):
    return any(
        isinstance(no, ast.Import) and no.lineno < antes_da_linha
        and any(a.name == "os" and a.asname in (None, "os") for a in no.names)
        for no in arvore.body
    )


def _indice_para_import(arvore):
    """Depois da docstring e dos `from __future__`, que precisam vir primeiro."""
    indice = None
    for pos, no in enumerate(arvore.body):
        docstring = pos == 0 and isinstance(no, ast.Expr) and isinstance(no.value, ast.Constant) \
            and isinstance(no.value.value, str)
        futuro = isinstance(no, ast.ImportFrom) and no.module == "__future__"
        if not (docstring or futuro):
            break
        indice = no.end_lineno
    if indice is not None:
        return indice
    primeiro = arvore.body[0]
    return min([primeiro.lineno] + [d.lineno for d in getattr(primeiro, "decorator_list", [])]) - 1


def _corrigir_segredo(arquivo, linhas, n):
    if arquivo.suffix.lower() != ".py":
        raise CorrecaoIndisponivel("A troca automática de segredo só funciona em Python. Siga o exemplo acima.")
    try:
        arvore = ast.parse(b"".join(linhas))
    except (SyntaxError, ValueError):
        raise CorrecaoIndisponivel("O arquivo tem erro de sintaxe; corrija-o antes.") from None

    alvo = next((
        no for no in ast.walk(arvore)
        if isinstance(no, ast.Assign) and no.lineno == n and no.end_lineno == n
        and len(no.targets) == 1 and isinstance(no.targets[0], ast.Name)
        and isinstance(no.value, ast.Constant) and isinstance(no.value.value, str)
    ), None)
    if alvo is None:
        raise CorrecaoIndisponivel('Só sei trocar atribuições simples, como NOME = "valor".')

    nome = alvo.targets[0].id
    variavel = nome.upper()
    linha = linhas[n - 1]
    novas = list(linhas)
    novas[n - 1] = (linha[:alvo.value.col_offset]
                    + f'os.environ["{variavel}"]'.encode()
                    + linha[alvo.value.end_col_offset:])
    if not _importa_os(arvore, n):
        indice = _indice_para_import(arvore)
        if indice >= n:
            raise CorrecaoIndisponivel("Não achei um lugar seguro para o `import os`.")
        fim = b"\r\n" if linhas[0].endswith(b"\r\n") else b"\n"
        novas.insert(indice, b"import os" + fim)
    return novas, [
        f"Defina a variável de ambiente {variavel} antes de rodar o programa.",
        "Troque a chave no serviço de origem: ela já esteve no código e deve ser considerada vazada.",
    ]


def _corrigir_xss(arquivo, linhas, n):
    if arquivo.suffix.lower() not in EXT_TEMPLATE:
        raise CorrecaoIndisponivel("A correção automática de XSS só funciona em templates Jinja. Siga o exemplo acima.")
    texto = linhas[n - 1].decode("utf-8")
    novo, trocas = re.subn(r"\{\{\s*([^{}|]+?)\s*\|\s*safe\s*\}\}", r"{{ \1 }}", texto)
    if not trocas:
        raise CorrecaoIndisponivel("Não encontrei um `| safe` simples nesta linha.")
    novas = list(linhas)
    novas[n - 1] = novo.encode("utf-8")
    return novas, ["Se o conteúdo for HTML de propósito, as tags passarão a aparecer como texto."]


CORRETORES = {"hardcoded-secret": _corrigir_segredo, "xss": _corrigir_xss}


def _planejar(finding, raiz):
    familia = finding.get("familia")
    if familia == "sql-injection":
        raise CorrecaoIndisponivel(
            "SQL Injection exige mudar a consulta e a chamada `execute` juntas. Siga o exemplo acima.")
    corretor = CORRETORES.get(familia)
    if corretor is None:
        raise CorrecaoIndisponivel("Este tipo de problema não tem correção automática. Siga o exemplo acima.")

    arquivo = _arquivo_do_achado(finding, raiz)
    original = arquivo.read_bytes()
    bom = BOM if original.startswith(BOM) else b""
    linhas = original[len(bom):].splitlines(keepends=True)
    try:
        original.decode("utf-8")
        _conferir_linha(finding, linhas)
    except UnicodeDecodeError:
        raise CorrecaoIndisponivel("O arquivo não está em UTF-8.") from None

    n = finding["line"]
    novas, avisos = corretor(arquivo, linhas, n)
    novo = b"".join(novas)
    if arquivo.suffix.lower() == ".py":
        try:
            compile(novo, str(arquivo), "exec", dont_inherit=True)
        except (SyntaxError, ValueError):
            raise CorrecaoIndisponivel("A correção deixaria o arquivo inválido, então não foi feita.") from None

    deslocamento = len(novas) - len(linhas)
    plano = {
        "disponivel": True,
        "antes": linhas[n - 1].decode("utf-8").strip(),
        "depois": novas[n - 1 + deslocamento].decode("utf-8").strip(),
        "adiciona_import": deslocamento > 0,
        "avisos": avisos,
    }
    return plano, arquivo, original, bom + novo


def planejar(finding, raiz):
    """Prévia: não altera nada."""
    try:
        return _planejar(finding, raiz)[0]
    except CorrecaoIndisponivel as exc:
        return {"disponivel": False, "motivo": str(exc)}


def _guardar_backup(arquivo):
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    carimbo = datetime.now().strftime("%Y%m%d_%H%M%S")
    destino = BACKUP_DIR / f"{carimbo}_{uuid.uuid4().hex[:6]}_{arquivo.name}"
    shutil.copy2(arquivo, destino)
    return destino


def aplicar(finding, raiz):
    plano, arquivo, original, novo = _planejar(finding, raiz)
    backup = _guardar_backup(arquivo)
    fd, temporario = tempfile.mkstemp(dir=arquivo.parent, prefix=".secscan-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(novo)
        shutil.copymode(arquivo, temporario)
        if arquivo.read_bytes() != original:
            raise CorrecaoIndisponivel("O arquivo mudou durante a correção. Tente de novo.")
        os.replace(temporario, arquivo)
    finally:
        if os.path.exists(temporario):
            os.unlink(temporario)
    return {**plano, "arquivo": str(arquivo), "backup": str(backup)}
