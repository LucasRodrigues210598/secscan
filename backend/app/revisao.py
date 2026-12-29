"""Decisões da pessoa e comparação com a varredura anterior."""
from . import db, ia, roteiro

CONFIAVEL = {"ok", "parcial"}


def _comparar(scan, antes):
    """Marca cada achado como novo ou não e lista o que sumiu.

    Só compara etapas que rodaram nas duas vezes: se uma falhou agora, o sumiço
    do achado não quer dizer que o problema foi resolvido.
    """
    agora_ok = {e["etapa"] for e in scan["coverage"] if e["status"] in CONFIAVEL | {"nao_aplicavel"}}
    antes_ok = {e["etapa"] for e in antes["coverage"] if e["status"] in CONFIAVEL | {"nao_aplicavel"}}
    comuns = agora_ok & antes_ok
    chaves_antes = {f["chave"] for f in antes["findings"]}
    chaves_agora = {f["chave"] for f in scan["findings"]}
    novos = 0
    for f in scan["findings"]:
        f["novo"] = f["etapa"] in comuns and f["chave"] not in chaves_antes
        novos += f["novo"]
    incompletas = {e["etapa"] for e in scan["coverage"] if e["status"] == "parcial"}
    sumidos = [f for f in antes["findings"] if f["etapa"] in comuns and f["chave"] not in chaves_agora]
    return {
        "anterior": antes["id"], "data": antes["created_at"], "novos": novos,
        "resolvidos": [{"title": f["title"], "severity": f["severity"], "path": f["path"], "line": f["line"],
                        "conferir": f["etapa"] in incompletas} for f in sumidos],
        "sem_comparacao": [e["nome"] for e in scan["coverage"] if e["etapa"] not in comuns],
    }


def completar(scan):
    """Acrescenta triagem, comparação e roteiro ao que está no banco."""
    alvo = db.alvo_de(scan)
    decisoes = db.triagem(alvo)
    for f in scan["findings"]:
        f["triagem"] = decisoes.get(f["chave"]) if f["chave"] else None
        f["novo"] = False
        # A mensagem do Semgrep vem em inglês; quando há texto próprio, a lista usa o nosso.
        f["resumo"] = ia.CATALOGO.get(f["familia"], {}).get("o_que_e") or f["message"]
    antes = db.anterior(scan) if scan["coverage"] else None
    # Varreduras de versões antigas do app não têm como ser comparadas.
    scan["comparacao"] = _comparar(scan, antes) if antes and antes["coverage"] else None
    scan["roteiro"] = roteiro.listar(db.roteiro(alvo))
    return scan
