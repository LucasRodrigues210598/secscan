"""Relatório para o cliente: uma página pronta para imprimir ou salvar em PDF."""
import re
from datetime import datetime
from html import escape

from . import ia

CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'"
SEV = {"critical": ("Crítica", "#A81E28"), "high": ("Alta", "#B0511A"), "medium": ("Média", "#856812"),
       "low": ("Baixa", "#2C6A51"), "info": ("Info", "#4C5D72")}
STATUS = {"ok": "Testado", "parcial": "Testado em parte", "falhou": "Não testado", "pulado": "Não testado",
          "nao_aplicavel": "Não se aplica"}
DECISAO = {"falso_positivo": "Alarme falso", "risco_aceito": "Risco aceito"}
RESULTADO = {"passou": "Passou", "falhou": "Falhou", "nao_se_aplica": "Não se aplica", "pendente": "Não testado"}

ESTILO = """
@page{size:A4;margin:17mm 15mm}*{box-sizing:border-box}
body{margin:0 auto;max-width:820px;padding:32px;color:#14202F;font:14px/1.55 "Segoe UI",system-ui,sans-serif;background:#fff}
h1{font-size:30px;line-height:1.15;margin:0 0 6px}h2{font-size:19px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid #0E2340}
h3{font-size:15px;margin:0}p{margin:0 0 8px}.topo{display:flex;gap:16px;align-items:center;margin-bottom:24px}.topo img{width:52px}
.alvo{font-family:Consolas,monospace;word-break:break-all}.dados{color:#5D6E82}
.veredito{border-left:5px solid var(--c);background:#F4F7FB;padding:14px 18px;margin:20px 0;font-size:16px}
.nums{display:flex;gap:10px;margin:16px 0}.nums div{flex:1;border:1px solid #DCE4EE;border-top:4px solid var(--c);padding:9px 12px}
.nums b{display:block;font-size:25px;line-height:1.1}table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #DCE4EE;vertical-align:top}th{background:#F4F7FB}
.item{border:1px solid #DCE4EE;border-left:5px solid var(--c);padding:13px 16px;margin:12px 0;break-inside:avoid}
.item .onde{font:12px Consolas,monospace;color:#5D6E82;word-break:break-all;margin:3px 0 9px}
.selo{color:#fff;background:var(--c);font-size:11px;font-weight:600;padding:2px 8px;border-radius:4px;margin-right:7px}
pre{white-space:pre-wrap;word-break:break-word;background:#F4F7FB;padding:9px;font:12px/1.5 Consolas,monospace;margin:0 0 8px}
.barra{position:sticky;top:0;background:#0E2340;color:#fff;padding:12px 18px;margin:-32px -32px 28px;display:flex;justify-content:space-between;align-items:center}
.barra button{border:0;border-radius:6px;padding:9px 16px;font:600 13px inherit;cursor:pointer}
h2{break-after:avoid}tr{break-inside:avoid}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
@media print{.barra{display:none}body{padding:0;max-width:none}}
"""


def _e(v):
    return escape(str(v if v is not None else ""))


def _ocultar(texto):
    """O relatório circula por e-mail: nenhum texto entre aspas de uma linha com segredo pode ir junto."""
    return re.sub(r"""(["'`])(?:(?!\1).){4,}\1""", r"\1••••••\1", texto)


def _explicar(f):
    """(o que é, risco, como arrumar, provas)"""
    prova = f["evidence"]
    if prova.get("risco"):
        extras = [(k, v) for k, v in prova.items() if k != "risco" and v and k not in ("Requisição", "Resposta")]
        return f["message"], prova["risco"], f["fix"] or "Restrinja o acesso ao endereço ou remova o que está exposto.", extras
    x = ia.explain(f)
    trecho = f["code_snippet"][:600]
    if f["familia"] == "hardcoded-secret":
        trecho = _ocultar(trecho)
        if "••" not in trecho:
            trecho = ""
    return x["o_que_e"], x["risco"], x["como_arrumar"], [("Trecho", trecho)] if trecho else []


def _alvo(scan):
    """No relatório, só o nome da pasta: o caminho no computador de quem analisou não interessa ao cliente."""
    return scan["path"] if scan["kind"] == "web" else re.split(r"[\\/]", scan["path"].rstrip("\\/"))[-1]


def _local(f, raiz):
    caminho = f["path"]
    if caminho.lower().startswith(raiz.lower()):
        caminho = caminho[len(raiz):].lstrip("\\/") or caminho
    return f"{caminho}:{f['line']}" if f["line"] else caminho


def _agrupar(achados):
    """Mesmo critério da tela: regras diferentes na mesma linha de código contam como um ponto."""
    grupos = {}
    for f in achados:
        codigo = f["line"] and (f["etapa"] or "codigo") == "codigo"
        grupos.setdefault((f["path"], f["line"]) if codigo else f["fingerprint"], []).append(f)
    return [{**g[0], "outros": sorted({x["title"] for x in g} - {g[0]["title"]})} for g in grupos.values()]


def _item(f, raiz):
    nome, cor = SEV[f["severity"]]
    oque, risco, como, provas = _explicar(f)
    return (f'<div class="item" style="--c:{cor}"><h3><span class="selo">{nome}</span>{_e(f["title"])}</h3>'
            f'<div class="onde">{_e(_local(f, raiz))}</div><p>{_e(oque)}</p>'
            f'<p><b>Risco:</b> {_e(risco)}</p><p><b>Como resolver:</b> {_e(como)}</p>'
            + (f'<p><b>Na mesma linha:</b> {_e(", ".join(f["outros"]))}</p>' if f["outros"] else "")
            + "".join(f"<p><b>{_e(k)}</b></p><pre>{_e(v)}</pre>" for k, v in provas) + "</div>")


def _veredito(conta, incompleto, roteiro_falhou):
    if conta["critical"]:
        texto, cor = f"Requer ação imediata: {conta['critical']} problema(s) de gravidade crítica.", SEV["critical"][1]
    elif conta["high"] or roteiro_falhou:
        texto, cor = "Requer correção em breve: há problemas de gravidade alta ou testes guiados que falharam.", SEV["high"][1]
    elif conta["medium"]:
        texto, cor = "Situação razoável: há problemas médios para planejar.", SEV["medium"][1]
    else:
        texto, cor = "Nenhum problema médio, alto ou crítico foi encontrado no que foi testado.", SEV["low"][1]
    if incompleto:
        texto += " Atenção: parte da análise não foi concluída; veja o que ficou de fora."
    return texto, cor


def gerar(scan, cliente="", responsavel=""):
    abertos = _agrupar([f for f in scan["findings"] if not f["triagem"]])
    descartados = _agrupar([f for f in scan["findings"] if f["triagem"]])
    conta = {s: sum(f["severity"] == s for f in abertos) for s in SEV}
    incompleto = not scan["coverage"] or any(e["status"] in ("falhou", "parcial", "pulado") for e in scan["coverage"])
    falhos = [t for t in scan["roteiro"] if t["status"] == "falhou"]
    feitos = [t for t in scan["roteiro"] if t["status"] != "pendente"]
    texto, cor = _veredito(conta, incompleto, falhos)
    quando = datetime.fromisoformat(scan["created_at"]).strftime("%d/%m/%Y às %H:%M")
    linhas = [f"Data da análise: {quando}"]
    if cliente:
        linhas.insert(0, f"Cliente: {cliente}")
    if responsavel:
        linhas.append(f"Responsável: {responsavel}")

    p = ['<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>Relatório de segurança</title>',
         f"<style>{ESTILO}</style></head><body>",
         '<div class="barra"><span>Escolha "Salvar como PDF" na janela de impressão.</span><button id="imprimir">Salvar em PDF</button></div>',
         '<div class="topo"><img src="/secscan.png" alt=""><div><h1>Relatório de segurança</h1>',
         f'<div class="alvo">{_e(_alvo(scan))}</div></div></div>',
         f'<p class="dados">{"<br>".join(map(_e, linhas))}</p>',
         f'<div class="veredito" style="--c:{cor}">{_e(texto)}</div><div class="nums">']
    p += [f'<div style="--c:{c}"><b>{conta[s]}</b>{n}</div>' for s, (n, c) in SEV.items()]
    p.append("</div>")

    comp = scan["comparacao"]
    if comp:
        p.append(f'<p>Desde a análise anterior: <b>{comp["novos"]}</b> achado(s) novo(s) e '
                 f'<b>{len(comp["resolvidos"])}</b> que não aparece(m) mais.</p>')

    p.append("<h2>O que foi testado</h2>")
    if scan["coverage"]:
        p.append("<table><tr><th>Análise</th><th>Situação</th><th>Detalhe</th></tr>" + "".join(
            f'<tr><td>{_e(e["nome"])}</td><td><b>{STATUS[e["status"]]}</b></td><td>{_e(e["detalhe"])}</td></tr>'
            for e in scan["coverage"]) + "</table>")
    else:
        p.append("<p>Esta varredura é de uma versão antiga do SecScan, que não registrava a cobertura. Repita-a.</p>")

    p.append("<h2>Problemas encontrados</h2>")
    p += [_item(f, scan["path"]) for f in abertos] or ["<p>Nenhum problema em aberto.</p>"]

    p.append("<h2>Testes guiados</h2>")
    if feitos:
        p.append("<table><tr><th>Teste</th><th>Resultado</th><th>Observação</th></tr>" + "".join(
            f'<tr><td>{_e(t["pergunta"])}</td><td><b>{RESULTADO[t["status"]]}</b></td><td>{_e(t["nota"])}</td></tr>'
            for t in scan["roteiro"]) + "</table>")
    else:
        p.append("<p>Não foram feitos. Regras de negócio, como permissões entre clientes e pagamentos, "
                 "só podem ser conferidas manualmente.</p>")

    if descartados:
        p.append("<h2>Itens avaliados e descartados</h2><table><tr><th>Item</th><th>Decisão</th><th>Motivo</th></tr>" + "".join(
            f'<tr><td>{_e(f["title"])} ({SEV[f["severity"]][0].lower()})<br><small>{_e(_local(f, scan["path"]))}</small></td>'
            f'<td>{DECISAO[f["triagem"]["status"]]}</td><td>{_e(f["triagem"]["nota"])}</td></tr>'
            for f in descartados) + "</table>")

    p.append("<h2>Limites desta análise</h2><p>Esta é uma verificação automática, complementada pelos testes guiados "
             "marcados acima. Ela não é um teste de invasão (pentest) e não garante a ausência de falhas. "
             "O resultado vale para a data da análise.</p>"
             '<script src="/relatorio.js"></script></body></html>')
    return "".join(p)
