/* SecScan: interface do app local. Nenhum dado de varredura entra como HTML. */
const $ = (id) => document.getElementById(id);
const SEV = { critical: "Crítica", high: "Alta", medium: "Média", low: "Baixa", info: "Info" };
const SEV_ORDER = Object.keys(SEV);
const CONFIANCA = { HIGH: "alta", MEDIUM: "média", LOW: "baixa" };
const COBERTURA = { ok: "Testado", parcial: "Testado em parte", falhou: "Não testado", pulado: "Não testado", nao_aplicavel: "Não se aplica" };
const DECISAO = { falso_positivo: "Alarme falso", risco_aceito: "Risco aceito" };
const TESTE = { pendente: "Não testado", passou: "Passou", falhou: "Falhou", nao_se_aplica: "Não se aplica" };
const ETAPAS = {
  code: ["Código do programa", "Bibliotecas com falhas conhecidas", "Senhas e chaves no histórico do Git", "Regras de acesso do Firebase e Supabase"],
  web: ["Proteções do site", "Endereços e painéis expostos"],
};
const SAUDACOES = [
  "Oi, eu sou o Isaac! Me mostre uma pasta ou um site, e eu procuro as falhas.",
  "Dica: comece pelos problemas críticos. Um deles vale mais que dez pequenos.",
  "Achar uma chave no código não basta: troque a chave também. Quem copiou ainda tem a antiga.",
  "\"Nada encontrado\" não é \"seguro\". Olhe sempre a aba Cobertura para ver o que eu consegui testar.",
  "Eu não entendo as regras do seu negócio. Por isso existem os testes guiados: neles, quem testa é você.",
];

const state = { offline: false, scan: null, items: [], filters: new Set(), openKey: null, timer: null, sample: null, tab: "findings", falas: SAUDACOES, fala: 0 };

function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(node.dataset, v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  node.append(...kids.flat().filter((x) => x !== null && x !== undefined && x !== false && x !== ""));
  return node;
}

async function api(path, body, method) {
  let res;
  try {
    res = await fetch(path, body === undefined ? { method: method || "GET" }
      : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch {
    setOffline(true);
    throw new Error("O servidor local não respondeu.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : `Falha no pedido (${res.status})`);
  return data;
}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => t.classList.remove("show"), 3000);
}

function setOffline(dead) {
  state.offline = dead;
  $("offline").hidden = !dead;
}

const plural = (n, um, varios) => `${n} ${n === 1 ? um : varios}`;
const baseName = (p) => String(p).replace(/[\\/]+$/, "").split(/[\\/]/).pop() || p;
const isWeb = () => state.scan?.kind === "web";
const tituloDe = (s) => (s.kind === "web" ? s.path.replace(/^https?:\/\//, "").replace(/\/$/, "") : baseName(s.path));

function when(iso) {
  const d = new Date(iso);
  return `${d.toLocaleDateString("pt-BR", { day: "2-digit", month: "short" })} ${d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" })}`;
}

/* ---------------- Isaac ---------------- */
function falar(texto) {
  for (const id of ["falaHome", "falaRes"]) {
    const n = $(id);
    n.textContent = texto;
    n.classList.remove("pop");
    void n.offsetWidth;  // reinicia a animação
    n.classList.add("pop");
  }
}

function conversar(falas, humor) {
  state.falas = falas;
  state.fala = 0;
  falar(falas[0]);
  Isaac.humor(humor);
}

function cutucar(ev) {
  state.fala = (state.fala + 1) % state.falas.length;
  falar(state.falas[state.fala]);
  const b = ev.currentTarget;
  b.classList.remove("oi");
  void b.offsetWidth;
  b.classList.add("oi");
}

function opiniao() {
  const { scan } = state;
  const abertos = state.items.filter((i) => !i.feito);
  const n = (s) => abertos.filter((i) => i.severity === s).length;
  const falhas = scan.coverage.filter((e) => e.status === "falhou");
  const incompleto = falhas.length || scan.coverage.some((e) => e.status === "parcial");
  const falas = [];
  let humor = "feliz";
  if (!scan.coverage.length) {
    falas.push("Esta varredura é de uma versão antiga minha. Faça de novo: hoje eu procuro bem mais coisas.");
    humor = "preocupado";
  } else if (n("critical")) {
    falas.push(`${plural(n("critical"), "problema crítico precisa", "problemas críticos precisam")} de você agora. Comece por "${abertos[0].title}".`);
    humor = "alerta";
  } else if (n("high")) {
    falas.push(`Nada crítico, mas ${plural(n("high"), "problema alto pede", "problemas altos pedem")} correção em breve.`);
    humor = "preocupado";
  } else if (falhas.length) {
    falas.push(`Não achei nada grave, mas não consegui testar tudo: "${falhas[0].nome}" ficou de fora.`);
    humor = "preocupado";
  } else if (n("medium")) falas.push(`Situação razoável: ${plural(n("medium"), "problema médio", "problemas médios")} para planejar com calma.`);
  else falas.push("Não achei nada médio, alto ou crítico no que testei. Bom trabalho!");
  if (scan.coverage.length && incompleto) falas.push("Parte da análise ficou incompleta. A aba Cobertura mostra o que faltou e por quê.");
  if (scan.comparacao?.resolvidos.length) falas.push(`${plural(scan.comparacao.resolvidos.length, "problema da última vez sumiu", "problemas da última vez sumiram")}. Veja em Comparação.`);
  const pend = scan.roteiro.filter((t) => t.status === "pendente").length;
  if (pend) falas.push(`Faltam ${plural(pend, "teste guiado", "testes guiados")}. É ali que aparecem falhas que nenhuma ferramenta encontra sozinha.`);
  falas.push("Achou um alarme falso? Abra o item e me conte o motivo. Eu lembro disso na próxima varredura.");
  conversar(falas, humor);
}

/* ---------------- motor ---------------- */
async function loadEngine() {
  try {
    const e = await api("/api/engine");
    state.sample = e.sample_path;
    $("btnSample").hidden = !e.sample_path;
    const ok = e.installed && e.nuclei;
    $("btnEngine").dataset.state = ok ? "ok" : "off";
    $("engineText").textContent = ok ? "Motores prontos" : e.installed ? "Falta instalar o Nuclei" : "Falta instalar o Semgrep";
    const linhas = [["Semgrep", e.installed ? `${e.version} (${e.configs.join(", ")})` : e.hint], ["Nuclei", e.nuclei || "Não encontrado. A varredura de site fica incompleta sem ele."]];
    $("engineDetail").replaceChildren(el("dl", {}, linhas.map(([a, b]) => [el("dt", { text: a }), el("dd", { text: b })])));
  } catch {
    $("btnEngine").dataset.state = "off";
    $("engineText").textContent = "Servidor sem resposta";
  }
}

/* ---------------- varredura ---------------- */
function escolherAba(web) {
  $("tabCode").setAttribute("aria-selected", String(!web));
  $("tabWeb").setAttribute("aria-selected", String(web));
  $("scanForm").hidden = web;
  $("webForm").hidden = !web;
}

function submitScan(ev) {
  ev.preventDefault();
  const path = $("targetPath").value.trim().replace(/^"|"$/g, "");
  if (!path) return pedirCampo("targetPath", "Preciso do caminho da pasta para começar.");
  startScan("/api/scan", { path, consultar_osv: $("chkOsv").checked });
}

function submitWebScan(ev) {
  ev.preventDefault();
  const url = $("targetUrl").value.trim();
  if (!url) return pedirCampo("targetUrl", "Preciso do endereço do site para começar.");
  if (!$("chkAuth").checked) return pedirCampo("chkAuth", "Antes, confirme que o site é seu ou que você tem autorização. Sem isso, testar pode ser crime.");
  startScan("/api/scan-web", { url, autorizado: true });
}

function pedirCampo(id, msg) {
  falar(msg);
  $(id).focus();
}

async function startScan(rota, corpo) {
  if (state.timer) return;
  $("errorNotice").hidden = true;
  $("btnScan").disabled = $("btnScanWeb").disabled = true;
  try {
    const s = await api(rota, corpo);
    acompanhar(s.scan_id, s.kind, s.path);
    loadHistory();
  } catch (err) {
    pararScan();
    showError(err.message);
  }
}

function pararScan() {
  clearTimeout(state.timer);
  state.timer = null;
  $("btnScan").disabled = $("btnScanWeb").disabled = false;
}

function showError(msg) {
  $("errorText").textContent = msg;
  $("errorNotice").hidden = false;
  showView("scan");
  conversar(["Não deu certo desta vez. O motivo está logo abaixo.", ...SAUDACOES.slice(1)], "preocupado");
}

function acompanhar(id, kind, alvo) {
  const t0 = Date.now();
  closeInspector();
  $("runTitle").textContent = kind === "web" ? "Isaac está examinando o site" : "Isaac está lendo o código";
  $("runTarget").textContent = alvo;
  Isaac.humor("varrendo");
  showView("running");
  const pintar = (atual) => {
    const pos = ETAPAS[kind].indexOf(atual);
    $("runSteps").replaceChildren(...ETAPAS[kind].map((nome, i) =>
      el("li", { class: i === pos ? "now" : i < pos ? "past" : "" }, el("i", { text: i < pos ? "✓" : "" }), nome)));
  };
  pintar(null);
  const passo = async () => {
    try {
      const st = await api(`/api/scans/${id}/status`);
      if (!st.running && st.status !== "running") {
        const visivel = $("view-running").classList.contains("is-active");
        pararScan();
        loadHistory();
        if (st.status === "error") {
          if (visivel) showError(st.error || "Erro desconhecido"); else toast("A varredura não terminou. Veja no histórico.");
        } else if (visivel) openScan(id); else toast("Varredura concluída. Ela está no histórico.");
        return;
      }
      pintar(st.etapa);
      $("runTime").textContent = `${Math.round((Date.now() - t0) / 1000)} segundos. ${kind === "web" ? "Testar um site pode levar alguns minutos." : "Projetos grandes levam alguns minutos."}`;
      state.timer = setTimeout(passo, 1000);
    } catch (err) {
      pararScan();
      showError(err.message);
    }
  };
  state.timer = setTimeout(passo, 400);
}

/* ---------------- histórico ---------------- */
async function loadHistory() {
  let scans;
  try { scans = await api("/api/scans"); } catch { return []; }
  setOffline(false);
  $("historyEmpty").hidden = scans.length > 0;
  $("historyList").hidden = !scans.length;
  $("historyList").replaceChildren(...scans.map((s) => {
    const texto = s.status === "running" ? "em andamento" : s.status === "error" ? "não terminou" : plural(s.total_findings, "alerta", "alertas");
    return el("div", { class: `hist-row${state.scan?.id === s.id ? " is-active" : ""}`, dataset: { id: s.id } },
      el("button", { class: "hist", type: "button", title: s.path, onclick: () => {
        if (s.status === "done") return openScan(s.id);
        if (s.status === "running") return state.timer ? showView("running") : toast("Essa varredura ainda está em andamento.");
        showError(s.error || "A varredura parou sem dizer o motivo.");
      } }, el("b", { text: tituloDe(s) }), el("span", { class: s.status === "error" ? "is-error" : "", text: `${when(s.created_at)}, ${texto}` })),
      s.status !== "running" && el("button", { class: "hist-del", type: "button", text: "✕", "aria-label": `Excluir varredura de ${s.path}`, onclick: () => deleteScan(s) }));
  }));
  return scans;
}

async function deleteScan(s) {
  if (!confirm(`Excluir do histórico a varredura de ${s.path}?\nIsso não pode ser desfeito.`)) return;
  try { await api(`/api/scans/${s.id}`, undefined, "DELETE"); } catch (err) { return toast(err.message); }
  if (state.scan?.id === s.id) irParaInicio();
  toast("Varredura excluída.");
  loadHistory();
}

/* ---------------- resultado ---------------- */
async function openScan(id) {
  let scan;
  try { scan = await api(`/api/scans/${id}`); } catch (err) { return toast(err.message); }
  closeInspector();
  state.scan = scan;
  state.filters.clear();
  state.tab = "findings";
  $("search").value = "";
  $("chkNew").checked = $("chkDone").checked = false;
  renderResults(true);
  showView("results");
  document.querySelectorAll(".hist-row").forEach((n) => n.classList.toggle("is-active", n.dataset.id === id));
  document.title = `${tituloDe(scan)} | SecScan`;
}

/* Regras diferentes na mesma linha de código viram um item só. */
function agrupar(findings) {
  const grupos = new Map();
  for (const f of findings) {
    const codigo = !isWeb() && (f.etapa || "codigo") === "codigo";
    const key = codigo ? `${f.path}:${f.line}` : f.fingerprint;
    if (!grupos.has(key)) grupos.set(key, []);
    grupos.get(key).push(f);
  }
  return [...grupos].map(([key, fs]) => {
    const abertos = fs.filter((f) => !f.triagem);
    return { ...(abertos[0] || fs[0]), key, itens: fs, feito: !abertos.length, novo: fs.some((f) => f.novo) };
  }).sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
}

function renderResults(animar) {
  const { scan } = state;
  state.items = agrupar(scan.findings);
  $("resTitle").textContent = tituloDe(scan);
  $("resTitle").title = scan.path;
  $("scanMeta").textContent = [when(scan.created_at), scan.duration_s && `${Math.round(scan.duration_s)} segundos`,
    !isWeb() && plural(scan.files_scanned, "arquivo lido", "arquivos lidos"),
    scan.total_findings > state.items.length && `${scan.total_findings} alertas em ${plural(state.items.length, "ponto", "pontos")}`].filter(Boolean).join(", ");
  const abertos = state.items.filter((i) => !i.feito);
  const conta = Object.fromEntries(SEV_ORDER.map((s) => [s, abertos.filter((i) => i.severity === s).length]));

  $("tiles").replaceChildren(...SEV_ORDER.map((s) => {
    const num = el("b", { text: animar ? "0" : String(conta[s]) });
    if (animar) contar(num, conta[s]);
    return el("button", { class: "tile", type: "button", dataset: { sev: s }, disabled: !conta[s], "aria-pressed": String(state.filters.has(s)),
      onclick: (ev) => {
        state.filters.has(s) ? state.filters.delete(s) : state.filters.add(s);
        ev.currentTarget.setAttribute("aria-pressed", String(state.filters.has(s)));
        escolherPainel("findings");
        renderList();
      } }, num, SEV[s]);
  }));
  $("spectrum").replaceChildren(...SEV_ORDER.filter((s) => conta[s]).map((s) => el("span", { dataset: { sev: s }, style: `flex:${conta[s]}` })));
  $("lblNew").hidden = !scan.comparacao;
  renderTabs();
  renderList();
  renderCoverage();
  renderGuide();
  renderCompare();
  opiniao();
}

function contar(node, fim) {
  if (!fim || matchMedia("(prefers-reduced-motion: reduce)").matches || document.hidden) { node.textContent = String(fim); return; }
  const t0 = performance.now();
  const q = (t) => {
    const p = Math.min(1, (t - t0) / 600);
    node.textContent = String(Math.round(fim * (1 - (1 - p) ** 3)));
    if (p < 1) requestAnimationFrame(q);
  };
  requestAnimationFrame(q);
}

function renderTabs() {
  const { scan } = state;
  const furos = scan.coverage.filter((e) => ["falhou", "parcial", "pulado"].includes(e.status)).length;
  const feitos = scan.roteiro.filter((t) => t.status !== "pendente").length;
  const abas = [["findings", "Achados", String(state.items.filter((i) => !i.feito).length)],
    ["coverage", "Cobertura", furos ? `${furos} com atenção` : "", furos > 0],
    ["guide", "Testes guiados", `${feitos} de ${scan.roteiro.length}`],
    ["compare", "Comparação", scan.comparacao ? `${scan.comparacao.novos} novos` : ""]];
  $("tabs").replaceChildren(...abas.map(([id, nome, extra, warn]) => el("button", { role: "tab", type: "button", id: `tab-${id}`,
    "aria-selected": String(state.tab === id), "aria-controls": `pane-${id}`, onclick: () => escolherPainel(id) },
    nome, extra && el("em", { class: warn ? "warn" : "", text: extra }))));
}

function escolherPainel(id) {
  state.tab = id;
  if (id !== "findings") closeInspector();
  for (const p of ["findings", "coverage", "guide", "compare"]) {
    $(`pane-${p}`).hidden = p !== id;
    $(`tab-${p}`)?.setAttribute("aria-selected", String(p === id));
  }
}

const local = (i) => (i.line ? `${baseName(i.path)}:${i.line}` : isWeb() ? i.path : baseName(i.path));

function renderList() {
  escolherPainel(state.tab);
  const busca = $("search").value.trim().toLowerCase();
  const itens = state.items.filter((i) => ($("chkDone").checked || !i.feito) && (!$("chkNew").checked || i.novo)
    && (!state.filters.size || state.filters.has(i.severity))
    && (!busca || [i.title, i.path, i.rule_id, i.message, i.resumo].join(" ").toLowerCase().includes(busca)));
  if (!itens.length) {
    const filtrado = state.items.some((i) => !i.feito) || state.items.length > 0;
    $("findings").replaceChildren(el("div", { class: "empty" },
      el("h3", { text: filtrado ? "Nada com esses filtros" : "Nenhum problema encontrado no que foi testado" }),
      el("p", { text: filtrado ? "Limpe a busca, desmarque uma gravidade ou mostre os descartados." : "Confira a aba Cobertura e faça os testes guiados antes de concluir que está tudo certo." })));
    return;
  }
  $("findings").replaceChildren(...itens.map(card));
}

function card(i) {
  return el("button", { class: `finding${i.feito ? " is-done" : ""}${state.openKey === i.key ? " is-open" : ""}`, type: "button",
    dataset: { sev: i.severity, key: i.key }, title: i.path, onclick: () => openInspector(i) },
    el("span", { class: "sev", text: SEV[i.severity] }),
    el("span", { class: "t" }, i.title, i.novo && el("span", { class: "tag new", text: "Novo" }), i.feito && el("span", { class: "tag", text: DECISAO[i.triagem.status] })),
    el("span", { class: "w", text: local(i) }),
    el("span", { class: "m", text: i.feito ? `Motivo: ${i.triagem.nota}` : i.resumo }));
}

function renderCoverage() {
  const { coverage, issues } = state.scan;
  if (!coverage.length) {
    $("pane-coverage").replaceChildren(el("p", { class: "lead", text: "Esta varredura é de uma versão antiga, que não registrava o que foi testado. Faça uma nova." }));
    return;
  }
  $("pane-coverage").replaceChildren(
    el("p", { class: "lead", text: "O que foi e o que não foi testado. Onde não houve teste, a falta de achados não quer dizer nada." }),
    ...coverage.map((e) => el("div", { class: "card cov" }, el("span", { class: "st", dataset: { st: e.status }, text: COBERTURA[e.status] }),
      el("div", {}, el("h3", { text: e.nome }), el("p", { text: e.detalhe })))),
    issues.length ? el("h3", { class: "sub", text: "Trechos que o Semgrep não conseguiu ler" }) : "",
    ...issues.slice(0, 30).map((i) => el("div", { class: "card" }, el("p", { class: "mono", text: i.path || i.kind }), el("p", { class: "muted", text: i.message }))),
    issues.length > 30 ? el("p", { class: "muted", text: `E mais ${issues.length - 30}.` }) : "");
}

function renderGuide() {
  const { scan } = state;
  const grupos = [...new Set(scan.roteiro.map((t) => t.grupo))];
  $("pane-guide").replaceChildren(
    el("p", { class: "lead", text: "Testes que dependem de entender o negócio. Faça só em sistemas seus ou autorizados, com contas de teste, e nunca com pagamento real." }),
    ...grupos.flatMap((g) => [el("h3", { class: "sub", text: g }), ...scan.roteiro.filter((t) => t.grupo === g).map(testeGuiado)]));
}

function testeGuiado(t) {
  const estado = el("span", { class: "st", dataset: { st: t.status }, text: TESTE[t.status] });
  const nota = el("textarea", { rows: "2", maxlength: "500", placeholder: "Observação (aparece no relatório)", "aria-label": "Observação" });
  nota.value = t.nota;
  const salvar = async (status) => {
    try { await api(`/api/scans/${state.scan.id}/roteiro`, { item: t.id, status, nota: nota.value }); } catch (err) { return toast(err.message); }
    t.status = status;
    t.nota = nota.value;
    estado.textContent = TESTE[status];
    estado.dataset.st = status;
    botoes.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.s === status)));
    renderTabs();
    if (status === "falhou") conversar(["Essa é das sérias. Corrija antes de publicar e repita o teste depois.", ...state.falas], "alerta");
    toast("Resultado salvo.");
  };
  const botoes = el("div", { class: "row" }, Object.entries(TESTE).map(([s, nome]) =>
    el("button", { class: "pick", type: "button", dataset: { s }, "aria-pressed": String(t.status === s), text: nome, onclick: () => salvar(s) })));
  return el("details", { class: "card" }, el("summary", {}, t.pergunta, estado),
    el("p", {}, el("b", { text: "Como testar: " }), t.como), el("p", {}, el("b", { text: "O certo é: " }), t.esperado), nota, botoes);
}

function renderCompare() {
  const c = state.scan.comparacao;
  if (!c) {
    $("pane-compare").replaceChildren(el("div", { class: "empty" }, el("h3", { text: "Ainda não há com o que comparar" }),
      el("p", { text: "Varra este mesmo alvo de novo depois de corrigir. Aqui aparece o que é novo e o que sumiu." })));
    return;
  }
  const novos = state.items.filter((i) => i.novo);
  $("pane-compare").replaceChildren(
    el("p", { class: "lead", text: `Comparado com a varredura de ${when(c.data)}.` }),
    c.sem_comparacao.length ? el("p", { class: "lead", text: `Sem comparação nesta vez: ${c.sem_comparacao.join(", ")}.` }) : "",
    el("h3", { class: "sub", text: `Novos (${novos.length})` }),
    ...(novos.length ? novos.map(card) : [el("p", { class: "muted", text: "Nenhum problema novo." })]),
    el("h3", { class: "sub", text: `Não aparecem mais (${c.resolvidos.length})` }),
    ...(c.resolvidos.length ? c.resolvidos.map((r) => el("div", { class: "card" }, el("span", { class: "sev", dataset: { sev: r.severity }, text: SEV[r.severity] }),
      ` ${r.title}`, el("p", { class: "mono muted", text: r.line ? `${r.path}:${r.line}` : r.path }),
      r.conferir ? el("p", { class: "muted", text: "Esta análise ficou incompleta agora. Confira se foi mesmo corrigido." }) : ""))
      : [el("p", { class: "muted", text: "Nada sumiu desde a última vez." })]));
}

/* ---------------- painel do achado ---------------- */
const bloco = (titulo, ...kids) => el("div", { class: "bloco" }, el("h3", { text: titulo }), ...kids);
const texto = (t) => el("p", { text: t });

async function openInspector(i) {
  state.openKey = i.key;
  document.querySelectorAll(".finding").forEach((n) => n.classList.toggle("is-open", n.dataset.key === i.key));
  $("inspWhere").textContent = i.line ? `${i.path}:${i.line}` : i.path;
  $("inspTitle").textContent = i.title;
  $("inspBody").replaceChildren();
  $("inspector").hidden = false;
  $("inspector").focus();
  const proprio = isWeb() || (i.etapa && i.etapa !== "codigo");
  let exp = null;
  if (!proprio) {
    try { exp = await api("/api/explain", { finding: i.itens.find((f) => f.fingerprint === i.fingerprint) }); }
    catch (err) { if (state.openKey === i.key) $("inspBody").replaceChildren(texto(err.message)); return; }
    if (state.openKey !== i.key) return;  // outro achado foi aberto enquanto carregava
  }
  const ev = i.evidence || {};
  $("inspBody").replaceChildren(
    el("div", { class: "meta-line" }, el("span", { class: "sev", dataset: { sev: i.severity }, text: SEV[i.severity] }),
      i.confidence && el("span", { class: "tag", text: `Certeza ${CONFIANCA[i.confidence] || i.confidence}` }),
      ...(i.cwe || []).slice(0, 2).map((c) => el("span", { class: "tag", text: c.split(":")[0] }))),
    ...(exp ? [bloco("O que é", texto(exp.o_que_e)), bloco("O que pode acontecer", texto(exp.risco))]
      : [bloco("O que é", texto(i.message)), ev.risco && bloco("O que pode acontecer", texto(ev.risco))].filter(Boolean)),
    ...(i.line ? [bloco("Onde está", contexto(i))] : []),
    bloco("Como arrumar", texto(exp ? exp.como_arrumar : i.fix || "Restrinja o acesso ao endereço ou remova o que está exposto."),
      ...(exp?.exemplo_depois ? [el("pre", { text: exp.exemplo_depois })] : [])),
    ...Object.entries(ev).filter(([k, v]) => k !== "risco" && v).map(([k, v]) => bloco(k, el("pre", { text: v }))),
    ...(exp ? [correcao(i)] : []),
    triagem(i),
    ...links(i.references),
    bloco(i.itens.length > 1 ? "Regras que apontaram" : "Regra", ...i.itens.map((f) => el("p", { class: "mono", text: f.rule_id }))));
}

function contexto(i) {
  const linhas = i.context?.length ? i.context : [{ number: i.line, text: i.code_snippet, highlight: true }];
  return el("div", { class: "ctx" }, linhas.map((l) => el("div", { class: l.highlight ? "hl" : "" }, el("i", { text: String(l.number) }), l.text || " ")));
}

function links(refs) {
  const bons = (refs || []).filter((u) => /^https?:\/\//i.test(u));
  return bons.length ? [bloco("Para ler mais", el("ul", {}, bons.map((u) => el("li", {}, el("a", { href: u, target: "_blank", rel: "noopener noreferrer", text: u })))))] : [];
}

/* Prévia primeiro; o arquivo só muda depois da confirmação. */
function correcao(i) {
  // A mesma linha pode ter várias regras; usa a que o corretor sabe tratar.
  const f = i.itens.find((x) => ["hardcoded-secret", "xss"].includes(x.familia)) || i;
  const alvo = { scan_id: state.scan.id, fingerprint: f.fingerprint };
  const corpo = el("div", {});
  const avisos = (l) => l.map((a) => el("p", { class: "aviso", text: a }));
  const aplicar = async (ev) => {
    if (!confirm(`Alterar o arquivo ${i.path}?\nUm backup será criado antes.`)) return;
    const b = ev.currentTarget;
    b.disabled = true;
    try {
      const r = await api("/api/fix", alvo);
      corpo.replaceChildren(texto("Correção aplicada. Varra de novo para confirmar."), el("p", { class: "muted", text: "Backup do original:" }), el("pre", { text: r.backup }), ...avisos(r.avisos));
      conversar(["Arrumado! Varra de novo para eu confirmar.", ...state.falas], "feliz");
    } catch (err) { b.disabled = false; toast(err.message); }
  };
  corpo.append(el("button", { class: "btn btn-ghost", type: "button", text: "Ver correção automática", onclick: async () => {
    try {
      const p = await api("/api/fix/preview", alvo);
      corpo.replaceChildren(...(p.disponivel ? [el("p", { class: "muted", text: "Antes" }), el("pre", { text: p.antes }), el("p", { class: "muted", text: "Depois" }), el("pre", { text: p.depois }),
        p.adiciona_import ? texto("Também adiciona `import os` no início do arquivo.") : "", ...avisos(p.avisos),
        el("div", { class: "row" }, el("button", { class: "btn btn-primary", type: "button", text: "Aplicar correção", onclick: aplicar }))] : [texto(p.motivo)]));
    } catch (err) { toast(err.message); }
  } }));
  return bloco("Correção automática", corpo);
}

function triagem(i) {
  const chaves = i.itens.map((f) => f.chave).filter(Boolean);
  if (!chaves.length) return bloco("Sua avaliação", el("p", { class: "muted", text: "Disponível em varreduras novas. Refaça esta para avaliar os itens." }));
  const salvar = async (status, nota) => {
    try { for (const chave of chaves) await api(`/api/scans/${state.scan.id}/triagem`, { chave, status, nota }); } catch (err) { return toast(err.message); }
    for (const f of i.itens) f.triagem = status === "aberto" ? null : { status, nota };
    closeInspector();
    renderResults(false);
    toast(status === "aberto" ? "Item reaberto." : "Anotado. Vou lembrar disso nas próximas varreduras.");
  };
  if (i.feito) return bloco("Sua avaliação", texto(`${DECISAO[i.triagem.status]}: ${i.triagem.nota}`),
    el("div", { class: "row" }, el("button", { class: "pick", type: "button", text: "Reabrir item", onclick: () => salvar("aberto", "") })));
  const nota = el("textarea", { rows: "2", maxlength: "500", placeholder: "Por que este item não precisa de correção?", "aria-label": "Motivo" });
  const tentar = (s) => {
    if (nota.value.trim().length < 5) { nota.focus(); return toast("Escreva o motivo. Ele aparece no relatório."); }
    salvar(s, nota.value.trim());
  };
  return bloco("Sua avaliação", nota, el("div", { class: "row" },
    el("button", { class: "pick", type: "button", text: "É alarme falso", onclick: () => tentar("falso_positivo") }),
    el("button", { class: "pick", type: "button", text: "Aceito o risco", onclick: () => tentar("risco_aceito") })));
}

function closeInspector() {
  $("inspector").hidden = true;
  state.openKey = null;
  document.querySelectorAll(".finding.is-open").forEach((n) => n.classList.remove("is-open"));
}

/* ---------------- navegação ---------------- */
function showView(nome) {
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("is-active", v.id === `view-${nome}`));
  $("stage").scrollTop = 0;
}

function irParaInicio() {
  closeInspector();
  state.scan = null;
  $("errorNotice").hidden = true;
  document.title = "SecScan";
  document.querySelectorAll(".hist-row.is-active").forEach((n) => n.classList.remove("is-active"));
  conversar(SAUDACOES, state.timer ? "varrendo" : "calmo");
  showView("scan");
}

function teclas(ev) {
  if (document.querySelector("dialog[open]")) return;
  if (ev.key === "Escape") return closeInspector();
  if (ev.target.closest("input, textarea") || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (!$("view-results").classList.contains("is-active") || state.tab !== "findings") return;
  if (ev.key === "/") { ev.preventDefault(); $("search").focus(); return; }
  const passo = { ArrowDown: 1, j: 1, ArrowUp: -1, k: -1 }[ev.key];
  if (!passo) return;
  const lista = [...document.querySelectorAll("#findings .finding")];
  const prox = lista[lista.findIndex((n) => n.dataset.key === state.openKey) + passo];
  if (prox) { ev.preventDefault(); prox.scrollIntoView({ block: "nearest" }); prox.click(); }
}

async function boot() {
  for (const id of ["isaacHome", "isaacRun", "isaacRes"]) Isaac.criar($(id));
  $("isaacHome").addEventListener("click", cutucar);
  $("isaacRes").addEventListener("click", cutucar);
  $("btnNew").addEventListener("click", irParaInicio);
  $("tabCode").addEventListener("click", () => escolherAba(false));
  $("tabWeb").addEventListener("click", () => escolherAba(true));
  $("scanForm").addEventListener("submit", submitScan);
  $("webForm").addEventListener("submit", submitWebScan);
  $("btnSample").addEventListener("click", () => { $("targetPath").value = state.sample; falar("Boa! Essa pasta tem falhas de propósito. Clique em Varrer código."); });
  $("search").addEventListener("input", renderList);
  $("chkNew").addEventListener("change", renderList);
  $("chkDone").addEventListener("change", renderList);
  $("btnCloseInsp").addEventListener("click", closeInspector);
  $("btnEngine").addEventListener("click", () => { loadEngine(); $("engineModal").showModal(); });
  $("btnReport").addEventListener("click", () => $("reportModal").showModal());
  $("reportForm").addEventListener("submit", (ev) => {
    if (ev.submitter?.value !== "ok") return;
    const q = new URLSearchParams({ cliente: $("repClient").value.trim(), responsavel: $("repAuthor").value.trim() });
    window.open(`/api/scans/${state.scan.id}/relatorio?${q}`, "_blank", "noopener");
  });
  $("btnRetry").addEventListener("click", () => location.reload());
  document.addEventListener("keydown", teclas);
  setInterval(() => { if (!state.offline) api("/health").catch(() => {}); }, 20000);
  conversar(SAUDACOES, "calmo");
  loadEngine();
  await loadHistory();
}
boot();
