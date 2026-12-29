/* Isaac: o guardião do SecScan. Personagem original, desenhado em SVG.
   Humores: calmo, varrendo, feliz, alerta, preocupado. */
const Isaac = (() => {
  const DESENHO = `
<svg viewBox="0 0 200 224" role="img" aria-label="Isaac, o guardião do SecScan">
  <defs>
    <linearGradient id="IDcasco" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#F7FAFF"/><stop offset="1" stop-color="#B9CAE2"/></linearGradient>
    <linearGradient id="IDmetal" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#3E6CA8"/><stop offset="1" stop-color="#1C3A66"/></linearGradient>
  </defs>
  <ellipse class="i-sombra" cx="100" cy="214" rx="42" ry="6"/>
  <g class="i-corpo">
    <g class="i-braco-e"><path d="M62 146 Q38 156 42 178" stroke="url(#IDmetal)" stroke-width="13" fill="none" stroke-linecap="round"/><circle cx="42" cy="180" r="9" fill="#E4ECF8"/></g>
    <path d="M66 138 h68 q8 0 7 9 l-6 38 q-3 17-20 17 h-30 q-17 0-20-17 l-6-38 q-1-9 7-9z" fill="url(#IDmetal)"/>
    <path d="M100 150 l15 6 v11 c0 9-6 16-15 20 c-9-4-15-11-15-20 v-11z" fill="#0C1A30"/>
    <path class="i-peito" d="M93 168 L98.5 173.500 L108 163" fill="none" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
    <g class="i-braco-d">
      <path d="M138 146 Q162 154 160 172" stroke="url(#IDmetal)" stroke-width="13" fill="none" stroke-linecap="round"/><circle cx="160" cy="174" r="9" fill="#E4ECF8"/>
      <g class="i-lupa"><path d="M160 172 L168 146" stroke="#E4ECF8" stroke-width="6" stroke-linecap="round"/><circle cx="173" cy="128" r="17" fill="rgba(61,220,151,.18)" stroke="#E4ECF8" stroke-width="5"/></g>
    </g>
    <g class="i-cabeca">
      <path d="M100 26 V12" stroke="#B9CAE2" stroke-width="4"/><circle class="i-luz" cx="100" cy="10" r="6"/>
      <path d="M100 22 L156 42 V84 C156 112 132 130 100 140 C68 130 44 112 44 84 V42z" fill="url(#IDcasco)"/>
      <path d="M100 22 L156 42 V84 C156 112 132 130 100 140z" fill="#7F9BC4" opacity=".22"/>
      <rect x="55" y="56" width="90" height="48" rx="23" fill="#0A1526"/>
      <g class="i-olhos">
        <g class="i-abertos"><rect class="i-olho" x="73" y="68" width="14" height="23" rx="7"/><rect class="i-olho" x="113" y="68" width="14" height="23" rx="7"/></g>
        <g class="i-sorrindo" fill="none" stroke-width="6" stroke-linecap="round"><path d="M71 84 Q80 70 89 84"/><path d="M111 84 Q120 70 129 84"/></g>
        <g class="i-bravo" stroke="#0A1526" stroke-width="9" stroke-linecap="round"><path d="M68 64 L90 72"/><path d="M132 64 L110 72"/></g>
        <g class="i-triste" stroke="#0A1526" stroke-width="9" stroke-linecap="round"><path d="M68 72 L88 63"/><path d="M132 72 L112 63"/></g>
      </g>
      <path class="i-feixe" d="M58 80 H142" stroke-width="3" stroke-linecap="round"/>
    </g>
  </g>
</svg>`;
  let n = 0;
  const vivos = new Set();

  function criar(destino) {
    n += 1;
    destino.classList.add("isaac");
    destino.dataset.humor = "calmo";
    destino.innerHTML = DESENHO.replaceAll("ID", `isaac${n}-`);  // desenho fixo, sem dado externo
    vivos.add(destino);
    return destino;
  }

  function humor(nome) {
    for (const d of vivos) d.dataset.humor = nome;
  }

  // Os olhos acompanham o mouse.
  let agendado = false;
  addEventListener("pointermove", (ev) => {
    if (agendado) return;
    agendado = true;
    requestAnimationFrame(() => {
      agendado = false;
      for (const d of vivos) {
        const c = d.getBoundingClientRect();
        if (!c.width) continue;
        const dx = ev.clientX - (c.left + c.width / 2);
        const dy = ev.clientY - (c.top + c.height * 0.36);
        const dist = Math.hypot(dx, dy) || 1;
        const f = Math.min(1, dist / 160);
        d.style.setProperty("--ox", `${(dx / dist) * 7 * f}px`);
        d.style.setProperty("--oy", `${(dy / dist) * 5 * f}px`);
      }
    });
  }, { passive: true });

  return { criar, humor };
})();
