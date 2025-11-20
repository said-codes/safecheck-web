/*
  SafeCheck Web - Lógica del frontend
  -------------------------------------------------------------
  - Captura URL introducida por el usuario
  - Muestra estados: inicio, analizando, resultado
  - Llama al backend /api/check (Vercel serverless) para consultar Google Web Risk
  - Aplica reglas locales de sospecha
  - Combina resultados con prioridad a Web Risk (amenaza => peligroso)
  - Renderiza las tarjetas con puntaje y razones
*/

const stateStart = document.getElementById('state-start');
const stateLoading = document.getElementById('state-loading');
const stateResult = document.getElementById('state-result');
const inputUrl = document.getElementById('urlInput');
const startBtn = document.getElementById('startBtn');
const retryBtn = document.getElementById('retryBtn');
const loadingUrlEl = document.getElementById('loading-url');
const resultCard = document.getElementById('result-card');
const resultIcon = document.getElementById('result-icon');
const resultTitle = document.getElementById('result-title');
const scoreEl = document.getElementById('score');
const resultDetail = document.getElementById('result-detail');

function show(id) {
  [stateStart, stateLoading, stateResult].forEach(s => s.classList.remove('visible'));
  document.getElementById(id).classList.add('visible');
}

function analyzeLocal(url) {
  const reasons = [];
  let verdict = 'safe';
  let score = 8;
  try {
    const u = new URL(url);
    const host = u.hostname.toLowerCase();
    const full = url.toLowerCase();

    const blacklist = ['malicious-example.com','phishing.test','login-secure-verify.ru','bad-site.co','unsafe-domain.xyz'];
    if (blacklist.some(b => host.includes(b))) { verdict = 'danger'; score = 2; reasons.push('Coincide con listas negras conocidas.'); }

    if (verdict !== 'danger') {
      let suspicious = false;
      if (full.length > 80) { suspicious = true; reasons.push('La URL es inusualmente larga.'); }
      if (host.includes('xn--')) { suspicious = true; reasons.push('Dominio con punycode (posibles homógrafos).'); }
      const unusualChars = ['"', "'", '<', '>', '@', '|'];
      if (unusualChars.some(ch => full.includes(ch))) { suspicious = true; reasons.push('Contiene caracteres inusuales para una URL.'); }
      const hyphenCount = (host.match(/-/g) || []).length; if (hyphenCount >= 3) { suspicious = true; reasons.push('Dominio con demasiados guiones.'); }
      const labels = host.split('.'); if (labels.length >= 5) { suspicious = true; reasons.push('Demasiados subdominios anidados.'); }
      const queryParams = (u.search.match(/=/g) || []).length; if (queryParams >= 5) { suspicious = true; reasons.push('Exceso de parámetros en la consulta.'); }
      if (suspicious) { verdict = 'suspicious'; score = 5; }
    }
  } catch (_) {
    verdict = 'suspicious'; score = 5; reasons.push('No se pudo parsear la URL.');
  }
  return { verdict, score, reasons };
}

async function checkWithBackend(url) {
  const res = await fetch('/api/check', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url })
  });
  if (!res.ok) {
    const text = await res.text();
    return { status: 'suspicious', threatTypes: [], reasons: [ `Error HTTP ${res.status}: ${text}` ] };
  }
  return res.json();
}

function render({ verdict, score, reasons }) {
  resultCard.classList.remove('safe','suspicious','danger');
  resultIcon.classList.remove('safe','suspicious','danger');
  scoreEl.classList.remove('safe','suspicious','danger');

  if (verdict === 'danger') {
    resultCard.classList.add('danger'); resultIcon.classList.add('danger'); scoreEl.classList.add('danger');
    resultTitle.textContent = 'Sitio peligroso (phishing)';
  } else if (verdict === 'suspicious') {
    resultCard.classList.add('suspicious'); resultIcon.classList.add('suspicious'); scoreEl.classList.add('suspicious');
    resultTitle.textContent = 'Sitio sospechoso';
  } else {
    resultCard.classList.add('safe'); resultIcon.classList.add('safe'); scoreEl.classList.add('safe');
    resultTitle.textContent = 'Este sitio es seguro';
  }
  scoreEl.textContent = `${score}/10`;
  resultDetail.textContent = reasons.join(' ');
}

startBtn.addEventListener('click', async () => {
  const url = inputUrl.value.trim();
  if (!url) return;
  loadingUrlEl.textContent = url;
  show('state-loading');

  const [api, local] = await Promise.all([
    checkWithBackend(url),
    Promise.resolve(analyzeLocal(url))
  ]);

  let verdict = local.verdict;
  let score = local.score;
  const reasons = [...local.reasons];

  if (api.status === 'danger') {
    verdict = 'danger'; score = 2;
    if (Array.isArray(api.threatTypes) && api.threatTypes.length) {
      reasons.unshift(`Amenaza detectada por Google Web Risk: ${api.threatTypes.join(', ')}.`);
    } else {
      reasons.unshift('Amenaza detectada por Google Web Risk.');
    }
  } else if (api.status === 'suspicious') {
    if (Array.isArray(api.reasons) && api.reasons.length) reasons.push(...api.reasons);
  } else if (api.status === 'safe') {
    if (Array.isArray(api.reasons) && api.reasons.length && verdict !== 'danger') reasons.push(...api.reasons);
  }

  render({ verdict, score, reasons });
  show('state-result');
});

retryBtn.addEventListener('click', () => { inputUrl.value = ''; show('state-start'); });

show('state-start');