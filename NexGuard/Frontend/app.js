/* NexGuard frontend. Scanning and complaint capabilities depend on the configured backend. */
const ALLOWED_EXTENSIONS = new Set([
  'PDF', 'DOC', 'DOCX', 'XLS', 'XLSX', 'PPT', 'PPTX', 'TXT', 'CSV', 'RTF',
  'JPG', 'JPEG', 'PNG', 'GIF', 'WEBP', 'BMP', 'ZIP', '7Z', 'RAR', 'TAR', 'GZ',
  'APK', 'EXE', 'MSI', 'DLL', 'MP3', 'MP4', 'HTML', 'JS', 'PY', 'JSON', 'XML', 'ISO', 'JAR', 'BAT', 'CMD', 'SCR', 'VBS', 'PS1', 'DOCM', 'XLSM', 'PPTM'
]);
const routes = ['home', 'file', 'url', 'qr', 'apk', 'history', 'feedback', 'account', 'support'];
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { route: 'home', chosenFile: null, chosenApk: null, chosenQr: null, qrStream: null, history: [], toastTimer: null, runId: 0, user: null, accountMode: 'login', accountRevision: 0 };

function toast(message) {
  const el = $('#toast');
  el.textContent = message;
  el.classList.add('show');
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => el.classList.remove('show'), 3600);
}

function renderAccount() {
  const name = state.user?.name || state.user?.email || 'member';
  $('#accountNavButton').textContent = state.user ? `Hi, ${name}` : 'Login';
  $('#logoutButton').hidden = !state.user;
  $('#accountNavButton').setAttribute('aria-label', state.user ? `Account for ${name}` : 'Login or register');
  renderHistory();
}

function formatSize(bytes) {
  if (bytes < 1000) return `${bytes} B`;
  if (bytes < 1000 ** 2) return `${(bytes / 1000).toFixed(1)} KB`;
  return `${(bytes / (1000 ** 2)).toFixed(2)} MB`;
}

function getExtension(filename) {
  const dot = filename.lastIndexOf('.');
  return dot > 0 ? filename.slice(dot + 1).toUpperCase() : 'UNKNOWN';
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[ch]);
}

function readHashRoute() {
  const candidate = window.location.hash.replace(/^#\/?/, '').trim();
  return routes.includes(candidate) ? candidate : 'home';
}

const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const nextFrame = () => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
const pageEl = r => $(`.page[data-page="${r}"]`);
let shownPage = $('.page.active'), navToken = 0;

function navigate(route, push = true) {
  if (!routes.includes(route)) route = 'home';
  if (route === state.route) return Promise.resolve();
  if (push && window.location.hash !== `#${route}`) history.pushState({ route }, '', `#${route}`);
  return showRoute(route);
}

function updateNav(route) {
  $$('.nav-link').forEach(l => {
    const on = l.dataset.route === route;
    l.classList.toggle('active', on);
    on ? l.setAttribute('aria-current', 'page') : l.removeAttribute('aria-current');
  });
  $('#nav').classList.remove('open');
  const mb = $('#menuButton');
  mb.setAttribute('aria-expanded', 'false'); mb.setAttribute('aria-label', 'Open navigation'); mb.textContent = '☰';
}

// Transition = fade out old page, swap, fade in new page. Never two pages at once, and every
// step waits for the real animation to finish (no guessed timers). The newest click always wins.
async function showRoute(route, animate = true) {
  route = routes.includes(route) ? route : 'home';
  const next = pageEl(route), cur = shownPage;
  if (!next || (route === state.route && cur === next)) return;
  state.route = route;
  const token = ++navToken;
  document.body.classList.add('navigating');
  updateNav(route);
  const motion = animate && !reduceMotion();

  if (cur && cur !== next && motion && !cur.dataset.exiting) {
    cur.dataset.exiting = '1';
    try {
      await cur.animate([{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateY(-10px) scale(.985)' }],
        { duration: 170, easing: 'cubic-bezier(.4,0,1,1)', fill: 'forwards' }).finished;
    } catch { /* cancelled */ }
    if (token !== navToken) return;
  }
  $$('.page').forEach(p => {
    p.getAnimations().forEach(a => a.cancel());
    delete p.dataset.exiting;
    const on = p === next;
    p.hidden = !on; p.classList.toggle('active', on); p.setAttribute('aria-hidden', String(!on));
  });
  shownPage = next;
  window.scrollTo({ top: 0, behavior: 'instant' });
  $$('.reveal', next).forEach(el => { el.classList.remove('in-view', 'settled'); el.style.transitionDelay = ''; });
  if (route !== 'home') heroVisual.stop();
  if (route !== 'qr') stopQrCamera();
  if (route === 'feedback') loadFeedbackDashboard();
  await nextFrame();
  if (token !== navToken) return;
  if (motion) {
    next.animate([{ opacity: 0, transform: 'translateY(22px) scale(.985)' }, { opacity: 1, transform: 'none' }],
      { duration: 480, easing: 'cubic-bezier(.16,1,.3,1)' }).finished
      .then(() => { if (token === navToken) document.body.classList.remove('navigating'); }).catch(() => { });
  } else document.body.classList.remove('navigating');
  if (route === 'home') heroVisual.start();
  runReveal(next);
}

function syncRouteFromLocation() {
  const route = readHashRoute();
  if (route !== state.route) showRoute(route);
}

/* ---- Home hero: live canvas (network + shield + radar). Replaces the 4K video. ---- */
const heroVisual = (() => {
  const cv = $('#heroCanvas'), ctx = cv.getContext('2d');
  let w = 0, h = 0, cx = 0, cy = 0, u = 1, nodes = [], pulses = [], edges = [], raf = 0, running = false, t0 = 0, introAt = 0;
  let canvasPalette = { muted: '#9aa4ba', mutedRgb: '154, 164, 186' };
  function refreshCanvasPalette() {
    const css = getComputedStyle(document.body);
    canvasPalette = { muted: css.getPropertyValue('--muted').trim(), mutedRgb: css.getPropertyValue('--muted-rgb').trim() };
  }
  refreshCanvasPalette();
  new MutationObserver(refreshCanvasPalette).observe(document.body, { attributes: true, attributeFilter: ['class'] });
  const shield = new Path2D('M0-60 45-42V5C45 35 22 52 0 62-22 52-45 35-45 5V-42Z');
  const tick = new Path2D('M-22 4-6 22 26-16');
  const rnd = (a, b) => a + Math.random() * (b - a);
  function size() {
    const r = cv.parentElement.getBoundingClientRect();
    if (!r.width) return false;
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    w = r.width; h = r.height; cv.width = w * dpr; cv.height = h * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const mob = w < 760;
    u = mob ? Math.min(w * .3, 125) : Math.min(h * .6, w * .28, 330);
    cx = mob ? w * .5 : w * .72; cy = mob ? 150 : h * .5;
    nodes = Array.from({ length: mob ? 28 : 44 }, () => {
      const a = rnd(0, 6.283), d = Math.sqrt(Math.random());
      return { bx: cx + Math.cos(a) * d * (mob ? w * .56 : u * 1.75), by: cy + Math.sin(a) * d * (mob ? 138 : u * 1.2), p: rnd(0, 6.3), s: rnd(.12, .3), r: Math.random() < .08 };
    });
    pulses = Array.from({ length: mob ? 1 : 2 }, () => ({ e: null, p: Math.random() }));
    const v = $('.hero-visual');
    v.style.setProperty('--sx', cx + 'px'); v.style.setProperty('--sy', cy + 'px'); v.style.setProperty('--u', u + 'px');
    return true;
  }
  function draw(t) {
    ctx.clearRect(0, 0, w, h);
    const link = u * .78, pos = nodes.map(n => [n.bx + Math.sin(t * n.s + n.p) * 14, n.by + Math.cos(t * n.s * .8 + n.p) * 12]);
    edges = [];
    const buckets = [[], [], []];
    for (let i = 0; i < pos.length; i++) for (let k = i + 1; k < pos.length; k++) {
      const dx = pos[i][0] - pos[k][0], dy = pos[i][1] - pos[k][1], d = Math.hypot(dx, dy);
      if (d < link) { edges.push([i, k]); buckets[Math.min(2, Math.floor((1 - d / link) * 3))].push([i, k]); }
    }
    ctx.lineWidth = 1; ctx.strokeStyle = canvasPalette.muted;
    [.08, .14, .22].forEach((al, bi) => { ctx.globalAlpha = al; ctx.beginPath(); buckets[bi].forEach(([i, k]) => { ctx.moveTo(pos[i][0], pos[i][1]); ctx.lineTo(pos[k][0], pos[k][1]); }); ctx.stroke(); });
    ctx.fillStyle = canvasPalette.muted;
    nodes.forEach((n, i) => {
      ctx.globalAlpha = n.r ? 1 : .8; ctx.beginPath(); ctx.arc(pos[i][0], pos[i][1], n.r ? 3 : 2, 0, 6.283); ctx.fill();
      if (n.r) { ctx.globalAlpha = .35 + .25 * Math.sin(t * 2 + n.p); ctx.beginPath(); ctx.arc(pos[i][0], pos[i][1], 6 + 2 * Math.sin(t * 2 + n.p), 0, 6.283); ctx.stroke(); }
    });
    // data packets travelling along links
    ctx.fillStyle = canvasPalette.muted;
    pulses.forEach(q => {
      q.p += .012;
      if (!q.e || q.p >= 1) { q.e = edges[(Math.random() * edges.length) | 0]; q.p = 0; }
      if (!q.e) return;
      const a = pos[q.e[0]], b = pos[q.e[1]];
      ctx.globalAlpha = .9; ctx.beginPath(); ctx.arc(a[0] + (b[0] - a[0]) * q.p, a[1] + (b[1] - a[1]) * q.p, 2.2, 0, 6.283); ctx.fill();
    });
    // radar rings + sweep
    ctx.strokeStyle = canvasPalette.muted; ctx.lineWidth = 1;
    ctx.globalAlpha = .1;[.95, 1.3].forEach(m => { ctx.beginPath(); ctx.arc(cx, cy, u * m, 0, 6.283); ctx.stroke(); });
    ctx.save(); ctx.translate(cx, cy); ctx.rotate(t * .5); ctx.setLineDash([2, 12]); ctx.globalAlpha = .2; ctx.beginPath(); ctx.arc(0, 0, u * 1.45, 0, 6.283); ctx.stroke(); ctx.restore(); ctx.setLineDash([]);
    ctx.lineWidth = 2; ctx.globalAlpha = .55; ctx.beginPath(); ctx.arc(cx, cy, u * 1.1, t * .9, t * .9 + 1.1); ctx.stroke();
    ctx.globalAlpha = .22; ctx.beginPath(); ctx.arc(cx, cy, u * 1.1, t * .9 - .5, t * .9); ctx.stroke();
    // signal bars left of the shield
    ctx.lineWidth = 1.5;
    for (let k = 0; k < 10; k++) {
      const y = cy - u * .45 + k * u * .1, l = u * (.1 + .16 * Math.abs(Math.sin(t * 1.6 + k * .9)));
      ctx.globalAlpha = .45; ctx.beginPath(); ctx.moveTo(cx - u * .62 - l, y); ctx.lineTo(cx - u * .62, y); ctx.stroke();
    }
    // shield
    const s = u * .8 / 122, fy = Math.sin(t * 1.1) * 4, intro = Math.min(1, (performance.now() - introAt) / 1400);
    ctx.save(); ctx.translate(cx, cy + fy); ctx.scale(s, s); ctx.lineJoin = 'round'; ctx.lineCap = 'round';
    ctx.globalAlpha = 1; ctx.fillStyle = `rgba(${canvasPalette.mutedRgb},.07)`; ctx.fill(shield);
    ctx.save(); ctx.clip(shield); const sy = -66 + ((t % 3.2) / 3.2) * 136;
    const g = ctx.createLinearGradient(0, sy - 18, 0, sy + 18); g.addColorStop(0, `rgba(${canvasPalette.mutedRgb},0)`); g.addColorStop(.5, `rgba(${canvasPalette.mutedRgb},.16)`); g.addColorStop(1, `rgba(${canvasPalette.mutedRgb},0)`);
    ctx.fillStyle = g; ctx.fillRect(-50, sy - 18, 100, 36); ctx.restore();
    ctx.strokeStyle = canvasPalette.muted; ctx.lineWidth = 16 / s; ctx.globalAlpha = .04 + .025 * Math.sin(t * 2); ctx.stroke(shield);
    ctx.lineWidth = 6 / s; ctx.globalAlpha = .2; ctx.stroke(shield);
    ctx.lineWidth = 2.8 / s; ctx.globalAlpha = .8; ctx.strokeStyle = canvasPalette.muted; ctx.stroke(shield);
    ctx.lineWidth = 6 / s; ctx.globalAlpha = .75; ctx.setLineDash([90 * intro, 100]); ctx.strokeStyle = canvasPalette.muted; ctx.stroke(tick); ctx.setLineDash([]);
    ctx.restore(); ctx.globalAlpha = 1;
  }
  function frame(now) { if (!running) return; draw((now - t0) / 1000); raf = requestAnimationFrame(frame); }
  new ResizeObserver(() => { if (running && size()) { if (reduceMotion()) draw(2); } }).observe(cv.parentElement);
  return {
    start() {
      if (running || !size()) return;
      if (!introAt) introAt = performance.now();
      if (reduceMotion()) { introAt = 0; draw(2); return; }
      running = true; t0 = performance.now() - 2000; raf = requestAnimationFrame(frame);
    },
    stop() { running = false; cancelAnimationFrame(raf); }
  };
})();
document.addEventListener('visibilitychange', () => { if (document.hidden) heroVisual.stop(); else if (state.route === 'home') heroVisual.start(); });

window.addEventListener('hashchange', syncRouteFromLocation);
window.addEventListener('popstate', syncRouteFromLocation);

document.addEventListener('click', event => {
  const routeControl = event.target.closest('[data-route]');
  if (routeControl) {
    event.preventDefault();
    navigate(routeControl.dataset.route);
    return;
  }
  const button = event.target.closest('button');
  if (!button || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const rect = button.getBoundingClientRect();
  const size = Math.max(rect.width, rect.height) * 1.35;
  const ripple = document.createElement('span');
  ripple.className = 'ripple';
  ripple.style.width = `${size}px`;
  ripple.style.height = `${size}px`;
  ripple.style.left = `${event.clientX - rect.left - size / 2}px`;
  ripple.style.top = `${event.clientY - rect.top - size / 2}px`;
  button.appendChild(ripple);
  setTimeout(() => ripple.remove(), 650);
});

$('#menuButton').addEventListener('click', () => {
  const isOpen = $('#nav').classList.toggle('open');
  $('#menuButton').setAttribute('aria-expanded', String(isOpen));
  $('#menuButton').setAttribute('aria-label', isOpen ? 'Close navigation' : 'Open navigation');
  $('#menuButton').textContent = isOpen ? '×' : '☰';
});

$('#themeButton').addEventListener('click', () => {
  document.body.classList.toggle('theme-light');
  const light = document.body.classList.contains('theme-light');
  $('#themeButton').textContent = light ? '☾' : '☼';
  $('#themeButton').setAttribute('aria-label', light ? 'Switch to dark theme' : 'Switch to light theme');
  $('meta[name="theme-color"]').setAttribute('content', getComputedStyle(document.body).getPropertyValue('--bg').trim());
  try { sessionStorage.setItem('nexguard-theme', light ? 'light' : 'dark'); } catch { /* storage is optional */ }
  toast(light ? 'Light theme enabled' : 'Dark theme enabled');
});

try {
  if (sessionStorage.getItem('nexguard-theme') === 'light') {
    document.body.classList.add('theme-light');
    $('#themeButton').textContent = '☾';
    $('#themeButton').setAttribute('aria-label', 'Switch to dark theme');
    $('meta[name="theme-color"]').setAttribute('content', getComputedStyle(document.body).getPropertyValue('--bg').trim());
  }
} catch { /* storage may be unavailable in private browsing */ }

// Scroll reveal: only elements entering the viewport animate; the first group staggers.
let revealObserver;
function runReveal(page) {
  if (revealObserver) revealObserver.disconnect();
  const items = $$('.reveal', page);
  if (reduceMotion()) { items.forEach(el => el.classList.add('in-view')); return; }
  revealObserver = new IntersectionObserver(entries => {
    entries.filter(e => e.isIntersecting).forEach((e, i) => {
      e.target.style.transitionDelay = `${Math.min(i, 5) * 20}ms`;
      const t = e.target;
      t.addEventListener('transitionend', ev => { if (ev.propertyName === 'opacity') { t.style.transitionDelay = ''; t.classList.add('settled'); } }, { once: true });
      t.classList.add('in-view'); revealObserver.unobserve(t);
    });
  }, { threshold: 0.08, rootMargin: '0px 0px -30px 0px' });
  items.forEach(el => revealObserver.observe(el));
}

// File selection reads metadata only. It does not read file contents or upload the file.
function validateSelectedFile(file, expectedKind = 'general') {
  if (!file) return false;
  const maxMb = Number(capabilities.maxUploadMb) || 0;
  if (maxMb <= 0 || (expectedKind === 'apk' ? !capabilities.apkScan : !capabilities.fileScan)) {
    toast('Binary uploads are disabled in this hosted view. Run NexGuard locally for file and APK scanning.');
    return false;
  }
  const extension = getExtension(file.name);
  if (file.size > maxMb * 1024 * 1024) {
    toast(`This file is larger than the ${maxMb} MB limit (${formatSize(file.size)}).`);
    return false;
  }
  if (expectedKind === 'apk' && extension !== 'APK') {
    toast(`That file is .${extension.toLowerCase()}, not .apk. Choose the real .apk file (not .xapk, .apkm, .zip or .crdownload).`);
    return false;
  }
  if (expectedKind === 'general' && !ALLOWED_EXTENSIONS.has(extension)) {
    toast('This file extension is not in the prototype supported list.');
    return false;
  }
  return true;
}

function handleGeneralFile(file) {
  if (!file) return;
  if (!validateSelectedFile(file, 'general')) {
    state.chosenFile = null;
    $('#fileInput').value = '';
    $('#fileSummary').hidden = true;
    $('#fileResult').hidden = true;
    $('#fileExtension').textContent = 'Not selected';
    $('#fileSize').textContent = '—';
    return;
  }
  state.chosenFile = file;
  const extension = getExtension(file.name);
  $('#fileSummary').hidden = false;
  $('#selectedName').textContent = file.name;
  $('#selectedDetails').textContent = `${extension} file · ${formatSize(file.size)}`;
  $('#fileIcon').textContent = extension.slice(0, 5);
  $('#fileExtension').textContent = extension;
  $('#fileSize').textContent = formatSize(file.size);
  $('#fileResult').hidden = true;
  toast('File selected. It has not been uploaded or scanned.');
}

$('#fileInput').addEventListener('change', event => handleGeneralFile(event.target.files[0]));
$('#removeFile').addEventListener('click', () => {
  state.chosenFile = null;
  $('#fileInput').value = '';
  $('#fileSummary').hidden = true;
  $('#fileExtension').textContent = 'Not selected';
  $('#fileSize').textContent = '—';
  $('#fileResult').hidden = true;
  toast('Selected file removed.');
});

const fileDropZone = $('#fileDropZone');
['dragenter', 'dragover'].forEach(name => fileDropZone.addEventListener(name, event => {
  event.preventDefault(); fileDropZone.classList.add('dragover');
}));
['dragleave', 'drop'].forEach(name => fileDropZone.addEventListener(name, event => {
  event.preventDefault(); fileDropZone.classList.remove('dragover');
}));
fileDropZone.addEventListener('drop', event => handleGeneralFile(event.dataTransfer.files[0]));

$('#apkInput').addEventListener('change', event => {
  const file = event.target.files[0];
  if (!file) return;
  if (!validateSelectedFile(file, 'apk')) {
    $('#apkInput').value = '';
    state.chosenApk = null;
    $('#apkResult').hidden = true;
    return;
  }
  state.chosenApk = file;
  $('#apkSelectedName').textContent = file.name;
  $('#apkFileName').textContent = file.name;
  $('#apkSize').textContent = formatSize(file.size);
  $('#apkResult').hidden = true;
  toast('APK selected. It has not been uploaded, installed or executed.');
});
const apkDropZone = $('#apkDropZone');
['dragenter', 'dragover'].forEach(name => apkDropZone.addEventListener(name, event => {
  event.preventDefault(); apkDropZone.classList.add('dragover');
}));
['dragleave', 'drop'].forEach(name => apkDropZone.addEventListener(name, event => {
  event.preventDefault(); apkDropZone.classList.remove('dragover');
}));
apkDropZone.addEventListener('drop', event => {
  const file = event.dataTransfer.files[0];
  if (!file) return;
  if (!validateSelectedFile(file, 'apk')) { state.chosenApk = null; return; }
  state.chosenApk = file;
  $('#apkInput').value = '';
  $('#apkSelectedName').textContent = file.name;
  $('#apkFileName').textContent = file.name;
  $('#apkSize').textContent = formatSize(file.size);
  $('#apkResult').hidden = true;
  toast('APK selected. It will never be executed by this frontend.');
});

function riskClassForLevel(level) {
  const value = String(level || 'UNDETERMINED').toUpperCase();
  return ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(value) ? value.toLowerCase() : 'undetermined';
}
function addHistory(name, type, status = 'Basic checks only', riskLevel = 'UNDETERMINED') {
  state.history.unshift({
    name: String(name), type, status, riskLevel,
    time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  });
  renderHistory();
}
function renderHistory() {
  const rows = state.history;
  populateComplaintScanOptions();
  const bodies = [$('#historyTable'), $('#recentTable')];
  $('#historyCount').textContent = String(rows.length);
  bodies.forEach(body => {
    body.replaceChildren();
    if (!rows.length) {
      const tr = document.createElement('tr'); const td = document.createElement('td');
      td.colSpan = 4; td.className = 'empty-state';
      td.textContent = body.id === 'recentTable' ? 'No activity yet. Start with a file or URL.' : 'No submissions yet. Use a scanner to add a report.';
      tr.appendChild(td); body.appendChild(tr); return;
    }
    rows.slice(0, body.id === 'recentTable' ? 4 : 100).forEach(item => {
      const tr = document.createElement('tr');
      const name = document.createElement('td'); name.textContent = item.name;
      const type = document.createElement('td'); const typePill = document.createElement('span');
      typePill.className = 'type-pill'; typePill.textContent = item.type; type.appendChild(typePill);
      const status = document.createElement('td'); const statusPill = document.createElement('span');
      statusPill.className = `state-pill risk-${riskClassForLevel(item.riskLevel)}`; statusPill.textContent = item.status; status.appendChild(statusPill);
      const time = document.createElement('td');
      if (body.id === 'historyTable' && item.scanId) {
        const span = document.createElement('span'); span.textContent = `${item.time} `;
        const btn = document.createElement('button'); btn.type = 'button'; btn.className = 'text-link';
        btn.textContent = 'View';
        btn.addEventListener('click', () => openSavedScan(item.scanId));
        time.append(span, btn);
      } else {
        time.textContent = item.time;
      }
      tr.append(name, type, status, time); body.appendChild(tr);
    });
  });
  $('#guestHistoryNotice').hidden = Boolean(state.user);
  if ($('#historyDetailResult') && !state.user) $('#historyDetailResult').hidden = true;
  $('#historyStoredLabel').textContent = state.user ? 'Saved to your account' : 'This tab only';
  $('#historyFinePrint').textContent = state.user ? 'Your saved scan history is private to your account and retained up to 90 days. Click View to reopen a report.' : 'Guest history stays in memory while this page stays open.';
}

async function openSavedScan(scanId) {
  if (!state.user || !scanId) return;
  const el = $('#historyDetailResult');
  if (el) {
    el.hidden = false;
    el.dataset.tone = 'idle';
    el.innerHTML = '<div class="rp-busy"><div class="rp-spinner"></div><div><h2>Loading saved report…</h2><p>Fetching per-check coverage and findings.</p></div></div>';
  }
  try {
    const data = await apiRequest(`/api/scans/${encodeURIComponent(scanId)}`);
    renderResult('HISTORY', data);
  } catch (err) {
    if (el) el.hidden = true;
    toast(friendlyError(err));
  }
}
function setBusyUI(on) {
  state.busy = on; document.body.classList.toggle('scanning', on);
  ['#scanFileButton', '#checkUrlButton', '#analyzeApkButton', '#scanQrImageButton'].forEach(s => { const b = $(s); if (b) { if (!b.dataset.idleMarkup) b.dataset.idleMarkup = b.innerHTML; b.disabled = on; b.setAttribute('aria-busy', String(on)); if (on) b.textContent = 'Scanning…'; else b.innerHTML = b.dataset.idleMarkup; } });
}
/* ---- Backend connection & explicit capability flags. ---- */
const DEFAULT_API_BASE = 'http://127.0.0.1:8000';
function resolveSafeApiBase() {
  const param = new URLSearchParams(location.search).get('api');
  if (param) {
    try {
      const parsed = new URL(param, location.href);
      const isLoopback = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
      if (['http:', 'https:'].includes(parsed.protocol) && (isLoopback || parsed.origin === location.origin)) {
        return parsed.origin;
      }
    } catch { /* ignore invalid ?api= override */ }
  }
  if (typeof window.NEXGUARD_API === 'string') return window.NEXGUARD_API.trim().replace(/\/$/, '');
  return location.protocol === 'file:' ? DEFAULT_API_BASE : '';
}
const API_BASE = resolveSafeApiBase();
const capabilities = Object.assign(
  {
    mode: API_BASE ? 'local_backend' : 'static_demo',
    apiConfigured: Boolean(API_BASE),
    fileScan: Boolean(API_BASE),
    apkScan: Boolean(API_BASE),
    urlScan: Boolean(API_BASE),
    qrScan: Boolean(API_BASE),
    qrImageUpload: Boolean(API_BASE),
    accounts: Boolean(API_BASE),
    complaintsSubmit: Boolean(API_BASE),
    complaintsLocalDraft: true,
    support: Boolean(API_BASE),
    feedback: Boolean(API_BASE),
    maxUploadMb: API_BASE ? 700 : 0,
    persistence: API_BASE ? 'sqlite_local' : 'none',
  },
  window.NEXGUARD_CAPABILITIES || {}
);
if (!API_BASE) {
  Object.assign(capabilities, {
    mode: 'static_demo',
    apiConfigured: false,
    fileScan: false,
    apkScan: false,
    urlScan: false,
    qrScan: false,
    qrImageUpload: false,
    accounts: false,
    complaintsSubmit: false,
    complaintsLocalDraft: true,
    support: false,
    feedback: false,
    maxUploadMb: 0,
    persistence: 'none',
  });
}
function applyCapabilitiesUI() {
  const banner = $('#deploymentCapabilityBanner');
  const isStatic = !capabilities.apiConfigured || capabilities.mode === 'static_demo';
  const uploadsOff = !capabilities.fileScan || !capabilities.apkScan;
  const complaintsOff = !capabilities.complaintsSubmit;
  if (banner) {
    if (isStatic) {
      banner.hidden = false;
      banner.innerHTML = '<span class="note-mark">i</span><p><strong>Static Vercel demo:</strong> Binary file/APK uploads, live URL/QR scans, accounts, and saved complaint tracking are disabled here because no durable backend is attached. You can still prepare, copy, and download plain-text incident drafts locally or open <code>?preview</code> for sample scan reports. For full 700 MB local ClamAV/YARA/APK scanning, run NexGuard locally via <code>start_nexguard.bat</code>.</p>';
    } else if (uploadsOff || complaintsOff) {
      banner.hidden = false;
      const disabledParts = [
        uploadsOff ? 'file/APK binary uploads' : '',
        complaintsOff ? 'server-side complaint saving' : ''
      ].filter(Boolean).join(' and ');
      banner.innerHTML = `<span class="note-mark">i</span><p><strong>Hosted capability limits:</strong> ${escapeHTML(disabledParts)} disabled in this hosted deployment. Run NexGuard locally (<code>start_nexguard.bat</code>) for full 700 MB ClamAV/YARA/APK scanning.</p>`;
    } else {
      banner.hidden = true;
      banner.replaceChildren();
    }
  }
  const toggleBtn = (selector, enabled, disabledLabel) => {
    const btn = $(selector);
    if (!btn) return;
    if (!btn.dataset.enabledMarkup) btn.dataset.enabledMarkup = btn.innerHTML;
    btn.disabled = !enabled;
    if (!enabled) btn.textContent = disabledLabel;
    else if (!state.busy) btn.innerHTML = btn.dataset.enabledMarkup;
  };
  toggleBtn('#scanFileButton', capabilities.fileScan, 'Local desktop required for file scan');
  toggleBtn('#analyzeApkButton', capabilities.apkScan, 'Local desktop required for APK scan');
  toggleBtn('#checkUrlButton', capabilities.urlScan, 'Backend required for URL scan');
  toggleBtn('#scanQrImageButton', capabilities.qrScan && capabilities.qrImageUpload, 'Local/backend required for QR upload');
  if ($('#startQrCameraButton')) $('#startQrCameraButton').disabled = !capabilities.qrScan;
  if ($('#fileInput')) $('#fileInput').disabled = !capabilities.fileScan;
  if ($('#apkInput')) $('#apkInput').disabled = !capabilities.apkScan;
  if ($('#qrInput')) $('#qrInput').disabled = !(capabilities.qrScan && capabilities.qrImageUpload);
  if ($('#accountSubmitButton')) $('#accountSubmitButton').disabled = !capabilities.accounts;
  if ($('#forgotPasswordLink')) $('#forgotPasswordLink').hidden = !capabilities.accounts || state.accountMode === 'register';
  if ($('#supportSubmitButton')) $('#supportSubmitButton').disabled = !capabilities.support;
  if ($('#trackSubmitButton')) $('#trackSubmitButton').disabled = !capabilities.complaintsSubmit;
  const adminPanel = $('.complaint-admin-panel');
  if (adminPanel) adminPanel.hidden = !capabilities.complaintsSubmit;
  if (!capabilities.fileScan && $('#fileResult') && $('#fileResult').hidden) {
    renderResultError('FILE', 'File uploads are disabled in this hosted view (Vercel Functions limit request bodies to 4.5 MB, lack ClamAV, and have no durable disk).', {
      error_code: 'BINARY_UPLOADS_DISABLED',
      next_actions: [
        'Run NexGuard locally on your computer with start_nexguard.bat for up to 700 MB ClamAV, YARA, archive, and macro checks.',
        'Or open ?preview in the address bar to inspect sample report layouts.'
      ]
    });
  }
  if (!capabilities.apkScan && $('#apkResult') && $('#apkResult').hidden) {
    renderResultError('APK', 'APK uploads are disabled in this hosted view.', {
      error_code: 'BINARY_UPLOADS_DISABLED',
      next_actions: [
        'Run NexGuard locally on your computer with start_nexguard.bat for static Androguard, ClamAV, and YARA APK analysis.'
      ]
    });
  }
  if (!capabilities.complaintsSubmit) {
    setFormError('#trackError', 'Server-side complaint saving and tracking are disabled when no durable database is configured. Use the draft builder on the left to copy or download your report locally.');
  }
}
const statusText = s => ({ threat_detected: 'Threat detected', warnings_found: 'Warning signs found', no_detection: 'No detection', inconclusive: 'Could not confirm', scan_error: 'Scan failed', qr_non_url: 'QR decoded (non-URL)' }[s] || s);
const BACKEND_DOWN = API_BASE ? `Cannot reach the NexGuard backend at ${API_BASE}.` : 'No NexGuard backend API is configured for this static deployment.';
function backendDownError() {
  if (!API_BASE) {
    return Object.assign(new Error(BACKEND_DOWN), {
      network: true,
      error_code: 'BACKEND_UNCONFIGURED',
      next_actions: [
        'This static Vercel site disables uploads, live URL lookups, and server complaint storage unless a durable backend is configured.',
        'Run NexGuard locally with start_nexguard.bat and open http://127.0.0.1:8000 for full scanning.'
      ]
    });
  }
  return Object.assign(new Error(BACKEND_DOWN), {
    network: true,
    error_code: 'BACKEND_UNREACHABLE',
    next_actions: [
      `Expected API base URL: ${API_BASE}`,
      'Start the backend using start_nexguard.bat (or run "python main.py" inside NexGuard/Backend).',
      'Open http://127.0.0.1:8000 in your browser for the full backend-served workspace.'
    ]
  });
}
async function apiRequest(path, options = {}) {
  if (!API_BASE) {
    const err = backendDownError();
    toast(err.message);
    throw err;
  }
  let response;
  try { response = await fetch(`${API_BASE}${path}`, { ...options, credentials: 'include' }); }
  catch { const error = backendDownError(); toast(BACKEND_DOWN); throw error; }
  let data;
  try { data = await response.json(); } catch { throw Object.assign(new Error('The server sent an answer we could not read. Please try again later.'), { status: response.status }); }
  if (!response.ok) {
    const message = typeof data?.error === 'string' && !/[\\/]|Traceback|File ".*", line \d+/i.test(data.error) ? data.error : response.status === 429 ? 'Too many attempts. Please wait a minute and try again.' : response.status === 400 ? 'Please check the information and try again.' : 'The request could not be completed. Please try again.';
    throw Object.assign(new Error(message), {
      status: response.status,
      error_code: data?.error_code || null,
      diagnostics_id: data?.diagnostics_id || null,
      next_action: data?.next_action || null,
      next_actions: Array.isArray(data?.next_actions) ? data.next_actions : null,
      codes: Array.isArray(data?.codes) ? data.codes : null
    });
  }
  return data;
}
function friendlyError(err) {
  if (err.message === 'BAD_JSON') return 'The server sent an answer we could not read. Please try again later.';
  if (err.status === 413) return `This file is too large. The limit is ${Number(capabilities.maxUploadMb) || 700} MB.`;
  if (err.status === 429) return err.message || 'Too many requests. Please wait a moment and try again.';
  if (err.network) return BACKEND_DOWN;
  if (err.status >= 500) return 'The server had a problem. Please try again later.';
  if (err.status) return err.message;
  return 'We cannot reach the NexGuard server. Make sure it is running, then try again.';
}
function historyStatusForScan(s) {
  if (s.status === 'no_detection') {
    if (Array.isArray(s.indicators) && s.indicators.length > 0) return 'Warning signs found';
    if (s.partial_result) return 'Partial (no detection)';
  }
  return statusText(s.status);
}
async function loadServerHistory() {
  if (!state.user) { renderHistory(); return; }
  const d = await apiRequest('/api/scans?limit=100');
  state.history = (Array.isArray(d.scans) ? d.scans : []).map(s => ({ scanId: s.scan_id, name: s.target_name, type: s.target_type === 'URL' ? 'URL' : s.target_type === 'APK' ? 'APK' : getExtension(s.target_name), targetType: s.target_type, status: historyStatusForScan(s), rawStatus: s.status, riskLevel: s.risk_level || (s.status === 'threat_detected' ? 'HIGH' : 'UNDETERMINED'), sha256: s.sha256 || '', scannedAt: s.scanned_at || '', partialResult: Boolean(s.partial_result), coverage: s.coverage || null, indicators: Array.isArray(s.indicators) ? s.indicators : [], time: new Date(s.last_seen_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }));
  renderHistory();
}
async function serverCheck(o) {
  setBusyUI(true);
  const el = o.resultEl; el.hidden = false; el.dataset.tone = 'idle';
  el.innerHTML = '<div class="rp-busy"><div class="rp-spinner"></div><div><h2>Checking on the server…</h2><p>Please wait. Large files can take a little longer.</p></div></div>';
  try {
    let data;
    if (o.kind === 'URL') data = await apiRequest('/api/scan/url', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: o.url, allow_external_lookups: o.allowExternalLookups === true }) });
    else { const fd = new FormData(); fd.append('file', o.file, o.file.name); data = await apiRequest(`/api/scan/${o.kind === 'APK' ? 'apk' : 'file'}`, { method: 'POST', body: fd }); }
    renderResult(o.kind, data);
    if (state.user) { try { await loadServerHistory(); } catch (err) { if (!err.network) toast(friendlyError(err)); } }
    else addHistory(o.name, o.histType, historyStatusForScan(data), data.risk_level);
  } catch (err) { renderResultError(o.kind, friendlyError(err), err); }
  finally { setBusyUI(false); }
}
window.addEventListener('nexguard:retry', e => $({ FILE: '#scanFileButton', URL: '#checkUrlButton', APK: '#analyzeApkButton', QR: '#scanQrImageButton' }[e.detail.kind])?.click());

async function startCheck(o) {
  if (state.busy) return;
  return serverCheck(o);
}

$('#scanFileButton').addEventListener('click', () => {
  if (!capabilities.fileScan) { toast('File scanning requires the local NexGuard backend.'); return; }
  const file = state.chosenFile;
  if (!file) { toast('Choose a supported file first.'); return; }
  startCheck({ resultEl: $('#fileResult'), kind: 'FILE', file, name: file.name, size: file.size, histType: getExtension(file.name) });
});

$('#checkUrlButton').addEventListener('click', () => {
  if (!capabilities.urlScan) { toast('URL scanning requires a configured NexGuard backend.'); return; }
  const input = $('#urlInput'); let value = input.value.trim();
  if ((value.match(/:\/\//g) || []).length > 1 || /[\[\](){}]/.test(value)) {
    toast('That does not look like one complete website address. Paste only one link, for example https://example.com'); input.focus(); return;
  }
  if (value && !/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) { value = 'https://' + value; input.value = value; }   // allow example.com without https://
  if (!value) { toast('Enter a URL first.'); input.focus(); return; }
  let parsed;
  try { parsed = new URL(value); } catch { toast('Enter a complete URL, for example https://example.com'); input.focus(); return; }
  if (!['http:', 'https:'].includes(parsed.protocol)) { toast('Only HTTP and HTTPS URLs are accepted.'); return; }
  // Never fetch or visit the URL from the frontend.
  startCheck({ resultEl: $('#urlResult'), kind: 'URL', url: value, allowExternalLookups: $('#urlExternalLookupConsent').checked, name: parsed.hostname, size: 0, histType: 'URL' });
});

$('#analyzeApkButton').addEventListener('click', () => {
  if (!capabilities.apkScan) { toast('APK scanning requires the local NexGuard backend.'); return; }
  const file = state.chosenApk;
  if (!file) { toast('Choose an APK file first.'); return; }
  startCheck({ resultEl: $('#apkResult'), kind: 'APK', file, name: file.name, size: file.size, histType: 'APK' });
});

/* ---- Result page for REAL backend answers. Not shown until the backend calls NexGuard.showResult(). ---- */
const RESULT_EL = { FILE: '#fileResult', URL: '#urlResult', APK: '#apkResult', QR: '#qrResult', HISTORY: '#historyDetailResult' };
const ENGINE_STATUS_LABEL = {
  completed: 'No detection',
  warning_found: 'Detected / Warning',
  unavailable: 'Unavailable',
  timed_out: 'Timed out',
  failed: 'Failed / Inconclusive',
  not_run: 'Not run',
  ready: 'Ready'
};
const STEP_STATUS_LABEL = {
  completed: 'Completed',
  warning_found: 'Warning found',
  unavailable: 'Unavailable',
  timed_out: 'Timed out',
  failed: 'Failed / Inconclusive',
  not_run: 'Not run',
  ready: 'Ready'
};
const STEP_STATUS_CLASS = {
  completed: 'step-ok',
  warning_found: 'step-bad',
  unavailable: 'step-muted',
  timed_out: 'step-warn',
  failed: 'step-bad',
  not_run: 'step-muted',
  ready: 'step-ok'
};
const FEEDBACK_LABELS = {
  helpful_report: 'Helpful report',
  false_positive: 'False positive',
  false_negative: 'Missed threat (false negative)',
  unclear_explanation: 'Unclear explanation',
  other: 'Other'
};

function resultView(d) {
  const risk = String(d.risk_level || 'UNDETERMINED').toUpperCase(), high = risk === 'HIGH' || risk === 'CRITICAL', mid = risk === 'MEDIUM';
  const hasIndicators = Array.isArray(d.indicators) && d.indicators.length > 0;
  if (d.status === 'qr_non_url') return { risk: 'UNDETERMINED', tone: 'idle', label: `QR decoded: ${d.qr_info?.content_label || 'Non-URL content'}`, note: d.note || 'This QR code does not contain a website link, so it was not sent to the URL scanner.' };
  if (d.status === 'threat_detected') return { risk, tone: 'bad', label: 'Known threat found in our lists', note: 'Do not open or install this item.' };
  if (d.status === 'warnings_found') return { risk, tone: high ? 'bad' : 'warn', label: 'Warning signs found (signature scan incomplete)', note: d.note || 'Local checks flagged suspicious indicators, while ClamAV signature scanning did not complete. Do not treat this item as safe.' };
  if (d.status === 'no_detection') {
    if (hasIndicators) return { risk, tone: high ? 'bad' : 'warn', label: d.partial_result ? 'Warning signs found (partial checks — no threat list match)' : 'Warning signs found (no known malware/feed match)', note: d.note || 'Review the risk indicators below. Absence of a signature/blocklist match does not mean this item is safe.' };
    if (d.partial_result) return { risk, tone: high ? 'bad' : 'warn', label: 'Partial scan: no threat detected in completed checks', note: d.note || 'Some checks were unavailable or did not run. “No threat detected” does not mean this item is safe.' };
    return { risk, tone: high ? 'bad' : mid ? 'warn' : 'ok', label: 'Checks were completed and no threat was found', note: 'Completed checks did not match known threats. This does not guarantee the item is safe.' };
  }
  if (d.status === 'inconclusive') {
    if (hasIndicators && risk !== 'UNDETERMINED') return { risk, tone: high ? 'bad' : 'warn', label: 'Warning signs found (reputation check incomplete)', note: d.note || 'Local heuristics flagged warning signs, while threat feeds did not run. Do not trust this item.' };
    return { risk: 'UNDETERMINED', tone: 'idle', label: 'Could not confirm (Partial / Inconclusive)', note: d.note || 'We could NOT confirm this is safe. Treat it as untrusted.' };
  }
  return { risk, tone: 'idle', label: 'Scan failed', note: d.note || 'The scan did not finish. Please try again later.' };
}

const EXTERNAL_ENGINE_IDS = new Set(['safe_browsing', 'phishtank', 'domain_age']);
function engineScopeLabel(engine) {
  const scope = engine?.scope || (EXTERNAL_ENGINE_IDS.has(engine?.id) ? 'external' : 'local');
  return scope === 'external' ? 'External lookup (opt-in)' : 'Local check';
}
function renderCoverageHTML(coverage) {
  if (!coverage || !Array.isArray(coverage.engines) || !coverage.engines.length) return '';
  return `
    <div class="coverage-panel">
      <div class="coverage-head">
        <strong>Scan coverage</strong>
        <span class="coverage-badge ${coverage.partial ? 'is-partial' : 'is-full'}">${escapeHTML(coverage.summary || '')}</span>
      </div>
      <div class="engine-grid">
        ${coverage.engines.map(e => `
          <div class="engine-card ${STEP_STATUS_CLASS[e.status] || 'step-muted'}">
            <div class="engine-top"><strong>${escapeHTML(e.name)}</strong><span class="engine-pill">${escapeHTML(ENGINE_STATUS_LABEL[e.status] || STEP_STATUS_LABEL[e.status] || e.status)}</span></div>
            <div class="engine-scope">${escapeHTML(engineScopeLabel(e))}</div>
            <p>${escapeHTML(e.detail || '')}</p>
          </div>
        `).join('')}
      </div>
      <p class="coverage-note">Local checks never send your file or link to external services. External lookups run only when you opt in. Unavailable or Not run checks did not execute, and “No detection” is not proof of safety.</p>
    </div>`;
}

function renderPipelineStepsHTML(steps) {
  if (!Array.isArray(steps) || !steps.length) return '';
  return `
    <h3 class="rp-sub">Detection pipeline steps</h3>
    <div class="pipeline-steps">
      ${steps.map((s, idx) => `
        <div class="pipeline-step ${STEP_STATUS_CLASS[s.status] || 'step-muted'}">
          <div class="pipeline-step-head">
            <span class="pipeline-num">${String(idx + 1).padStart(2, '0')}</span>
            <strong>${escapeHTML(s.name)}</strong>
            <span class="engine-pill">${escapeHTML(STEP_STATUS_LABEL[s.status] || s.status)}</span>
          </div>
          <p>${escapeHTML(s.summary || '')}</p>
        </div>
      `).join('')}
    </div>`;
}

function renderWhyBreakdownHTML(why, fallbackInd) {
  const findings = Array.isArray(why?.findings) && why.findings.length ? why.findings : fallbackInd;
  if (!findings.length) return '<p class="muted-copy">No individual risk findings were reported.</p>';
  return `
    <div class="why-breakdown">
      ${findings.map(f => {
    const sev = f.severity === 'high' ? 'high' : f.severity === 'medium' ? 'medium' : 'low';
    const contrib = Number.isFinite(f.score_contribution) ? f.contribution_note || `+${f.score_contribution} points` : '';
    return `
          <article class="why-card severity-${sev}">
            <div class="why-top">
              <span class="severity-dot" aria-hidden="true"></span>
              <strong>${escapeHTML(f.title)}</strong>
              ${f.confidence ? `<span class="why-chip">Confidence: ${escapeHTML(f.confidence)}</span>` : ''}
              ${contrib ? `<span class="why-chip why-score">${escapeHTML(contrib)}</span>` : ''}
            </div>
            <p>${escapeHTML(f.evidence || '')}</p>
            ${f.source ? `<div class="why-meta">Source: <strong>${escapeHTML(f.source)}</strong></div>` : ''}
          </article>`;
  }).join('')}
    </div>`;
}

function renderQrPreviewHTML(qrInfo) {
  if (!qrInfo) return '';
  return `
    <div class="qr-preview-box">
      <div class="qr-preview-head">
        <strong>Extracted QR content</strong>
        <span class="type-pill">${escapeHTML(qrInfo.content_label || qrInfo.content_type || 'QR')}</span>
      </div>
      <div class="hash-value">
        <code>${escapeHTML(qrInfo.safe_display || qrInfo.decoded_content || '')}</code>
        <button class="btn btn-secondary btn-small" type="button" data-copy-qr>Copy</button>
      </div>
      <p class="fine-print">Displayed as plain text. NexGuard never visits or opens QR links automatically.</p>
    </div>`;
}

function renderResult(kind, d) {
  const el = $(RESULT_EL[kind] || RESULT_EL.FILE), v = resultView(d);
  const missingSource = d.status === 'inconclusive' ? (d.note || (kind === 'URL' ? 'Missing: threat list and Google Safe Browsing API key.' : 'Missing: ClamAV scan.')) : '';
  const score = Number.isFinite(d.risk_score) ? Math.max(0, Math.min(100, Math.round(d.risk_score))) : null;
  const ind = (d.indicators || []).map(i => ({ severity: String(i.severity || '').toLowerCase(), title: i.title || 'Finding', evidence: i.evidence || i.explanation || '', source: i.source || '' }));
  const riskClass = riskClassForLevel(v.risk);
  const nextActions = Array.isArray(d.next_actions) && d.next_actions.length
    ? d.next_actions
    : [{ ok: 'Open files only from sources you trust, and keep your antivirus on.', warn: 'Do not open it yet. Ask the sender, or scan with another trusted tool.', bad: 'Do not open, install or click it. Delete it, and tell the sender if you know them.', idle: 'Try again later. Until then, treat the item as untrusted.' }[v.tone]];
  const summary = `${v.label} - Risk ${v.risk}${score !== null ? ` (${score}/100)` : ''}\nItem: ${d.target_name || 'n/a'}\nSHA-256: ${d.sha256 || 'n/a'}\nScan ID: ${d.scan_id || 'n/a'}\nDiagnostics ID: ${d.diagnostics_id || 'n/a'}`;
  const isPartial = Boolean(d.partial_result || d.status === 'inconclusive' || d.status === 'scan_error');

  el.hidden = false; el.dataset.tone = v.tone;
  el.classList.remove('risk-low', 'risk-medium', 'risk-high', 'risk-critical', 'risk-undetermined');
  el.classList.add(`risk-${riskClass}`);
  el.innerHTML = `
    ${d.status === 'threat_detected' ? '<div class="threat-banner">Known threat found in our lists</div>' : ''}
    ${isPartial && d.status !== 'threat_detected' && d.status !== 'qr_non_url' ? `<div class="partial-banner"><strong>Partial scan result:</strong> ${escapeHTML(d.coverage?.summary || 'Not all checks completed')}. “No threat detected” does not mean “safe.”</div>` : ''}
    ${d.already_scanned ? `<div class="repeat-banner"><strong>Already checked before.</strong> This exact item was first checked on ${escapeHTML(new Date(d.scanned_at).toLocaleString())} and has been submitted ${Number(d.times_submitted) || 2} times. We are showing that result and did not scan it again. <span class="seen-chip">Seen before · ${Number(d.times_submitted) || 2} submissions</span></div>` : ''}
    ${renderQrPreviewHTML(d.qr_info)}
    <div class="rp-head">
      <div class="rp-ring" role="img" aria-label="Risk score ${score ?? 'not available'}"><svg viewBox="0 0 120 120"><circle class="rp-track" cx="60" cy="60" r="52"/><circle class="rp-value" cx="60" cy="60" r="52" style="--off:${(326.7 * (1 - (score ?? 0) / 100)).toFixed(1)}"/></svg><div><b>${score ?? '—'}</b><small>RISK</small></div></div>
      <div class="rp-label"><span class="rp-pill risk-${riskClass}${riskClass === 'critical' ? ' risk-pulse' : ''}">${escapeHTML(v.risk)}</span><h2>${escapeHTML(v.label)}</h2><p>${escapeHTML(v.note)}</p>${missingSource && !d.partial_result ? `<p class="missing-source">${escapeHTML(missingSource)}</p>` : ''}</div>
    </div>
    <div class="rp-meta"><div><span>Item</span><strong>${escapeHTML(d.target_name || '—')}</strong></div><div><span>Type</span><strong>${escapeHTML(d.target_type || kind)}</strong></div><div><span>Checked</span><strong>${escapeHTML(d.scanned_at ? new Date(d.scanned_at).toLocaleString() : '—')}</strong></div><div><span>Scan ID</span><strong>${escapeHTML(d.scan_id || '—')}</strong></div></div>
    ${d.sha256 ? `<div class="rp-hash"><span>SHA-256</span><div class="hash-value"><code>${escapeHTML(d.sha256)}</code><button class="btn btn-secondary btn-small" type="button" data-copy-hash>Copy</button></div></div>` : ''}
    ${d.apk_info ? `<div class="apk-metadata"><h3 class="rp-sub">APK package metadata</h3><div class="rp-meta"><div><span>App name</span><strong>${escapeHTML(d.apk_info.app_name || 'Unknown')}</strong></div><div><span>Package</span><strong>${escapeHTML(d.apk_info.package_name || 'Unknown')}</strong></div><div><span>Version</span><strong>${escapeHTML(d.apk_info.version_name || 'Unknown')} (${escapeHTML(d.apk_info.version_code || 'Unknown')})</strong></div><div><span>SDK / Permissions</span><strong>Min ${escapeHTML(d.apk_info.min_sdk || '?')} · Target ${escapeHTML(d.apk_info.target_sdk || '?')} · ${Number(d.apk_info.requested_permissions) || 0} perms</strong></div><div><span>Exported components</span><strong>${d.apk_info.manifest_parsed === false ? 'Manifest unreadable' : `${Number(d.apk_info.exported_total) || 0} total (${Number(d.apk_info.exported_activities) || 0} act · ${Number(d.apk_info.exported_services) || 0} svc · ${Number(d.apk_info.exported_receivers) || 0} rcv · ${Number(d.apk_info.exported_providers) || 0} prv)`}</strong></div><div><span>Build flags</span><strong>${d.apk_info.manifest_parsed === false ? 'Manifest unreadable' : (d.apk_info.debuggable ? 'Debuggable (android:debuggable=true)' : 'Debuggable flag off')}</strong></div></div>${d.apk_info.cert_sha256 ? `<div class="rp-hash" style="margin-top:8px"><span>Cert SHA-256</span><div class="hash-value"><code>${escapeHTML(d.apk_info.cert_sha256)}</code></div></div>` : ''}<p class="fine-print">Package metadata, exported components, permissions, and certificate fingerprints are static signals self-reported by the APK. They do not prove maliciousness or publisher authenticity.</p></div>` : ''}
    ${renderCoverageHTML(d.coverage)}
    ${renderPipelineStepsHTML(d.pipeline_steps)}
    <h3 class="rp-sub">Why this result?</h3>
    ${renderWhyBreakdownHTML(d.why_breakdown, ind)}
    <div class="rp-next"><strong>What to do next</strong><ul class="next-action-list">${nextActions.map(a => `<li>${escapeHTML(a)}</li>`).join('')}</ul></div>
    <details class="rp-diagnostics">
      <summary>Developer diagnostics</summary>
      <div class="diag-grid">
        <div><span>Diagnostics ID</span><code>${escapeHTML(d.diagnostics_id || '—')}</code></div>
        <div><span>Reason code</span><code>${escapeHTML(d.inconclusive_reason || 'NONE')}</code></div>
        <div><span>Scan ID</span><code>${escapeHTML(d.scan_id || '—')}</code></div>
      </div>
    </details>
    <div class="inline-feedback">
      <div class="inline-feedback-head"><strong>Was this report helpful?</strong><span>Feedback does not alter verdicts automatically.</span></div>
      <div class="inline-feedback-controls">
        <select class="text-input" data-fb-category aria-label="Feedback category">
          <option value="helpful_report">Helpful report</option>
          <option value="false_positive">False positive (flagged safe item)</option>
          <option value="false_negative">Missed threat (false negative)</option>
          <option value="unclear_explanation">Unclear explanation</option>
          <option value="other">Other</option>
        </select>
        <input class="text-input" type="text" data-fb-comment maxlength="300" placeholder="Optional note…">
        <button class="btn btn-secondary btn-small" type="button" data-fb-submit>Send feedback</button>
      </div>
    </div>
    <div class="rp-actions"><button class="btn btn-secondary btn-small" type="button" data-copy>Copy report</button><button class="btn btn-secondary btn-small" type="button" data-prepare-report>Prepare scam report</button></div>
    <p class="fine-print">No scan can prove that something is 100% safe. Results show only what our checks could find.</p>`;
  $('[data-copy]', el).addEventListener('click', () => copyText(summary, 'Report copied.'));
  $('[data-prepare-report]', el)?.addEventListener('click', () => prepareComplaintFromScan(kind, d));
  $('[data-copy-hash]', el)?.addEventListener('click', () => copyText(d.sha256, 'Hash copied'));
  $('[data-copy-qr]', el)?.addEventListener('click', () => copyText(d.qr_info?.safe_display || d.qr_info?.decoded_content || '', 'QR content copied'));
  $('[data-fb-submit]', el)?.addEventListener('click', async btnEv => {
    const btn = btnEv.currentTarget;
    const category = $('[data-fb-category]', el).value;
    const comment = $('[data-fb-comment]', el).value.trim();
    btn.disabled = true; btn.textContent = 'Sending…';
    try {
      await apiRequest('/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: d.scan_id || null, target_type: d.target_type || kind, category, comment })
      });
      toast('Feedback recorded for quality review.');
      $('[data-fb-comment]', el).value = '';
      btn.textContent = 'Sent ✓';
    } catch (err) {
      toast(friendlyError(err));
      btn.disabled = false; btn.textContent = 'Send feedback';
    }
  });
  el.scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'nearest' });
}
async function copyText(value, successMessage) {
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(value);
    else { const box = document.createElement('textarea'); box.value = value; box.style.position = 'fixed'; box.style.opacity = '0'; document.body.appendChild(box); box.select(); if (!document.execCommand('copy')) throw new Error(); box.remove(); }
    toast(successMessage);
  } catch { toast('Could not copy.'); }
}
function renderResultError(kind, message, errObj = null) {
  const el = $(RESULT_EL[kind] || RESULT_EL.FILE);
  const actions = errObj?.next_actions?.length ? errObj.next_actions : (errObj?.next_action ? [errObj.next_action] : []);
  const codes = Array.isArray(errObj?.codes) && errObj.codes.length ? errObj.codes : null;
  el.classList.remove('risk-low', 'risk-medium', 'risk-high', 'risk-critical', 'risk-undetermined');
  el.classList.add('risk-undetermined');
  el.hidden = false; el.dataset.tone = 'idle';
  el.innerHTML = `<div class="rp-error"><div class="rp-icon">!</div><div>
    <h2>Something went wrong</h2>
    <p>${escapeHTML(message || 'We could not complete the scan. Please try again later.')}</p>
    ${actions.length ? `<ul class="next-action-list">${actions.map(a => `<li>${escapeHTML(a)}</li>`).join('')}</ul>` : ''}
    ${codes ? `<p class="fine-print">Detected ${codes.length} QR codes. Crop to a single code before scanning.</p>` : ''}
    ${(errObj?.error_code || errObj?.diagnostics_id) ? `<details class="rp-diagnostics"><summary>Developer diagnostics</summary><div class="diag-grid"><div><span>Error code</span><code>${escapeHTML(errObj.error_code || 'UNKNOWN')}</code></div><div><span>Diagnostics ID</span><code>${escapeHTML(errObj.diagnostics_id || '—')}</code></div></div></details>` : ''}
    <button class="btn btn-secondary btn-small" type="button" data-retry>Try again</button>
  </div></div>`;
  $('[data-retry]', el).addEventListener('click', () => window.dispatchEvent(new CustomEvent('nexguard:retry', { detail: { kind } })));
}
window.NexGuard = { showResult: renderResult, showError: renderResultError };

/* Design preview: open the site with ?preview in the address to see sample results. Sample data, not a real scan. */
if (new URLSearchParams(location.search).has('preview')) {
  const base = { target_name: 'sample_report.pdf', target_type: 'FILE', scan_id: 'DEMO-0001', diagnostics_id: 'NGD-PREVIEW', scanned_at: new Date().toISOString(), sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08' };
  const sampleCov = (clamStatus, yaraStatus = 'completed') => ({
    completed: [clamStatus, yaraStatus, 'completed'].filter(s => s === 'completed' || s === 'warning_found').length,
    total: 3,
    partial: clamStatus !== 'completed' && clamStatus !== 'warning_found',
    summary: `${[clamStatus, yaraStatus, 'completed'].filter(s => s === 'completed' || s === 'warning_found').length} of 3 checks completed`,
    engines: [
      { id: 'file_structure', name: 'File Structure, Archive & Macro Checks', status: 'completed', detail: 'Sample structure check.' },
      { id: 'clamav', name: 'ClamAV Signatures', status: clamStatus, detail: 'Sample ClamAV status.' },
      { id: 'yara', name: 'YARA Pattern Rules', status: yaraStatus, detail: 'Sample YARA status.' }
    ]
  });
  const SAMPLES = {
    'No threats': { ...base, status: 'no_detection', risk_level: 'LOW', risk_score: 10, indicators: [], coverage: sampleCov('completed') },
    'Suspicious': { ...base, status: 'warnings_found', partial_result: true, risk_level: 'MEDIUM', risk_score: 55, coverage: sampleCov('unavailable', 'warning_found'), indicators: [{ severity: 'medium', title: 'File contains macros', evidence: 'Hidden commands may run if you enable content.' }, { severity: 'medium', title: 'Suspicious text pattern', evidence: 'Rule matched: Suspicious_PowerShell_Words' }] },
    'Threat': { ...base, status: 'threat_detected', risk_level: 'CRITICAL', risk_score: 90, coverage: sampleCov('warning_found', 'warning_found'), indicators: [{ severity: 'high', title: 'ClamAV found a known threat', evidence: 'Example signature match (sample data)' }, { severity: 'high', title: 'File type does not match its name', evidence: 'Name says .pdf, contents look like EXE' }] },
    'Could not scan': { ...base, status: 'inconclusive', partial_result: true, inconclusive_reason: 'ENGINE_UNAVAILABLE', risk_level: 'UNDETERMINED', risk_score: null, coverage: sampleCov('unavailable'), indicators: [] },
    'Error': null
  };
  const bar = document.createElement('div'); bar.className = 'preview-bar';
  bar.innerHTML = '<span>DESIGN PREVIEW · sample data, not a real scan</span>' + Object.keys(SAMPLES).map(k => `<button type="button">${k}</button>`).join('');
  document.body.appendChild(bar);
  bar.addEventListener('click', e => {
    const k = e.target.closest('button')?.textContent; if (!k) return;
    const kind = { url: 'URL', apk: 'APK' }[state.route] || 'FILE';
    if (!['file', 'url', 'apk'].includes(state.route)) navigate('file');
    setTimeout(() => SAMPLES[k] ? renderResult(kind, { ...SAMPLES[k], target_type: kind }) : renderResultError(kind), 450);
  });
}

function setAccountMode(mode) {
  state.accountMode = mode;
  const registering = mode === 'register';
  $('#loginTab').classList.toggle('active', !registering);
  $('#registerTab').classList.toggle('active', registering);
  $('#loginTab').setAttribute('aria-selected', String(!registering));
  $('#registerTab').setAttribute('aria-selected', String(registering));
  $('#confirmPasswordWrap').hidden = !registering;
  $('#forgotPasswordLink').hidden = registering;
  $('#passwordResetFlow').hidden = true;
  $('#accountForm').hidden = false;
  $('#accountConfirmPassword').required = registering;
  $('#accountPassword').autocomplete = registering ? 'new-password' : 'current-password';
  $('#accountSubmitButton').innerHTML = `${registering ? 'Create account' : 'Login'} <span>→</span>`;
  $('#accountError').hidden = true;
}
function setFormError(id, message) {
  const el = $(id); el.textContent = message || ''; el.hidden = !message;
  el.classList.toggle('form-success', Boolean(message && message.startsWith('Account created.')));
}
function validEmail(value) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value); }
function togglePasswordVisibility(inputId, buttonId) {
  const input = $(`#${inputId}`), button = $(`#${buttonId}`);
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  button.classList.toggle('is-visible', show);
  button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  button.title = show ? 'Hide password' : 'Show password';
}
$('#passwordToggle').addEventListener('click', () => togglePasswordVisibility('accountPassword', 'passwordToggle'));
$('#confirmPasswordToggle').addEventListener('click', () => togglePasswordVisibility('accountConfirmPassword', 'confirmPasswordToggle'));
$('#resetNewPasswordToggle').addEventListener('click', () => togglePasswordVisibility('resetNewPassword', 'resetNewPasswordToggle'));
$('#resetConfirmPasswordToggle').addEventListener('click', () => togglePasswordVisibility('resetConfirmPassword', 'resetConfirmPasswordToggle'));
$('#loginTab').addEventListener('click', () => setAccountMode('login'));
$('#registerTab').addEventListener('click', () => setAccountMode('register'));

function showPasswordResetStep(step) {
  $$('[data-reset-step]').forEach(form => { form.hidden = Number(form.dataset.resetStep) !== step; });
  $('#resetEmailLabel').textContent = $('#resetEmail').value.trim();
  $('#resetPasswordEmailLabel').textContent = $('#resetEmail').value.trim();
}
$('#forgotPasswordLink').addEventListener('click', () => {
  $('#resetEmail').value = $('#accountEmail').value.trim();
  $('#accountForm').hidden = true;
  $('#passwordResetFlow').hidden = false;
  $('#resetRequestNotice').hidden = true;
  showPasswordResetStep(1);
  $('#resetEmail').focus();
});
$('#resetOtp').addEventListener('input', event => { event.currentTarget.value = event.currentTarget.value.replace(/\D/g, '').slice(0, 6); });
$('#resetRequestForm').addEventListener('submit', async event => {
  event.preventDefault();
  const email = $('#resetEmail').value.trim(), button = $('#resetRequestButton');
  setFormError('#resetRequestError', '');
  if (!validEmail(email)) { setFormError('#resetRequestError', 'Enter a valid email address.'); return; }
  button.disabled = true; button.textContent = 'Sending…';
  try {
    const data = await apiRequest('/api/forgot-password', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email }) });
    $('#resetRequestNotice').textContent = data.message || 'If that email exists, a code has been sent.';
    $('#resetRequestNotice').hidden = false;
    $('#resetOtp').value = data.dev_otp || '';
    showPasswordResetStep(2);
    $('#resetOtp').focus();
  } catch (err) { setFormError('#resetRequestError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Send code'; }
});
$('#resetVerifyForm').addEventListener('submit', async event => {
  event.preventDefault();
  const email = $('#resetEmail').value.trim(), otp = $('#resetOtp').value.trim(), button = $('#resetVerifyButton');
  setFormError('#resetVerifyError', '');
  if (!/^\d{6}$/.test(otp)) { setFormError('#resetVerifyError', 'Enter the 6-digit code.'); return; }
  button.disabled = true; button.textContent = 'Verifying…';
  try {
    await apiRequest('/api/verify-reset-code', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, otp }) });
    showPasswordResetStep(3);
    $('#resetNewPassword').focus();
  } catch (err) { setFormError('#resetVerifyError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Verify code'; }
});
$('#resetPasswordForm').addEventListener('submit', async event => {
  event.preventDefault();
  const email = $('#resetEmail').value.trim(), otp = $('#resetOtp').value.trim();
  const password = $('#resetNewPassword').value, confirm = $('#resetConfirmPassword').value, button = $('#resetSubmitButton');
  setFormError('#resetPasswordError', '');
  if (password.length < 8) { setFormError('#resetPasswordError', 'Password must be at least 8 characters.'); return; }
  if (password !== confirm) { setFormError('#resetPasswordError', 'Passwords do not match.'); return; }
  button.disabled = true; button.textContent = 'Updating…';
  try {
    await apiRequest('/api/reset-password', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, otp, new_password: password }) });
    $('#passwordResetFlow').hidden = true;
    $('#accountForm').hidden = false;
    setAccountMode('login');
    $('#accountEmail').value = email;
    $('#accountPassword').value = '';
    $('#accountConfirmPassword').value = '';
    $('#resetOtp').value = '';
    $('#resetNewPassword').value = '';
    $('#resetConfirmPassword').value = '';
    toast('Password updated, please log in');
  } catch (err) { setFormError('#resetPasswordError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Reset password'; }
});
$('#accountForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (!capabilities.accounts) {
    setFormError('#accountError', 'Accounts are disabled in this static demo without a persistent backend.');
    return;
  }
  const email = $('#accountEmail').value.trim(), password = $('#accountPassword').value;
  const registering = state.accountMode === 'register', button = $('#accountSubmitButton');
  setFormError('#accountError', '');
  if (!validEmail(email)) { setFormError('#accountError', 'Enter a valid email address.'); return; }
  if (password.length < 8) { setFormError('#accountError', 'Password must be at least 8 characters.'); return; }
  if (registering && $('#accountConfirmPassword').value !== password) { setFormError('#accountError', 'Passwords do not match.'); return; }
  button.disabled = true;
  button.textContent = registering ? 'Creating account…' : 'Logging in…';
  try {
    if (registering) {
      await apiRequest('/api/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) });
      setAccountMode('login'); $('#accountPassword').value = ''; $('#accountConfirmPassword').value = '';
      setFormError('#accountError', 'Account created. Please log in.');
      toast('Account created. Please log in.');
    } else {
      const d = await apiRequest('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) });
      const user = d.user || d;
      state.accountRevision++;
      state.user = { email: user.email || email, name: user.name || user.email || email };
      renderAccount();
      try { await loadServerHistory(); } catch { /* login remains successful if history refresh is unavailable */ }
      toast('You are logged in.');
      navigate('history');
    }
  } catch (err) {
    const message = friendlyError(err); setFormError('#accountError', message); if (!err.network) toast(message);
  } finally { button.disabled = false; button.innerHTML = `${state.accountMode === 'register' ? 'Create account' : 'Login'} <span>→</span>`; }
});

async function restoreAccount() {
  applyCapabilitiesUI();
  if (!capabilities.apiConfigured) {
    state.user = null;
    renderAccount();
    return;
  }
  const revision = state.accountRevision;
  try {
    const health = await apiRequest('/api/health');
    if (health?.capabilities && typeof health.capabilities === 'object') {
      Object.assign(capabilities, health.capabilities);
      applyCapabilitiesUI();
    }
  } catch { /* keep initial capability flags if health check fails */ }
  if (!capabilities.accounts) {
    state.user = null;
    renderAccount();
    return;
  }
  let d;
  try {
    d = await apiRequest('/api/me');
  } catch (err) {
    if (revision !== state.accountRevision) return;
    state.user = null; renderAccount(); if (!err.network) toast(friendlyError(err));
    return; // failed account restoration leaves guest scanning available
  }
  if (revision !== state.accountRevision) return;
  const user = d.user || (d.email ? d : null);
  state.user = user ? { email: user.email, name: user.name || user.email } : null;
  renderAccount();
  if (state.user) {
    try { await loadServerHistory(); } catch (err) { if (!err.network) toast(friendlyError(err)); }
  }
}
$('#logoutButton').addEventListener('click', async () => {
  const button = $('#logoutButton'); button.disabled = true;
  try {
    await apiRequest('/api/logout', { method: 'POST' });
    state.accountRevision++;
    state.user = null; state.history.length = 0; renderAccount();
    toast('You are logged out.'); navigate('account');
  } catch (err) { toast(friendlyError(err)); }
  finally { button.disabled = false; }
});

$('#clearHistoryButton').addEventListener('click', async () => {
  if (!state.user) { state.history.length = 0; renderHistory(); toast('Guest history cleared.'); return; }
  if (!window.confirm('Delete all scan history saved to your account?')) return;
  const button = $('#clearHistoryButton'); button.disabled = true;
  try {
    await apiRequest('/api/scans', { method: 'DELETE' });
    if ($('#historyDetailResult')) { $('#historyDetailResult').hidden = true; $('#historyDetailResult').replaceChildren(); }
    await loadServerHistory(); toast('Your saved scan history was cleared.');
  } catch (err) { toast(friendlyError(err)); }
  finally { button.disabled = false; }
});

$('#supportForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (!capabilities.support) {
    setFormError('#supportError', 'Support message submission is disabled in static demo mode.');
    return;
  }
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const button = $('#supportSubmitButton'); button.disabled = true; button.textContent = 'Sending…';
  setFormError('#supportError', '');
  const payload = Object.fromEntries(new FormData(form).entries());
  try {
    await apiRequest('/api/support', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    form.reset(); toast('Message sent to the NexGuard team');
  } catch (err) { const message = friendlyError(err); setFormError('#supportError', message); if (!err.network) toast(message); }
  finally { button.disabled = false; button.innerHTML = 'Send support request <span>→</span>'; }
});

const COMPLAINT_STATUS_LABELS = {
  received: 'Received', under_review: 'Under review', needs_information: 'Needs information',
  draft_prepared: 'Draft prepared', closed: 'Closed'
};
const COMPLAINT_CATEGORY_GUIDANCE = {
  fake_website: {
    label: 'Fake or suspicious website / phishing link',
    hint: 'Include the full suspicious URL or domain and how it reached you (without opening or entering credentials).',
    identifierLabel: 'Suspected website URL or domain',
    identifierPlaceholder: 'e.g. https://example-verify-login.invalid/path',
    descriptionPlaceholder: 'Describe where you received the link, what the site claimed, and what it asked for. Never enter passwords, PINs, OTPs, CVVs, or full card numbers.',
    lossLabel: 'Money or payment requested / lost (optional)',
    lossPlaceholder: 'Amount and currency if any, e.g. INR 2,500',
    evidencePlaceholder: 'List locally saved webpage screenshots, SMS/email headers, or NexGuard scan IDs. Do not upload files or card/OTP details.',
    checklist: [
      'Exact suspicious URL, SMS/email text containing the link, and timestamp (without clicking or entering credentials).',
      'Screenshots of the webpage, sender address, or fake login prompt saved locally on your device.',
      'NexGuard scan ID and engine findings if you scanned the link or QR code.',
      'Bank or card block confirmation reference if you interacted with the page (never passwords, PINs, or OTPs).'
    ],
    channels: [
      { name: 'National Cybercrime Reporting Portal (India)', url: 'https://cybercrime.gov.in/', note: "Select 'Report Cyber Crime' -> Financial/Phishing; verify OTP/identity directly on cybercrime.gov.in." },
      { name: 'National Cyber Helpline 1930 / Bank Fraud Desk', url: '', note: 'If money left an account or card, call your bank and helpline 1930 promptly; outside India use your national CERT or local police portal.' }
    ]
  },
  fake_app: {
    label: 'Fake or harmful app / APK',
    hint: 'Note the app name, package ID, download source, and any SHA-256 hash from NexGuard. Keep APK files on your device.',
    identifierLabel: 'Suspected app name, package name, or download link',
    identifierPlaceholder: 'e.g. SupportHelper.apk (com.fake.support) or app store link',
    descriptionPlaceholder: 'Describe who sent the app, how it was installed or offered, and what permissions or actions it requested. Never enter PINs, passwords, or OTPs.',
    lossLabel: 'Money or payment requested / lost (optional)',
    lossPlaceholder: 'Amount and currency if any, e.g. INR 5,000',
    evidencePlaceholder: 'List locally saved screenshots, package name, APK SHA-256 hash, or uninstall steps taken.',
    checklist: [
      'Where and how the app or .apk file was shared (chat link, fake store page, SMS, or ad).',
      'App name, Android package name, SHA-256 hash, or certificate fingerprint if scanned with NexGuard.',
      'Screenshots of permission prompts, fake branding, or messages urging installation.',
      'Record of uninstall or device isolation steps taken (keep files on your device until requested by the official authority).'
    ],
    channels: [
      { name: 'National Cybercrime Reporting Portal (India)', url: 'https://cybercrime.gov.in/', note: 'Attach saved screenshots and the APK hash directly on the official portal.' },
      { name: 'App Store Abuse Report & Helpline 1930', url: '', note: 'If payment or banking access was compromised, notify your bank immediately and report via 1930 or your local cyber authority.' }
    ]
  },
  call_or_message: {
    label: 'Fraudulent call, SMS, messaging account, or social profile',
    hint: 'Provide the caller number, SMS sender ID, messaging @handle, or social profile link and approximate date/time.',
    identifierLabel: 'Caller number, SMS sender ID, messaging handle, or profile link',
    identifierPlaceholder: 'e.g. +91-98XXXXXXXX, VM-SAMPLE, @support_desk, or profile URL',
    descriptionPlaceholder: 'Describe what the caller/sender claimed (e.g., KYC block, prize, remote access app) and approximate time. Never enter passwords, PINs, OTPs, or card numbers.',
    lossLabel: 'Money or payment requested / lost (optional)',
    lossPlaceholder: 'Amount demanded or lost, e.g. INR 1,500',
    evidencePlaceholder: 'List call-log timestamps, SMS sender details, or chat screenshots kept locally on your device.',
    checklist: [
      'Caller phone number(s), SMS sender ID/text, messaging handle, or social profile link.',
      'Exact date, time, and summary of requests made (e.g., KYC update, remote-access app, or urgent transfer).',
      'Call-log and chat screenshots saved locally (crop or redact unrelated personal details).',
      'Any fake links or QR codes sent inside the message.'
    ],
    channels: [
      { name: 'National Cybercrime Reporting Portal (India)', url: 'https://cybercrime.gov.in/', note: 'Report under Suspect / Unsolicited Communication or Social Media Fraud after logging in directly on the portal.' },
      { name: 'Chakshu / Sanchar Saathi (Suspected Fraud Comms) & Platform Report', url: 'https://sancharsaathi.gov.in/', note: 'Report suspected fraud calls/SMS to telecom portals (such as Chakshu in India) or in-app abuse reporting; call 1930 if funds were lost.' }
    ]
  },
  payment_fraud: {
    label: 'Payment request or transaction fraud (UPI, card, bank)',
    hint: 'Include the recipient UPI ID, merchant name, or masked reference — NEVER enter PINs, OTPs, CVVs, or full card numbers.',
    identifierLabel: 'Recipient UPI ID, merchant name, phone, or masked account',
    identifierPlaceholder: 'e.g. scammer@upi, merchant name, or masked ref XXXX1234',
    descriptionPlaceholder: 'Describe the payment request, QR code, or unauthorized debit timeline and bank dispute status. Never enter ATM/UPI PINs, OTPs, CVVs, or full card numbers.',
    lossLabel: 'Amount requested or debited (with currency)',
    lossPlaceholder: 'e.g. INR 12,000 via UPI / card',
    evidencePlaceholder: 'List UTR / transaction reference IDs, bank dispute ticket numbers, and local receipt screenshots (no PIN/OTP/CVV/full card numbers).',
    checklist: [
      'Transaction reference / UTR number, exact amount, currency, date, and time from your bank statement.',
      'Recipient UPI ID, merchant name, phone number, or masked destination reference (never include your PIN, OTP, CVV, or full card number).',
      'Screenshots of the payment request, QR code, invoice, or conversation leading to the transfer.',
      'Complaint or dispute ticket number issued by your bank, card issuer, or payment app.'
    ],
    channels: [
      { name: 'National Cyber Helpline 1930 & Cybercrime Portal', url: 'https://cybercrime.gov.in/', note: 'Report financial fraud at cybercrime.gov.in or call 1930 promptly; notify your bank/payment provider dispute desk immediately.' },
      { name: 'Bank / Payment App Grievance & Card Chargeback Desk', url: '', note: "File an unauthorized or scam transaction dispute using your bank's official app or branch channel." }
    ]
  },
  impersonation: {
    label: 'Brand, bank, government, or person impersonation',
    hint: 'Identify both the impersonated organization/person and the fake handle, domain, number, or profile used.',
    identifierLabel: 'Impersonated entity and fake domain, number, or handle',
    identifierPlaceholder: 'e.g. Fake Bank Support — @fake_bank_help / https://bank-help.invalid',
    descriptionPlaceholder: 'Describe who was impersonated, how they contacted you, and what documents, links, or payments they requested. Never share passwords, PINs, or OTPs.',
    lossLabel: 'Money or payment requested / lost (optional)',
    lossPlaceholder: 'Amount and currency if any, e.g. INR 4,000',
    evidencePlaceholder: 'List locally saved screenshots of forged notices, fake IDs, spoofed emails, or cloned profiles.',
    checklist: [
      'Impersonated organization/person name alongside the fake handle, domain, phone number, or profile URL.',
      'Screenshots of fake ID cards, forged notices, spoofed emails, or cloned social profiles.',
      'NexGuard URL or QR scan findings if a lookalike domain or QR payload was checked.',
      'Timeline of contact and any payment or data requests made by the impersonator.'
    ],
    channels: [
      { name: 'National Cybercrime Reporting Portal (India)', url: 'https://cybercrime.gov.in/', note: 'Submit identity theft or impersonation details directly on the official portal with your saved screenshots.' },
      { name: 'Affected Brand / Bank Official Support & Helpline 1930', url: '', note: 'Alert the impersonated institution through its verified website/number so they can warn customers or issue takedowns.' }
    ]
  },
  other: {
    label: 'Other suspected cyber incident',
    hint: 'Share only factual details needed to prepare your draft. Keep files and screenshots on your own device.',
    identifierLabel: 'Suspected website, app, phone, messaging handle, social profile, or payment ID',
    identifierPlaceholder: 'Paste URL, app name, caller number, @handle, profile link, or payment handle',
    descriptionPlaceholder: 'Describe the sequence of events and requests made. Never enter passwords, PINs, OTPs, CVVs, or full card numbers.',
    lossLabel: 'Money or payment requested / lost (optional)',
    lossPlaceholder: 'Amount and currency, e.g. INR 2,500',
    evidencePlaceholder: 'List UTR/reference IDs or screenshots kept on your device. Do not upload files or card/OTP details here.',
    checklist: [
      'Chronological timeline with dates, times, accounts, and identifiers involved.',
      'Screenshots, message exports, or NexGuard scan IDs/SHA-256 hashes saved locally.',
      'Any financial reference numbers without entering passwords, PINs, OTPs, CVVs, or full card numbers.'
    ],
    channels: [
      { name: 'National Cybercrime Reporting Portal (India)', url: 'https://cybercrime.gov.in/', note: 'Review and submit directly via your national cybercrime portal or local law enforcement.' }
    ]
  }
};
function updateComplaintCategoryPrompts() {
  const cat = $('#complaintCategory')?.value;
  const g = COMPLAINT_CATEGORY_GUIDANCE[cat] || COMPLAINT_CATEGORY_GUIDANCE.other;
  const hint = $('#complaintCategoryHint');
  if (hint) { hint.textContent = cat ? g.hint : ''; hint.hidden = !cat; }
  if ($('#complaintIdentifierLabel')) $('#complaintIdentifierLabel').textContent = g.identifierLabel;
  if ($('#complaintIdentifier')) $('#complaintIdentifier').placeholder = g.identifierPlaceholder;
  if ($('#complaintDescription')) $('#complaintDescription').placeholder = g.descriptionPlaceholder;
  if ($('#complaintLossLabel')) $('#complaintLossLabel').textContent = g.lossLabel;
  if ($('#complaintLoss')) $('#complaintLoss').placeholder = g.lossPlaceholder;
  if ($('#complaintEvidence')) $('#complaintEvidence').placeholder = g.evidencePlaceholder;
}
async function prepareComplaintFromScan(kind, d) {
  const target = d?.qr_info?.safe_display || d?.target_name || '';
  const targetType = String(d?.target_type || kind || '').toUpperCase();
  const inferredCategory = targetType === 'APK' || /\.apk$/i.test(target)
    ? 'fake_app'
    : (targetType === 'URL' || (targetType === 'QR' && d?.qr_info?.content_type === 'url'))
      ? 'fake_website'
      : 'other';
  await navigate('support');
  if ($('#complaintCategory')) $('#complaintCategory').value = inferredCategory;
  updateComplaintCategoryPrompts();
  if ($('#complaintIdentifier') && target) $('#complaintIdentifier').value = target.slice(0, 500);
  const scanSelect = $('#complaintLinkedScan');
  if (scanSelect && d?.scan_id && Array.from(scanSelect.options).some(opt => opt.value === d.scan_id)) {
    scanSelect.value = d.scan_id;
  }
  if ($('#complaintReviewPanel')) $('#complaintReviewPanel').hidden = true;
  pendingComplaintPayload = null;
  $('#complaintHeading')?.scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'start' });
  toast('Prefilled incident details from scan. Review and complete your statements below.');
}
const NUMERIC_SECRET_RE = /\b(?:otp|one[- ]time[- ]?(?:password|passcode|pin)|(?:atm|upi|card|debit|credit|bank|login)[- ]?pin|mpin)\b\s*(?:is|was|=|:|-|#)?\s*\d{4,10}\b|\b(?:cvv2?|cvc2?)\b\s*(?:is|was|=|:|-|#)?\s*\d{3,4}\b/i;
const ASSIGNED_SECRET_RE = /\b(pin|passcode|password)\b(\s*(?:is|was|=|:)\s*)(\S{4,64})/gi;
const SAFE_SECRET_PROSE_WORDS = new Set([
  'stolen', 'leaked', 'compromised', 'hacked', 'changed', 'reset', 'blocked',
  'locked', 'expired', 'required', 'requested', 'asked', 'needed', 'entered',
  'shared', 'exposed', 'unknown', 'forgotten', 'invalid', 'wrong', 'correct',
  'sent', 'received', 'used', 'missing', 'disabled', 'updated', 'verified',
  'rejected', 'taken', 'copied', 'captured', 'phished', 'similar', 'different',
  'weak', 'strong', 'saved', 'stored', 'visible', 'shown', 'redacted'
]);
const POSTAL_PIN_PREFIX_RE = /\b(?:postal|branch|zip|area)\s+$/i;
const PAN_CANDIDATE_RE = /\b(?:\d[ -]?){12,18}\d\b/g;
function isSafeSecretMatch(text, offset, keyword, connector, value) {
  const cleaned = value.replace(/^[.,;:!?"'()[\]{}]+|[.,;:!?"'()[\]{}]+$/g, '');
  if (!cleaned || /^(?:REDACTED|REDACTED_CARD)$/i.test(cleaned) || /^[*xX#_-]{4,}$/.test(cleaned)) return true;
  if (keyword.toLowerCase() === 'pin' && POSTAL_PIN_PREFIX_RE.test(text.slice(0, offset))) return true;
  const conn = connector.trim().toLowerCase();
  if ((conn === 'is' || conn === 'was') && SAFE_SECRET_PROSE_WORDS.has(cleaned.toLowerCase())) return true;
  return false;
}
function luhnValid(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}
function hasSensitiveSecret(...fields) {
  return fields.some(val => {
    if (typeof val !== 'string' || !val) return false;
    if (NUMERIC_SECRET_RE.test(val)) return true;
    ASSIGNED_SECRET_RE.lastIndex = 0;
    let m;
    while ((m = ASSIGNED_SECRET_RE.exec(val)) !== null) {
      if (!isSafeSecretMatch(val, m.index, m[1], m[2], m[3])) return true;
    }
    PAN_CANDIDATE_RE.lastIndex = 0;
    while ((m = PAN_CANDIDATE_RE.exec(val)) !== null) {
      const digits = m[0].replace(/\D/g, '');
      if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) return true;
    }
    return false;
  });
}
function redactSensitiveText(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = text
    .replace(/\b((?:otp|one[- ]time[- ]?(?:password|passcode|pin)|(?:atm|upi|card|debit|credit|bank|login)[- ]?pin|mpin)\b\s*(?:is|was|=|:|-|#)?\s*)\d{4,10}\b/gi, '$1[REDACTED]')
    .replace(/\b((?:cvv2?|cvc2?)\b\s*(?:is|was|=|:|-|#)?\s*)\d{3,4}\b/gi, '$1[REDACTED]')
    .replace(ASSIGNED_SECRET_RE, (match, kw, sep, val, offset, full) => (
      isSafeSecretMatch(full, offset, kw, sep, val) ? match : `${kw}${sep}[REDACTED]`
    ));
  out = out.replace(PAN_CANDIDATE_RE, match => {
    const digits = match.replace(/\D/g, '');
    return (digits.length >= 13 && digits.length <= 19 && luhnValid(digits)) ? '[REDACTED CARD]' : match;
  });
  return out;
}
function showSecretRedactionError(id, message, onRedact) {
  setFormError(id, message);
  const el = $(id);
  if (!el || !onRedact) return;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-secondary btn-small';
  btn.style.marginLeft = '8px';
  btn.textContent = 'Redact detected secrets';
  btn.addEventListener('click', () => {
    onRedact();
    setFormError(id, '');
    toast('Sensitive values replaced with [REDACTED]. Review the text before continuing.');
  });
  el.appendChild(btn);
}
function populateComplaintScanOptions() {
  const sel = $('#complaintLinkedScan');
  const hint = $('#complaintLinkedScanHint');
  if (!sel) return;
  const prev = sel.value;
  sel.replaceChildren();
  const base = document.createElement('option');
  base.value = '';
  base.textContent = 'None (user claims only — no NexGuard scan linked)';
  sel.appendChild(base);
  const owned = state.user ? state.history.filter(item => item.scanId) : [];
  owned.forEach(item => {
    const opt = document.createElement('option');
    opt.value = item.scanId;
    opt.textContent = `${item.scanId} · ${item.type} · ${item.name} (${item.status})`;
    sel.appendChild(opt);
  });
  if (owned.some(item => item.scanId === prev)) sel.value = prev;
  sel.disabled = !state.user || !owned.length;
  if (hint) {
    hint.textContent = state.user
      ? (owned.length ? 'Selecting a scan adds verified NexGuard findings in Section 2 separately from your claims.' : 'No saved scans on your account yet. Run a scan first or submit user claims only.')
      : 'Sign in with saved scan history to link verified NexGuard findings, or continue as a guest with user claims only.';
  }
}
function downloadTextFile(filename, content) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function buildLocalComplaintPreview(payload) {
  const guidance = COMPLAINT_CATEGORY_GUIDANCE[payload.category] || COMPLAINT_CATEGORY_GUIDANCE.other;
  const linked = payload.scan_id ? state.history.find(h => h.scanId === payload.scan_id) : null;
  const scanFacts = linked ? {
    scan_id: linked.scanId,
    target_type: linked.targetType || linked.type,
    target_name: linked.name,
    sha256: linked.sha256 || '',
    status: linked.rawStatus || linked.status,
    risk_level: linked.riskLevel,
    scanned_at: linked.scannedAt || linked.time || '',
    partial_result: Boolean(linked.partialResult),
    coverage_summary: linked.coverage ? `${linked.coverage.completed || 0}/${linked.coverage.total || 0} checks completed` : 'Recorded scan',
    findings: (linked.indicators || []).slice(0, 6).map(f => ({ severity: f.severity || 'info', title: f.title || 'Signal noted' }))
  } : null;
  const lines = [
    'CYBER INCIDENT REPORT — USER-EDITABLE DRAFT',
    'Prepared for your review before independent submission. NexGuard does NOT submit complaints, verify user claims, or promise specific outcomes.',
    '',
    '================================================================',
    'SECTION 1: USER-PROVIDED CLAIMS (Not independently verified by NexGuard)',
    '================================================================',
    `Incident category: ${guidance.label}`,
    `Incident date: ${payload.incident_date || 'Not provided'}`,
    `Suspected website / app / phone / account / payment identifier: ${payload.suspect_identifier}`,
    `Reported financial loss (if any): ${payload.loss_amount || 'Not provided'}`,
    '',
    'Incident narrative (as stated by complainant):',
    payload.description
  ];
  if (payload.evidence_notes) {
    lines.push('', 'Evidence notes listed by complainant (saved locally, not uploaded to NexGuard):', payload.evidence_notes);
  }
  lines.push(
    '',
    '================================================================',
    'SECTION 2: TECHNICAL FACTS CHECKED BY NEXGUARD (Static / Local Lookup Record)',
    '================================================================'
  );
  if (scanFacts) {
    lines.push(
      `Linked Scan ID: ${scanFacts.scan_id} (${scanFacts.target_type})`,
      `Checked target: ${scanFacts.target_name}`,
      `Checked at (UTC): ${scanFacts.scanned_at}`
    );
    if (scanFacts.sha256) lines.push(`File SHA-256: ${scanFacts.sha256}`);
    lines.push(`Recorded NexGuard status: ${scanFacts.status} (Risk level: ${scanFacts.risk_level}; ${scanFacts.coverage_summary})`);
    if (scanFacts.partial_result) lines.push("Partial scan notice: Not all configured checks completed; 'no detection' does not prove safety.");
    if (scanFacts.findings.length) {
      lines.push('Observed static/reputation signals:');
      scanFacts.findings.forEach(item => lines.push(`  - [${String(item.severity || 'info').toUpperCase()}] ${item.title}`));
    } else {
      lines.push("Observed static/reputation signals: None recorded in completed checks (note: 'no detection' does not prove safety).");
    }
  } else {
    lines.push(
      'No NexGuard scan record was linked to this draft.',
      'NexGuard has NOT independently checked the suspected URL, app, caller, account, or transaction details listed in Section 1.'
    );
  }
  lines.push(
    '',
    '================================================================',
    'SECTION 3: EVIDENCE CHECKLIST & SELF-SUBMISSION REMINDERS',
    '================================================================',
    'Prepare these items on your own device before opening the official portal:',
    ...guidance.checklist.map(item => `  [ ] ${item}`),
    '',
    'Official reporting handoff (user-initiated):',
    ...guidance.channels.map(ch => `  - ${ch.name}${ch.url ? ` (${ch.url})` : ''}: ${ch.note}`),
    '  - Outside India: submit directly via your local police cyber unit or national CERT reporting channel.',
    '  - Review and edit every line above, complete login, identity verification, and any official portal OTP entry directly on the government site, attach your local evidence files there, and keep your portal acknowledgment ID.',
    '  - Reminder: Never enter passwords, card/UPI PINs, OTPs, CVVs, or full card numbers into NexGuard.'
  );
  return { guidance, scanFacts, draft: lines.join('\n') };
}
function renderFactsComparisonHTML(categoryLabel, userClaims, scanFacts) {
  return `<div class="complaint-facts-split">
    <div class="complaint-fact-card">
      <span class="complaint-fact-badge">User-provided claims · Unverified</span>
      <h4>${escapeHTML(categoryLabel || 'Reported incident')}</h4>
      <p><strong>Identifier:</strong> ${escapeHTML(userClaims.suspect_identifier || '')}</p>
      <p><strong>Date:</strong> ${escapeHTML(userClaims.incident_date || 'Not provided')} · <strong>Amount:</strong> ${escapeHTML(userClaims.loss_amount || 'Not provided')}</p>
      <p class="complaint-fact-description">${escapeHTML(userClaims.description || '')}</p>
      ${userClaims.evidence_notes ? `<p class="complaint-fact-description"><strong>Local evidence noted:</strong> ${escapeHTML(userClaims.evidence_notes)}</p>` : ''}
    </div>
    <div class="complaint-fact-card">
      <span class="complaint-fact-badge ${scanFacts ? 'verified' : ''}">NexGuard-checked facts</span>
      ${scanFacts ? `
        <h4>${escapeHTML(scanFacts.scan_id)} (${escapeHTML(scanFacts.target_type)})</h4>
        <p><strong>Checked target:</strong> ${escapeHTML(scanFacts.target_name || '')}</p>
        <p><strong>Status:</strong> ${escapeHTML(scanFacts.status || '')} · <strong>Risk:</strong> ${escapeHTML(scanFacts.risk_level || '')} (${escapeHTML(scanFacts.coverage_summary || '')})</p>
        ${scanFacts.partial_result ? '<p><strong>Coverage note:</strong> Partial scan — some checks did not run; "no detection" does not prove safety.</p>' : ''}
        ${scanFacts.sha256 ? `<p><strong>SHA-256:</strong> <code>${escapeHTML(scanFacts.sha256)}</code></p>` : ''}
        ${scanFacts.findings?.length ? `<ul>${scanFacts.findings.map(f => `<li>[${escapeHTML(String(f.severity || 'info').toUpperCase())}] ${escapeHTML(f.title || '')}</li>`).join('')}</ul>` : '<p>No static or feed detections recorded in completed checks ("no detection" does not prove safety).</p>'}
      ` : '<h4>No NexGuard scan attached</h4><p>NexGuard did not inspect the identifier or events on the left. Only your own statements are included.</p>'}
    </div>
  </div>`;
}
function renderChecklistAndChannelsHTML(checklist, channels) {
  return `<div class="complaint-checklist">
    <h4>Evidence checklist (keep on your device — never upload here)</h4>
    <ul class="complaint-checklist-items">${(checklist || []).map(item => `<li><label><input type="checkbox"><span>${escapeHTML(item)}</span></label></li>`).join('')}</ul>
  </div>
  <div class="complaint-channels">
    <h4>Official reporting channels (user-initiated handoff)</h4>
    <ul class="complaint-channel-list">${(channels || []).map(ch => `<li><strong>${escapeHTML(ch.name)}</strong>${ch.url ? ` — <a class="text-link" href="${escapeHTML(ch.url)}" target="_blank" rel="noopener noreferrer">Open official portal ↗</a>` : ''}<br>${escapeHTML(ch.note)}</li>`).join('')}</ul>
    <ol class="channel-handoff-steps">
      <li>Review and customize your text draft, then copy or download it locally.</li>
      <li>Open the official portal yourself using the link above (outside India, use your local police cyber unit or national CERT).</li>
      <li>Complete login, identity verification, and any official OTP entry directly on that official portal, attach your local evidence files there, and save your acknowledgment number.</li>
    </ol>
    <p class="fine-print">NexGuard never submits reports or contacts authorities on your behalf, and never promises fast or guaranteed resolution.</p>
  </div>`;
}
function attachDraftCopyDownloadHandlers(rootEl, textareaSel, copySel, downloadSel, errorSel, filename, copyMsg) {
  const redactBox = () => {
    const ta = $(textareaSel, rootEl);
    if (ta) ta.value = redactSensitiveText(ta.value);
  };
  $(copySel, rootEl)?.addEventListener('click', () => {
    const txt = $(textareaSel, rootEl).value;
    if (hasSensitiveSecret(txt)) {
      showSecretRedactionError(errorSel, 'Remove passwords, PINs, OTPs, CVVs, or card numbers before copying.', redactBox);
      return;
    }
    setFormError(errorSel, '');
    copyText(txt, copyMsg);
  });
  $(downloadSel, rootEl)?.addEventListener('click', () => {
    const txt = $(textareaSel, rootEl).value;
    if (hasSensitiveSecret(txt)) {
      showSecretRedactionError(errorSel, 'Remove passwords, PINs, OTPs, CVVs, or card numbers before downloading.', redactBox);
      return;
    }
    setFormError(errorSel, '');
    downloadTextFile(filename, txt);
    toast('Draft downloaded (.txt).');
  });
}
let pendingComplaintPayload = null;
function showComplaintReview(payload) {
  pendingComplaintPayload = payload;
  const el = $('#complaintReviewPanel');
  const { guidance, scanFacts, draft } = buildLocalComplaintPreview(payload);
  el.hidden = false;
  $('#complaintResult').hidden = true;
  el.innerHTML = `<div class="panel-heading"><div><p class="eyebrow">STEP 2 · REVIEW &amp; EDIT BEFORE SAVING OR COPYING</p><h3>Inspect claims vs. NexGuard scan facts</h3></div><span class="step-chip">NOT SAVED YET</span></div>
    <p class="fine-print">Nothing has been stored or copied yet. Edit your draft below, check off your local evidence, and either copy/download locally or save a private tracking record.</p>
    ${renderFactsComparisonHTML(guidance.label, payload, scanFacts)}
    ${renderChecklistAndChannelsHTML(guidance.checklist, guidance.channels)}
    <label class="field-label" for="complaintPreviewDraft">Editable report draft (review and customize before copying, downloading, or saving)</label>
    <textarea class="text-input complaint-draft" id="complaintPreviewDraft" rows="16" maxlength="12000">${escapeHTML(draft)}</textarea>
    <p class="fine-print">Keep this text-only and never include OTPs, passwords, PINs, CVVs, or full card numbers. Evidence stays on your device.</p>
    <p class="form-error" id="complaintReviewError" role="alert" hidden></p>
    <div class="button-row">
      ${capabilities.complaintsSubmit ? '<button class="btn btn-primary btn-small" type="button" id="complaintSaveButton">Save private draft &amp; get tracking code</button>' : '<span class="fine-print">Server saving is disabled without a durable database — copy or download your draft locally.</span>'}
      <button class="btn btn-secondary btn-small" type="button" data-copy-preview>Copy draft</button>
      <button class="btn btn-secondary btn-small" type="button" data-download-preview>Download draft (.txt)</button>
      <button class="btn btn-secondary btn-small" type="button" data-edit-complaint>Edit form details</button>
    </div>`;
  attachDraftCopyDownloadHandlers(el, '#complaintPreviewDraft', '[data-copy-preview]', '[data-download-preview]', '#complaintReviewError', 'nexguard-incident-draft.txt', 'Reviewed draft copied.');
  $('[data-edit-complaint]', el)?.addEventListener('click', () => {
    el.hidden = true;
    pendingComplaintPayload = null;
    $('#complaintForm').scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'start' });
    $('#complaintIdentifier')?.focus();
  });
  $('#complaintSaveButton', el)?.addEventListener('click', async () => {
    if (!pendingComplaintPayload) return;
    const editedDraft = $('#complaintPreviewDraft', el).value;
    if (editedDraft.length > 12000) {
      setFormError('#complaintReviewError', 'Keep the edited draft under 12,000 characters.');
      return;
    }
    if (hasSensitiveSecret(editedDraft, pendingComplaintPayload.suspect_identifier, pendingComplaintPayload.description, pendingComplaintPayload.evidence_notes, pendingComplaintPayload.loss_amount)) {
      showSecretRedactionError('#complaintReviewError', 'Remove passwords, PINs, OTPs, CVVs, or payment card numbers before saving.', () => {
        $('#complaintPreviewDraft', el).value = redactSensitiveText(editedDraft);
        ['suspect_identifier', 'description', 'evidence_notes', 'loss_amount'].forEach(k => {
          pendingComplaintPayload[k] = redactSensitiveText(pendingComplaintPayload[k] || '');
        });
        ['complaintIdentifier', 'complaintDescription', 'complaintEvidence', 'complaintLoss'].forEach(id => {
          const input = $(`#${id}`);
          if (input) input.value = redactSensitiveText(input.value);
        });
      });
      return;
    }
    const saveBtn = $('#complaintSaveButton', el);
    saveBtn.disabled = true; saveBtn.textContent = 'Saving…';
    setFormError('#complaintReviewError', '');
    try {
      const requestBody = { ...pendingComplaintPayload, edited_draft: editedDraft };
      const result = await apiRequest('/api/complaints', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(requestBody) });
      el.hidden = true;
      $('#complaintForm').reset();
      updateComplaintCategoryPrompts();
      populateComplaintScanOptions();
      $('#trackReference').value = result.complaint.reference;
      $('#trackToken').value = result.tracking_token;
      showComplaintResult(result.complaint, result.tracking_token, editedDraft);
      pendingComplaintPayload = null;
    } catch (err) {
      const message = friendlyError(err); setFormError('#complaintReviewError', message); if (!err.network) toast(message);
    } finally {
      if (saveBtn.isConnected) { saveBtn.disabled = false; saveBtn.textContent = 'Save private draft & get tracking code'; }
    }
  });
  el.scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'nearest' });
}
function showComplaintResult(complaint, trackingToken = '', editedDraft = '') {
  const el = $('#complaintResult');
  const guidance = complaint.guidance || COMPLAINT_CATEGORY_GUIDANCE[complaint.category] || COMPLAINT_CATEGORY_GUIDANCE.other;
  const userClaims = complaint.user_claims || {};
  const timeline = (complaint.timeline || []).map(item => `<li><strong>${escapeHTML(COMPLAINT_STATUS_LABELS[item.status] || item.status)}</strong><span>${escapeHTML(new Date(item.created_at).toLocaleString())}</span>${item.note ? `<p>${escapeHTML(item.note)}</p>` : ''}</li>`).join('');
  el.hidden = false;
  el.innerHTML = `<div class="panel-heading"><div><p class="eyebrow">COMPLAINT ${escapeHTML(complaint.reference)}</p><h3>${escapeHTML(COMPLAINT_STATUS_LABELS[complaint.status] || complaint.status)}</h3></div><span class="step-chip">${escapeHTML(complaint.category.replaceAll('_', ' '))}</span></div>
    ${trackingToken ? `<div class="tracking-secret"><strong>Save this private tracking code now. It is shown only once.</strong><code>${escapeHTML(trackingToken)}</code><button class="btn btn-secondary btn-small" type="button" data-copy-tracking>Copy code</button></div>` : ''}
    ${complaint.status_note ? `<p>${escapeHTML(complaint.status_note)}</p>` : ''}
    ${renderFactsComparisonHTML(complaint.category_label || guidance.label, userClaims, complaint.scan_facts || null)}
    <ol class="complaint-timeline">${timeline}</ol>
    <label class="field-label" for="complaintDraftText">Editable report draft</label><textarea class="text-input complaint-draft" id="complaintDraftText" rows="16">${escapeHTML(editedDraft || complaint.draft || '')}</textarea>
    <p class="form-error" id="complaintResultError" role="alert" hidden></p>
    <div class="button-row"><button class="btn btn-secondary btn-small" type="button" data-copy-draft>Copy draft</button><button class="btn btn-secondary btn-small" type="button" data-download-draft>Download draft (.txt)</button><button class="btn btn-secondary btn-small" type="button" data-delete-complaint>Delete complaint</button></div>
    ${renderChecklistAndChannelsHTML(guidance.evidence_checklist || guidance.checklist, guidance.official_channels || guidance.channels)}
    <p class="fine-print">This draft separates your statements from any NexGuard scan record and is not an official government complaint. Review every detail, open the official portal yourself, and never enter OTPs or card PINs in NexGuard.</p>`;
  $('[data-copy-tracking]', el)?.addEventListener('click', () => copyText(trackingToken, 'Tracking code copied. Keep it private.'));
  attachDraftCopyDownloadHandlers(el, '#complaintDraftText', '[data-copy-draft]', '[data-download-draft]', '#complaintResultError', `${complaint.reference.toLowerCase()}-draft.txt`, 'Draft copied.');
  $('[data-delete-complaint]', el)?.addEventListener('click', async () => {
    const token = trackingToken || $('#trackToken')?.value.trim();
    if (!token) { toast('Enter your private tracking code first to delete this complaint.'); return; }
    if (!window.confirm(`Delete complaint ${complaint.reference} permanently?`)) return;
    try {
      await apiRequest('/api/complaints/status', { method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ reference: complaint.reference, tracking_token: token }) });
      el.hidden = true; el.replaceChildren();
      $('#trackReference').value = ''; $('#trackToken').value = '';
      toast('Complaint record deleted.');
    } catch (err) { toast(friendlyError(err)); }
  });
  el.scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'nearest' });
}

$('#complaintCategory')?.addEventListener('change', updateComplaintCategoryPrompts);
['input', 'change'].forEach(evt => {
  $('#complaintForm')?.addEventListener(evt, () => {
    if (!pendingComplaintPayload) return;
    pendingComplaintPayload = null;
    const rev = $('#complaintReviewPanel');
    if (rev && !rev.hidden) {
      rev.hidden = true;
      toast('Form changed. Review the updated draft before copying or saving.');
    }
  });
});

$('#complaintForm').addEventListener('submit', event => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  setFormError('#complaintError', '');
  const payload = Object.fromEntries(new FormData(form).entries());
  payload.consent = form.elements.consent.checked;
  if (hasSensitiveSecret(payload.suspect_identifier, payload.description, payload.evidence_notes, payload.loss_amount)) {
    showSecretRedactionError('#complaintError', 'Detected a numeric OTP/PIN, password value, CVV, or payment card number. Redact it before continuing.', () => {
      ['complaintIdentifier', 'complaintDescription', 'complaintEvidence', 'complaintLoss'].forEach(id => {
        const input = $(`#${id}`);
        if (input) input.value = redactSensitiveText(input.value);
      });
    });
    return;
  }
  showComplaintReview(payload);
});

$('#complaintTrackForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (!capabilities.complaintsSubmit) {
    setFormError('#trackError', 'Complaint tracking is disabled in static demo mode (no durable database configured).');
    return;
  }
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const button = $('#trackSubmitButton'); button.disabled = true; button.textContent = 'Checking…';
  setFormError('#trackError', '');
  const payload = Object.fromEntries(new FormData(form).entries());
  try {
    const result = await apiRequest('/api/complaints/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    if ($('#complaintReviewPanel')) $('#complaintReviewPanel').hidden = true;
    showComplaintResult(result.complaint);
  } catch (err) {
    const message = friendlyError(err); setFormError('#trackError', message); if (!err.network) toast(message);
  } finally { button.disabled = false; button.textContent = 'Check status'; }
});

let complaintAdminToken = '';
async function loadComplaintAdminQueue() {
  const list = $('#complaintAdminList');
  setFormError('#complaintAdminError', '');
  if (!complaintAdminToken) { setFormError('#complaintAdminError', 'Enter the staff token configured on the server.'); return; }
  list.textContent = 'Loading complaints…';
  const status = $('#complaintAdminFilter').value;
  try {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    const data = await apiRequest(`/api/admin/complaints${query}`, { headers: { 'X-Admin-Token': complaintAdminToken } });
    if (!data.complaints?.length) { list.textContent = 'No complaints in this queue.'; return; }
    list.innerHTML = data.complaints.map(c => `<article class="complaint-admin-card" data-complaint="${escapeHTML(c.reference)}">
      <div class="panel-heading"><div><p class="eyebrow">${escapeHTML(c.reference)} · ${escapeHTML(c.category.replaceAll('_', ' '))}</p><h3>${escapeHTML(COMPLAINT_STATUS_LABELS[c.status] || c.status)}</h3></div><span class="fine-print">${escapeHTML(new Date(c.created_at).toLocaleString())}</span></div>
      <p><strong>Identifier:</strong> ${escapeHTML(c.suspect_identifier)}</p><p><strong>Incident:</strong> ${escapeHTML(c.incident_date || 'Not provided')}</p>
      <p class="complaint-admin-description">${escapeHTML(c.description)}</p>
      ${c.loss_amount ? `<p><strong>Reported loss:</strong> ${escapeHTML(c.loss_amount)}</p>` : ''}${c.evidence_notes ? `<p><strong>Evidence notes:</strong> ${escapeHTML(c.evidence_notes)}</p>` : ''}${c.contact_email ? `<p><strong>Contact:</strong> ${escapeHTML(c.contact_email)}</p>` : ''}
      <label class="field-label">Update status<select class="text-input" data-admin-status>${Object.entries(COMPLAINT_STATUS_LABELS).map(([key,label]) => `<option value="${key}" ${key === c.status ? 'selected' : ''}>${escapeHTML(label)}</option>`).join('')}</select></label>
      <label class="field-label">User-visible update note<textarea class="text-input" data-admin-note maxlength="500" placeholder="Optional status message"></textarea></label>
      <button class="btn btn-secondary btn-small" type="button" data-admin-save>Save update</button></article>`).join('');
    $$('[data-admin-save]', list).forEach(button => button.addEventListener('click', async event => {
      const saveButton = event.currentTarget;
      const card = event.currentTarget.closest('[data-complaint]');
      saveButton.disabled = true; saveButton.textContent = 'Saving…';
      try {
        await apiRequest(`/api/admin/complaints/${encodeURIComponent(card.dataset.complaint)}`, {
          method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-Admin-Token': complaintAdminToken },
          body: JSON.stringify({ status: $('[data-admin-status]', card).value, note: $('[data-admin-note]', card).value.trim() })
        });
        await loadComplaintAdminQueue();
      } catch (err) {
        setFormError('#complaintAdminError', friendlyError(err));
        saveButton.disabled = false; saveButton.textContent = 'Save update';
      }
    }));
  } catch (err) {
    list.replaceChildren(); setFormError('#complaintAdminError', friendlyError(err));
  }
}
$('#complaintAdminForm').addEventListener('submit', async event => {
  event.preventDefault();
  complaintAdminToken = $('#complaintAdminToken').value;
  await loadComplaintAdminQueue();
});
$('#complaintAdminFilter').addEventListener('change', () => {
  if (complaintAdminToken) loadComplaintAdminQueue();
});
$('#supportAdminLoad')?.addEventListener('click', async () => {
  complaintAdminToken = $('#complaintAdminToken').value;
  const list = $('#supportAdminList');
  setFormError('#complaintAdminError', '');
  if (!complaintAdminToken) { setFormError('#complaintAdminError', 'Enter the staff token configured on the server.'); return; }
  list.textContent = 'Loading support messages…';
  try {
    const data = await apiRequest('/api/admin/support', { headers: { 'X-Admin-Token': complaintAdminToken } });
    const msgs = data.messages || [];
    list.innerHTML = msgs.length ? msgs.map(m => `<article class="complaint-admin-card"><div class="panel-heading"><div><p class="eyebrow">${escapeHTML(m.topic)}</p><h3>${escapeHTML(m.name)} (${escapeHTML(m.email)})</h3></div><span class="fine-print">${escapeHTML(new Date(m.created_at).toLocaleString())}</span></div><p class="complaint-admin-description">${escapeHTML(m.message)}</p></article>`).join('') : 'No support messages stored.';
  } catch (err) {
    list.replaceChildren(); setFormError('#complaintAdminError', friendlyError(err));
  }
});

// When reduced motion is requested, keep poster images and do not autoplay background videos.
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');


// Keep the opening animation visible for at least 3 seconds.
// The fallback prevents the loader getting stuck if a resource never finishes.
const preloaderStartedAt = window.__NEXGUARD_PAGE_START__ ?? performance.now();
const minimumPreloaderMs = 1600;

function hidePreloaderAfterMinimum() {
  const elapsed = performance.now() - preloaderStartedAt;
  const remaining = Math.max(0, minimumPreloaderMs - elapsed);
  window.setTimeout(() => $('#preloader')?.classList.add('done'), remaining);
}

window.addEventListener('load', hidePreloaderAfterMinimum, { once: true });
window.setTimeout(() => $('#preloader')?.classList.add('done'), 6500);

renderHistory();
showRoute(readHashRoute(), false).then(() => { if (state.route === 'home') heroVisual.start(); runReveal(shownPage); });
restoreAccount();

/* ---- Spatial depth: pointer parallax on the hero, tilt + light on glass cards ---- */
(() => {
  if (!matchMedia('(hover: hover) and (pointer: fine)').matches) return;
  const hero = $('.home-hero'); let tx = 0, ty = 0, cx = 0, cy = 0, loop = 0, hot = null, last = null, sched = false;
  const tick = () => {
    cx += (tx - cx) * .08; cy += (ty - cy) * .08;
    hero.style.setProperty('--px', cx.toFixed(3)); hero.style.setProperty('--py', cy.toFixed(3));
    loop = (Math.abs(tx - cx) > .002 || Math.abs(ty - cy) > .002) ? requestAnimationFrame(tick) : 0;
  };
  const leave = el => { el.style.setProperty('--rx', '0deg'); el.style.setProperty('--ry', '0deg'); };
  const apply = () => {
    sched = false; const e = last; if (!e || reduceMotion()) return;
    if (state.route === 'home') {
      const r = hero.getBoundingClientRect();
      tx = Math.max(-1, Math.min(1, ((e.clientX - r.left) / r.width - .5) * 2)); ty = Math.max(-1, Math.min(1, ((e.clientY - r.top) / r.height - .5) * 2));
      if (!loop) loop = requestAnimationFrame(tick);
    }
    const el = e.target.closest?.('.tool-card, .panel, .summary-tile, .result-panel');
    if (hot && hot !== el) leave(hot);
    hot = el; if (!el) return;
    const b = el.getBoundingClientRect(), x = (e.clientX - b.left) / b.width, y = (e.clientY - b.top) / b.height;
    el.style.setProperty('--mx', (x * 100).toFixed(1) + '%'); el.style.setProperty('--my', (y * 100).toFixed(1) + '%');
    if (el.classList.contains('tool-card')) { el.style.setProperty('--rx', ((.5 - y) * 9).toFixed(2) + 'deg'); el.style.setProperty('--ry', ((x - .5) * 11).toFixed(2) + 'deg'); }
  };
  document.addEventListener('pointermove', e => { last = e; if (!sched) { sched = true; requestAnimationFrame(apply); } }, { passive: true });
  document.documentElement.addEventListener('mouseleave', () => { if (hot) leave(hot); hot = null; tx = ty = 0; if (!loop) loop = requestAnimationFrame(tick); });
})();

/* ---- QR Code Scanner (image upload + device camera) ---- */
function handleQrFile(file) {
  if (!file) return;
  if (file.size > 15 * 1000 * 1000) {
    toast('QR image must be under 15 MB.');
    return;
  }
  state.chosenQr = file;
  $('#qrFileSummary').hidden = false;
  $('#qrSelectedName').textContent = file.name;
  $('#qrSelectedDetails').textContent = `${getExtension(file.name)} image · ${formatSize(file.size)}`;
  $('#qrResult').hidden = true;
}

$('#qrInput')?.addEventListener('change', event => handleQrFile(event.target.files[0]));
$('#removeQrFile')?.addEventListener('click', () => {
  state.chosenQr = null;
  $('#qrInput').value = '';
  $('#qrFileSummary').hidden = true;
  $('#qrResult').hidden = true;
});

const qrDropZone = $('#qrDropZone');
if (qrDropZone) {
  ['dragenter', 'dragover'].forEach(name => qrDropZone.addEventListener(name, event => { event.preventDefault(); qrDropZone.classList.add('dragover'); }));
  ['dragleave', 'drop'].forEach(name => qrDropZone.addEventListener(name, event => { event.preventDefault(); qrDropZone.classList.remove('dragover'); }));
  qrDropZone.addEventListener('drop', event => handleQrFile(event.dataTransfer.files[0]));
}

async function submitQrBlob(blob, filename = 'qr-capture.png') {
  if (state.busy) return;
  setBusyUI(true);
  const el = $('#qrResult');
  el.hidden = false; el.dataset.tone = 'idle';
  el.innerHTML = '<div class="rp-busy"><div class="rp-spinner"></div><div><h2>Decoding QR &amp; checking…</h2><p>Extracting content safely without visiting any links.</p></div></div>';
  try {
    const fd = new FormData();
    fd.append('file', blob, filename);
    if ($('#qrExternalLookupConsent')?.checked) fd.append('allow_external_lookups', 'true');
    const data = await apiRequest('/api/scan/qr', { method: 'POST', body: fd });
    renderResult('QR', data);
    if (data.status !== 'qr_non_url') {
      if (state.user) { try { await loadServerHistory(); } catch { /* optional */ } }
      else addHistory(data.target_name || filename, 'QR', historyStatusForScan(data), data.risk_level);
    }
  } catch (err) {
    renderResultError('QR', friendlyError(err), err);
  } finally {
    setBusyUI(false);
  }
}

$('#scanQrImageButton')?.addEventListener('click', () => {
  if (!capabilities.qrScan || !capabilities.qrImageUpload) {
    toast('QR image uploads are disabled in this hosted deployment.');
    return;
  }
  if (!state.chosenQr) { toast('Choose a QR image or use your camera first.'); return; }
  submitQrBlob(state.chosenQr, state.chosenQr.name);
});

function stopQrCamera() {
  if (state.qrStream) {
    state.qrStream.getTracks().forEach(t => t.stop());
    state.qrStream = null;
  }
  const video = $('#qrCameraVideo');
  if (video) video.srcObject = null;
  if ($('#qrCameraWrap')) $('#qrCameraWrap').hidden = true;
  if ($('#startQrCameraButton')) $('#startQrCameraButton').hidden = false;
  if ($('#stopQrCameraButton')) $('#stopQrCameraButton').hidden = true;
}

$('#startQrCameraButton')?.addEventListener('click', async () => {
  if (!capabilities.qrScan) {
    toast('QR scanning requires a configured NexGuard backend.');
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    toast('Camera access is not supported in this browser. Upload a QR image instead.');
    return;
  }
  try {
    state.qrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    const video = $('#qrCameraVideo');
    video.srcObject = state.qrStream;
    $('#qrCameraWrap').hidden = false;
    $('#startQrCameraButton').hidden = true;
    $('#stopQrCameraButton').hidden = false;
    $('#qrCameraStatus').textContent = 'Camera ready. Hold a single QR code steady and click Capture & scan frame.';
  } catch {
    toast('Could not access camera. Check permissions or upload a QR image.');
  }
});

$('#stopQrCameraButton')?.addEventListener('click', stopQrCamera);

$('#captureQrFrameButton')?.addEventListener('click', async () => {
  const video = $('#qrCameraVideo');
  const canvas = $('#qrCameraCanvas');
  if (!video || !video.videoWidth) { toast('Camera is still starting up.'); return; }
  canvas.width = video.videoWidth;
  canvas.height = video.videoHeight;
  canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);

  if ('BarcodeDetector' in window) {
    try {
      const detector = new BarcodeDetector({ formats: ['qr_code'] });
      const codes = await detector.detect(canvas);
      if (codes.length === 1 && codes[0].rawValue) {
        stopQrCamera();
        setBusyUI(true);
        try {
          const data = await apiRequest('/api/scan/qr', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content: codes[0].rawValue, allow_external_lookups: $('#qrExternalLookupConsent')?.checked === true })
          });
          renderResult('QR', data);
          if (data.status !== 'qr_non_url') {
            if (state.user) { try { await loadServerHistory(); } catch { /* optional */ } }
            else addHistory(data.target_name || 'Camera QR', 'QR', historyStatusForScan(data), data.risk_level);
          }
        } catch (err) {
          renderResultError('QR', friendlyError(err), err);
        } finally {
          setBusyUI(false);
        }
        return;
      }
    } catch { /* fall back to server-side image decode */ }
  }

  canvas.toBlob(blob => {
    if (!blob) { toast('Could not capture frame.'); return; }
    stopQrCamera();
    submitQrBlob(blob, 'camera-qr.png');
  }, 'image/png');
});

/* ---- Feedback Quality Dashboard ---- */
async function loadFeedbackDashboard() {
  if (!capabilities.feedback) {
    const bars = $('#feedbackCategoryBars');
    if (bars) bars.innerHTML = '<p class="muted-copy">Feedback quality metrics require a live NexGuard backend with persistent storage.</p>';
    return;
  }
  try {
    const data = await apiRequest('/api/feedback/summary');
    $('#fbTotalCount').textContent = String(data.total || 0);
    const byCat = Object.fromEntries((data.categories || []).map(c => [c.category, c]));
    $('#fbHelpfulCount').textContent = String(byCat.helpful_report?.count || 0);
    $('#fbFalsePositiveCount').textContent = String(byCat.false_positive?.count || 0);
    $('#fbFalseNegativeCount').textContent = String(byCat.false_negative?.count || 0);

    const bars = $('#feedbackCategoryBars');
    if (bars) {
      bars.innerHTML = (data.categories || []).map(c => `
        <div class="feedback-bar-row">
          <div class="feedback-bar-head"><span>${escapeHTML(FEEDBACK_LABELS[c.category] || c.category)}</span><strong>${c.count} (${c.percentage}%)</strong></div>
          <div class="feedback-track"><span style="width:${Math.min(100, c.percentage)}%"></span></div>
        </div>
      `).join('');
    }
    const recent = $('#feedbackRecentList');
    if (recent) {
      const items = data.recent || [];
      recent.innerHTML = items.length ? items.map(item => `
        <div class="report-row"><div>
          <strong>${escapeHTML(FEEDBACK_LABELS[item.category] || item.category)} · ${escapeHTML(item.target_type || 'GENERAL')}</strong>
          <p>${escapeHTML(item.comment || 'No comment provided.')}</p>
          <span class="fine-print">${escapeHTML(new Date(item.created_at).toLocaleString())}${item.scan_id ? ` · Scan ${escapeHTML(item.scan_id)}` : ''}</span>
        </div></div>
      `).join('') : '<p class="muted-copy">No feedback entries recorded yet.</p>';
    }
  } catch (err) {
    toast(friendlyError(err));
  }
}

$('#refreshFeedbackButton')?.addEventListener('click', loadFeedbackDashboard);
