/* NexGuard frontend. Scanning and complaint capabilities depend on the configured backend. */
const ALLOWED_EXTENSIONS = new Set([
  'PDF', 'DOC', 'DOCX', 'XLS', 'XLSX', 'PPT', 'PPTX', 'TXT', 'CSV', 'RTF',
  'JPG', 'JPEG', 'PNG', 'GIF', 'WEBP', 'BMP', 'ZIP', '7Z', 'RAR', 'TAR', 'GZ',
  'APK', 'EXE', 'MSI', 'DLL', 'MP3', 'MP4', 'HTML', 'JS', 'PY', 'JSON', 'XML', 'ISO', 'JAR', 'BAT', 'CMD', 'SCR', 'VBS', 'PS1', 'DOCM', 'XLSM', 'PPTM'
]);
const routes = ['home', 'file', 'url', 'qr', 'apk', 'history', 'feedback', 'account', 'support', 'privacy'];
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { route: 'home', chosenFile: null, chosenApk: null, chosenQr: null, qrStream: null, history: [], historyOffset: 0, historyHasMore: false, historyLoading: false, toastTimer: null, runId: 0, user: null, accountMode: 'login', accountRevision: 0, pendingRegistrationEmail: '' };
window.addEventListener('load', () => {
  const loader = $('#appLoader');
  if (!loader) return;
  const minLoaderMs = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ? 0 : 2750;
  const remainingMs = Math.max(0, minLoaderMs - performance.now());
  setTimeout(() => {
    loader.classList.add('app-loader-done');
    setTimeout(() => loader.remove(), 350);
  }, remainingMs);
}, { once: true });

function toast(message) {
  const el = $('#toast');
  el.textContent = message;
  el.classList.add('show');
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => el.classList.remove('show'), 3600);
}

function renderAccount() {
  const name = state.user?.username || state.user?.name || state.user?.email || 'member';
  $('#accountNavButton').textContent = state.user ? `Hi, ${name}` : 'Login';
  $('#logoutButton').hidden = !state.user;
  $('#accountNavButton').setAttribute('aria-label', state.user ? `Account for ${name}` : 'Login or register');
  $('#loginTab').closest('.account-tabs').hidden = Boolean(state.user);
  $('#accountForm').hidden = Boolean(state.user) || !$('#registrationVerifyFlow').hidden || !$('#passwordResetFlow').hidden;
  $('#accountSignedInPanel').hidden = !state.user;
  $('#signedInEmail').textContent = state.user?.email || '';
  $('#signedInUsername').textContent = state.user?.username || '';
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

function safeHttpUrl(rawUrl) {
  const raw = String(rawUrl || '').trim();
  if (!raw) return '';
  try {
    const parsed = new URL(raw, window.location.origin);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') ? parsed.href : '';
  } catch {
    return '';
  }
}

const HASH_SCROLL_TARGETS = { 'support/faq': '#supportFaqPanel' };
function readHashSubtarget() {
  return HASH_SCROLL_TARGETS[window.location.hash.replace(/^#\/?/, '').trim()] || '';
}
function readHashRoute() {
  const raw = window.location.hash.replace(/^#\/?/, '').trim();
  const candidate = raw.split('/')[0];
  return routes.includes(candidate) ? candidate : 'home';
}

const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const nextFrame = () => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
const pageEl = r => $(`.page[data-page="${r}"]`);
let shownPage = $('.page.active'), navToken = 0;

function scrollToPageTarget(selector) {
  if (!selector) return;
  const target = $(selector);
  if (target) target.scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'start' });
}

function navigate(route, push = true, scrollTarget = '') {
  if (!routes.includes(route)) route = 'home';
  const hashValue = scrollTarget === '#supportFaqPanel' && route === 'support' ? '#support/faq' : `#${route}`;
  if (route === state.route) {
    if (push && window.location.hash !== hashValue) history.pushState({ route }, '', hashValue);
    scrollToPageTarget(scrollTarget);
    return Promise.resolve();
  }
  if (push && window.location.hash !== hashValue) history.pushState({ route }, '', hashValue);
  return showRoute(route).then(() => scrollToPageTarget(scrollTarget));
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
  window.dispatchEvent(new CustomEvent('nexguard:nav', { detail: { route } }));
}

const ROUTE_TITLES = {
  home: 'NexGuard — Security Analysis Workspace',
  file: 'File Scanner — NexGuard',
  url: 'URL Scanner — NexGuard',
  qr: 'QR Code Scanner — NexGuard',
  apk: 'APK Analyzer — NexGuard',
  history: 'Scan History — NexGuard',
  feedback: 'Feedback Quality Dashboard — NexGuard',
  account: 'Account — NexGuard',
  support: 'Support & Incident Report Draft — NexGuard',
  privacy: 'Privacy Notice — NexGuard'
};
// Keep route changes brief, interruptible, and reduced-motion aware.
async function showRoute(route, animate = true) {
  route = routes.includes(route) ? route : 'home';
  const next = pageEl(route), cur = shownPage;
  if (!next || (route === state.route && cur === next)) return;
  state.route = route;
  document.title = ROUTE_TITLES[route] || ROUTE_TITLES.home;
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
  const subtarget = readHashSubtarget();
  if (route !== state.route) showRoute(route).then(() => scrollToPageTarget(subtarget));
  else if (subtarget) scrollToPageTarget(subtarget);
}

/* ---- Home hero: live canvas (network + shield + radar). Replaces the 4K video. ---- */
const heroVisual = (() => {
  const cv = $('#heroCanvas'), ctx = cv.getContext('2d');
  let w = 0, h = 0, cx = 0, cy = 0, u = 1, nodes = [], pulses = [], edges = [], raf = 0, running = false, t0 = 0, introAt = 0;
  let canvasPalette = {
    muted: 'rgba(160, 220, 195, 0.30)', mutedRgb: '160, 220, 195',
    accent: '#58E6A3', accentRgb: '88, 230, 163',
    info: '#6FE7B4', infoRgb: '111, 231, 180'
  };
  function refreshCanvasPalette() {
    const css = getComputedStyle(document.body);
    canvasPalette = {
      muted: css.getPropertyValue('--muted').trim() || '#9aa4ba',
      mutedRgb: css.getPropertyValue('--muted-rgb').trim() || '154, 164, 186',
      accent: css.getPropertyValue('--accent').trim() || '#22c55e',
      accentRgb: css.getPropertyValue('--accent-rgb').trim() || '34, 197, 94',
      info: css.getPropertyValue('--info').trim() || '#7dd3fc',
      infoRgb: css.getPropertyValue('--info-rgb').trim() || '125, 211, 252'
    };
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
    ctx.lineWidth = 1; ctx.strokeStyle = 'rgba(160, 220, 195, 0.08)';
    [.45, .75, 1.0].forEach((al, bi) => { ctx.globalAlpha = al; ctx.beginPath(); buckets[bi].forEach(([i, k]) => { ctx.moveTo(pos[i][0], pos[i][1]); ctx.lineTo(pos[k][0], pos[k][1]); }); ctx.stroke(); });
    ctx.fillStyle = 'rgba(244, 251, 247, 0.30)';
    nodes.forEach((n, i) => {
      ctx.globalAlpha = n.r ? 1 : .8; ctx.beginPath(); ctx.arc(pos[i][0], pos[i][1], n.r ? 3 : 2, 0, 6.283); ctx.fill();
      if (n.r) { ctx.globalAlpha = .35 + .25 * Math.sin(t * 2 + n.p); ctx.beginPath(); ctx.arc(pos[i][0], pos[i][1], 6 + 2 * Math.sin(t * 2 + n.p), 0, 6.283); ctx.stroke(); }
    });
    // data packets travelling along links
    ctx.fillStyle = canvasPalette.accent;
    pulses.forEach(q => {
      q.p += .012;
      if (!q.e || q.p >= 1) { q.e = edges[(Math.random() * edges.length) | 0]; q.p = 0; }
      if (!q.e) return;
      const a = pos[q.e[0]], b = pos[q.e[1]];
      ctx.globalAlpha = .9; ctx.beginPath(); ctx.arc(a[0] + (b[0] - a[0]) * q.p, a[1] + (b[1] - a[1]) * q.p, 2.4, 0, 6.283); ctx.fill();
    });
    // radar rings + sweep
    ctx.strokeStyle = canvasPalette.info; ctx.lineWidth = 1;
    ctx.globalAlpha = .14;[.95, 1.3].forEach(m => { ctx.beginPath(); ctx.arc(cx, cy, u * m, 0, 6.283); ctx.stroke(); });
    ctx.save(); ctx.translate(cx, cy); ctx.rotate(t * .5); ctx.setLineDash([2, 12]); ctx.globalAlpha = .24; ctx.beginPath(); ctx.arc(0, 0, u * 1.45, 0, 6.283); ctx.stroke(); ctx.restore(); ctx.setLineDash([]);
    ctx.lineWidth = 2; ctx.globalAlpha = .62; ctx.beginPath(); ctx.arc(cx, cy, u * 1.1, t * .9, t * .9 + 1.1); ctx.stroke();
    ctx.globalAlpha = .26; ctx.beginPath(); ctx.arc(cx, cy, u * 1.1, t * .9 - .5, t * .9); ctx.stroke();
    // signal bars left of the shield
    ctx.strokeStyle = canvasPalette.accent; ctx.lineWidth = 1.5;
    for (let k = 0; k < 10; k++) {
      const y = cy - u * .45 + k * u * .1, l = u * (.1 + .16 * Math.abs(Math.sin(t * 1.6 + k * .9)));
      ctx.globalAlpha = .42; ctx.beginPath(); ctx.moveTo(cx - u * .62 - l, y); ctx.lineTo(cx - u * .62, y); ctx.stroke();
    }
    // Centerpiece shield is now rendered by the crisp layered SVG inside .orbit-ring-wrap.
    ctx.globalAlpha = 1;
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
document.addEventListener('visibilitychange', () => {
  document.body.classList.toggle('tab-hidden', document.hidden);
  if (document.hidden) heroVisual.stop();
  else if (state.route === 'home') heroVisual.start();
});

window.addEventListener('hashchange', syncRouteFromLocation);
window.addEventListener('popstate', syncRouteFromLocation);

document.addEventListener('click', event => {
  const routeControl = event.target.closest('[data-route]');
  if (routeControl) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button === 1) return;
    event.preventDefault();
    navigate(routeControl.dataset.route, true, routeControl.dataset.scrollTarget || '');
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
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && $('#nav')?.classList.contains('open')) {
    $('#nav').classList.remove('open');
    $('#menuButton').setAttribute('aria-expanded', 'false');
    $('#menuButton').setAttribute('aria-label', 'Open navigation');
    $('#menuButton').textContent = '☰';
    $('#menuButton').focus();
  }
});
document.addEventListener('click', event => {
  const nav = $('#nav');
  if (nav?.classList.contains('open') && !nav.contains(event.target) && !$('#menuButton')?.contains(event.target)) {
    nav.classList.remove('open');
    $('#menuButton').setAttribute('aria-expanded', 'false');
    $('#menuButton').setAttribute('aria-label', 'Open navigation');
    $('#menuButton').textContent = '☰';
  }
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
  const savedTheme = sessionStorage.getItem('nexguard-theme');
  const useLight = savedTheme !== 'dark';
  document.body.classList.toggle('theme-light', useLight);
  $('#themeButton').textContent = useLight ? '☾' : '☼';
  $('#themeButton').setAttribute('aria-label', useLight ? 'Switch to dark theme' : 'Switch to light theme');
  $('meta[name="theme-color"]').setAttribute('content', getComputedStyle(document.body).getPropertyValue('--bg').trim());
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
  if (!capabilities.capabilitiesConfirmed) {
    toast('Upload limit could not be confirmed from the backend yet. Check that the local NexGuard server is running.');
    return false;
  }
  if (maxMb <= 0 || (expectedKind === 'apk' ? !capabilities.apkScan : !capabilities.fileScan)) {
    toast('Binary uploads are disabled in this hosted view. Run NexGuard locally for file and APK scanning.');
    return false;
  }
  const extension = getExtension(file.name);
  if (file.size <= 0) {
    toast('The selected file is empty (0 bytes). Choose a non-empty file.');
    return false;
  }
  if (file.size > maxMb * 1024 * 1024) {
    toast(`This file exceeds the ${maxMb} MB limit (${formatSize(file.size)}).`);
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
  if (!validateSelectedFile(file, 'apk')) {
    state.chosenApk = null;
    $('#apkInput').value = '';
    $('#apkSelectedName').textContent = 'No APK selected';
    $('#apkFileName').textContent = 'Not selected';
    $('#apkSize').textContent = '—';
    $('#apkResult').hidden = true;
    return;
  }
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
function addHistory(name, type, status = 'Basic checks only', riskLevel = 'UNDETERMINED', meta = {}) {
  state.history.unshift({
    name: String(name), type, status, riskLevel,
    externalConsented: meta.externalConsented === true ? true : (meta.externalConsented === false ? false : null),
    time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  });
  renderHistory();
}
function renderHistory() {
  const rows = state.history;
  populateComplaintScanOptions();
  populateSupportScanOptions();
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
    rows.slice(0, body.id === 'recentTable' ? 4 : rows.length).forEach(item => {
      const tr = document.createElement('tr');
      const name = document.createElement('td'); name.textContent = item.name;
      const type = document.createElement('td'); const typePill = document.createElement('span');
      typePill.className = 'type-pill';
      typePill.textContent = item.externalConsented === true
        ? `${item.type} · Checked online`
        : (item.externalConsented === false && (item.type === 'URL' || item.type === 'QR') ? `${item.type} · On-device only` : item.type);
      type.appendChild(typePill);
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
  const more = $('#loadMoreHistoryButton');
  if (more) more.hidden = !state.user || !state.historyHasMore;
}

function showHistorySkeleton() {
  const body = $('#historyTable');
  if (!body) return;
  body.setAttribute('aria-busy', 'true');
  body.innerHTML = Array.from({ length: 4 }, () => '<tr class="skeleton-row" aria-hidden="true"><td><i></i></td><td><i></i></td><td><i></i></td><td><i></i></td></tr>').join('');
  $('#historyLive').textContent = 'Loading saved scan history…';
}

async function openSavedScan(scanId) {
  if (!state.user || !scanId) return;
  const el = $('#historyDetailResult');
  if (el) {
    el.hidden = false;
    el.dataset.tone = 'idle';
    el.innerHTML = '<div class="rp-busy" role="status" aria-live="polite"><div class="rp-spinner" aria-hidden="true"></div><div><h2>Loading saved report…</h2><p>Fetching per-check coverage and findings.</p></div></div>';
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
  ['#scanFileButton', '#checkUrlButton', '#analyzeApkButton', '#scanQrImageButton'].forEach(s => { const b = $(s); if (b) { if (!b.dataset.idleMarkup) b.dataset.idleMarkup = b.innerHTML; b.disabled = on; b.setAttribute('aria-busy', String(on)); if (on) b.innerHTML = '<span class="button-spinner" aria-hidden="true"></span>Scanning…'; else b.innerHTML = b.dataset.idleMarkup; } });
  if (!on) applyCapabilitiesUI();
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
        if (location.protocol === 'https:' && parsed.protocol !== 'https:' && !isLoopback) return '';
        return parsed.origin;
      }
    } catch { /* ignore invalid ?api= override */ }
  }
  if (typeof window.NEXGUARD_API === 'string') {
    const raw = window.NEXGUARD_API.trim().replace(/\/$/, '');
    if (!raw) return '';
    try {
      const parsed = new URL(raw, location.href);
      const isLoopback = ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname);
      if (location.protocol === 'https:' && parsed.protocol !== 'https:' && !isLoopback) return '';
      if (['http:', 'https:'].includes(parsed.protocol)) return parsed.origin;
    } catch { return ''; }
  }
  return location.protocol === 'file:' ? DEFAULT_API_BASE : '';
}
const API_BASE = resolveSafeApiBase();
const capabilities = Object.assign(
  {
    capabilitiesConfirmed: false,
    mode: API_BASE ? 'local_backend' : 'static_demo',
    apiConfigured: Boolean(API_BASE),
    fileScan: false,
    apkScan: false,
    urlScan: Boolean(API_BASE),
    qrScan: Boolean(API_BASE),
    qrImageUpload: false,
    accounts: Boolean(API_BASE),
    complaintsSubmit: Boolean(API_BASE),
    complaintsLocalDraft: true,
    support: Boolean(API_BASE),
    feedback: Boolean(API_BASE),
    maxUploadMb: 0,
    maxUploadCeilingMb: 20,
    qrMaxUploadMb: 0,
    persistence: API_BASE ? 'sqlite_local' : 'none',
    externalProviders: null,
  },
  window.NEXGUARD_CAPABILITIES || {}
);
if (!API_BASE) {
  Object.assign(capabilities, {
    capabilitiesConfirmed: true,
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
    qrMaxUploadMb: 0,
    persistence: 'none',
    externalProviders: null,
  });
}
function applyCapabilitiesUI() {
  const banner = $('#deploymentCapabilityBanner');
  const isStatic = !capabilities.apiConfigured || capabilities.mode === 'static_demo';
  const confirmed = Boolean(capabilities.capabilitiesConfirmed);
  const maxMb = confirmed ? (Number(capabilities.maxUploadMb) || 0) : 0;
  const uploadsAllowed = confirmed && maxMb > 0;
  const fileScanOn = uploadsAllowed && Boolean(capabilities.fileScan);
  const apkScanOn = uploadsAllowed && Boolean(capabilities.apkScan);
  const cloudFileConsent = Boolean(capabilities.hostedRuntime && capabilities.externalProviders?.metadefender?.configured);
  if ($('#fileCloudConsentRow')) $('#fileCloudConsentRow').hidden = !cloudFileConsent;
  if ($('#apkCloudConsentRow')) $('#apkCloudConsentRow').hidden = !cloudFileConsent;
  for (const selector of ['#fileHashConsentRow', '#apkHashConsentRow']) {
    const row = $(selector);
    if (row) row.hidden = !fileScanOn || capabilities.externalLookupAvailable === false;
  }
  const qrScanOn = confirmed && Boolean(capabilities.qrScan);
  const uploadsOff = !fileScanOn || !apkScanOn;
  const complaintsOff = !capabilities.complaintsSubmit;
  if (banner) {
    if (isStatic) {
      banner.hidden = false;
      banner.innerHTML = '<span class="note-mark">i</span><p><strong>Demo mode:</strong> File and APK scanning, live link checks, accounts, and saved reports are turned off on this preview. You can still prepare, copy, and download a plain-text report draft. Run the full version of NexGuard on your own computer for complete scanning.</p>';
    } else if (!confirmed) {
      banner.hidden = false;
      banner.innerHTML = '<span class="note-mark">i</span><p><strong>Backend capabilities unconfirmed:</strong> File and APK uploads fail closed until <code>/api/health</code> confirms the active backend policy.</p>';
    } else if (uploadsOff || complaintsOff) {
      banner.hidden = false;
      const disabledParts = [
        uploadsOff ? 'file/APK binary uploads' : '',
        complaintsOff ? 'server-side complaint saving' : ''
      ].filter(Boolean).join(' and ');
      banner.innerHTML = `<span class="note-mark">i</span><p><strong>Some features are off here:</strong> ${escapeHTML(disabledParts)} are not available on this deployment. Run the full version of NexGuard on your own computer for complete checks.</p>`;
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
  toggleBtn('#scanFileButton', fileScanOn, isStatic || !confirmed ? 'Local backend required for file scan' : 'File uploads disabled in hosted mode');
  toggleBtn('#analyzeApkButton', apkScanOn, isStatic || !confirmed ? 'Local backend required for APK scan' : 'APK uploads disabled in hosted mode');
  toggleBtn('#checkUrlButton', capabilities.urlScan, 'Backend required for URL scan');
  toggleBtn('#scanQrImageButton', qrScanOn, 'Backend required for QR checks');
  if ($('#startQrCameraButton')) $('#startQrCameraButton').disabled = !qrScanOn;
  if ($('#fileInput')) $('#fileInput').disabled = !fileScanOn;
  if ($('#apkInput')) $('#apkInput').disabled = !apkScanOn;
  if ($('#qrInput')) $('#qrInput').disabled = !qrScanOn;
  if ($('#accountSubmitButton')) $('#accountSubmitButton').disabled = !capabilities.accounts;
  if ($('#forgotPasswordLink')) $('#forgotPasswordLink').hidden = !capabilities.accounts || state.accountMode === 'register';
  if ($('#supportSubmitButton')) $('#supportSubmitButton').disabled = !capabilities.support;
  if ($('#trackSubmitButton')) $('#trackSubmitButton').disabled = !capabilities.complaintsSubmit;
  const limitLabel = uploadsAllowed ? `${maxMb} MB` : (isStatic ? '0 MB (Disabled in hosted view)' : 'Unconfirmed (0 MB)');
  if ($('#fileDropLimit')) {
    $('#fileDropLimit').innerHTML = uploadsAllowed
      ? `Maximum file size: <strong>${escapeHTML(limitLabel)}</strong>`
      : `Binary file uploads: <strong>${escapeHTML(limitLabel)}</strong>`;
  }
  if ($('#fileMetaLimit')) $('#fileMetaLimit').textContent = limitLabel;
  if ($('#apkMetaLimit')) $('#apkMetaLimit').textContent = limitLabel;
  if ($('#apkDropLimit')) {
    $('#apkDropLimit').innerHTML = uploadsAllowed
      ? `Maximum APK size: <strong>${escapeHTML(limitLabel)}</strong>`
      : `APK uploads: <strong>${escapeHTML(limitLabel)}</strong>`;
  }
  if ($('#qrDropLimit')) {
    const qrLimitMb = Number(capabilities.qrMaxUploadMb) || 5;
    $('#qrDropLimit').innerHTML = qrScanOn
      ? `Maximum image size: <strong>${qrLimitMb} MB</strong> (decoded in this browser; never uploaded)`
      : 'QR checks require a confirmed backend; QR images are never uploaded.';
  }
  if ($('#fileLimitFinePrint')) {
    const ceiling = Number(capabilities.maxUploadCeilingMb) || 20;
    $('#fileLimitFinePrint').textContent = uploadsAllowed
      ? `The backend runs static checks and deletes temporary uploads after scanning. Active limit: ${limitLabel} (hard ceiling: ${ceiling} MB; subject to host memory, disk, and scan-time limits).`
      : 'File and APK uploads only work when NexGuard is connected to its full scanning service.';
  }
  const extProviders = capabilities.externalProviders;
  for (const selector of ['#urlExternalConsent', '#qrExternalConsent']) {
    const control = $(selector);
    if (control && capabilities.externalLookupAvailable === false) {
      control.checked = false;
      control.disabled = true;
      control.parentElement.title = 'Online checks need a fully connected service to work.';
    }
  }
  if (extProviders) {
    const names = [];
    if (extProviders.safeBrowsing?.configured) names.push('Google Safe Browsing');
    if (extProviders.phishtank?.configured) names.push('PhishTank');
    if (extProviders.rdap?.configured) names.push('Domain age check');
    const unconfigured = [];
    if (!extProviders.safeBrowsing?.configured) unconfigured.push('Google Safe Browsing');
    if (!extProviders.phishtank?.configured) unconfigured.push('PhishTank');
    const localNote = extProviders.localBlocklist?.configured
      ? `Local threat feed loaded (${Number(extProviders.localBlocklist.count) || 0} entries).`
      : 'Local threat feed is not loaded.';
    const providerText = capabilities.externalLookupAvailable === false
      ? 'Only on-device link checks are available right now. Results are not saved on the server.'
      : `Online checks only run if you say yes. Available for this link: ${names.length ? names.join(', ') : 'None right now'}. ${localNote}`;
    if ($('#urlProviderStatusHint')) $('#urlProviderStatusHint').textContent = providerText;
    if ($('#qrProviderStatusHint')) $('#qrProviderStatusHint').textContent = providerText;
  } else if (isStatic) {
    if ($('#urlProviderStatusHint')) $('#urlProviderStatusHint').textContent = 'Demo mode: live link checks are turned off on this preview. Run the full version of NexGuard for real link checks.';
    if ($('#qrProviderStatusHint')) $('#qrProviderStatusHint').innerHTML = 'Demo mode: checking the link inside a QR code needs the full NexGuard service. Your QR image stays in your browser and is never uploaded. <a class="text-link" href="#privacy" data-route="privacy">Privacy &amp; QR policy →</a>';
  }
  const setCapNote = (sel, enabled, msg) => {
    const node = $(sel);
    if (!node) return;
    node.hidden = enabled;
    node.textContent = enabled ? '' : msg;
  };
  setCapNote('#accountCapabilityNote', Boolean(capabilities.accounts), 'Accounts and login are turned off on this preview.');
  setCapNote('#supportCapabilityNote', Boolean(capabilities.support), 'Saving support messages is turned off on this preview. Use the draft builder on the left to download a local copy instead.');
  setCapNote('#feedbackCapabilityNote', Boolean(capabilities.feedback), 'Saving feedback is turned off on this preview.');
  const adminPanel = $('.complaint-admin-panel');
  if (adminPanel) adminPanel.hidden = !capabilities.complaintsSubmit;
  if (!fileScanOn && $('#fileResult') && $('#fileResult').hidden && (isStatic || confirmed)) {
    renderResultError('FILE', 'File uploads are disabled in this hosted view (0 MB; there is no scanning backend or durable disk).', {
      error_code: 'BINARY_UPLOADS_DISABLED',
      next_actions: [
        'Run the full version of NexGuard on your own computer for complete file checks.',
        'Or open ?preview in the address bar to inspect sample report layouts.'
      ]
    });
  }
  if (!apkScanOn && $('#apkResult') && $('#apkResult').hidden && (isStatic || confirmed)) {
    renderResultError('APK', 'APK uploads are disabled in this hosted view (0 MB).', {
      error_code: 'BINARY_UPLOADS_DISABLED',
      next_actions: [
        'Run the full version of NexGuard on your own computer for complete app analysis.'
      ]
    });
  }
  if (!capabilities.complaintsSubmit) {
    setFormError('#trackError', 'Server-side complaint saving and tracking are disabled when no durable database is configured. Use the draft builder on the left to copy or download your report locally.');
  }
}
const statusText = s => ({ threat_detected: 'Dangerous', warnings_found: 'Warning signs found', no_detection: 'No problems found', inconclusive: 'Could not confirm', scan_error: 'Scan failed', qr_non_url: 'QR code (not a link)' }[s] || s);
const BACKEND_DOWN = API_BASE ? `Cannot reach the NexGuard backend at ${API_BASE}.` : 'No NexGuard backend API is configured for this static deployment.';
function backendDownError() {
  if (!API_BASE) {
    return Object.assign(new Error(BACKEND_DOWN), {
      network: true,
      error_code: 'BACKEND_UNCONFIGURED',
      next_actions: [
        'This preview site turns off uploads, live link checks, and saved reports until it is connected to the full scanning service.',
        'Run the full version of NexGuard on your own computer for complete scanning.'
      ]
    });
  }
  const isCrossOriginLocal = location.protocol === 'file:' || location.origin !== API_BASE;
  return Object.assign(new Error(BACKEND_DOWN), {
    network: true,
    error_code: 'BACKEND_UNREACHABLE',
    next_actions: [
      `Expected API base URL: ${API_BASE}`,
      isCrossOriginLocal
        ? 'You opened the frontend outside the backend origin (file:// or a separate local server); browser CORS blocks requests unless ALLOWED_ORIGIN is configured.'
        : 'Start the NexGuard scanning service on your computer, then try again.',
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
function apiUpload(path, formData, onProgress, headers = {}) {
  return new Promise((resolve, reject) => {
    if (!API_BASE) { const error = backendDownError(); toast(error.message); reject(error); return; }
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${API_BASE}${path}`);
    xhr.withCredentials = true;
    Object.entries(headers).forEach(([name, value]) => xhr.setRequestHeader(name, value));
    xhr.upload.addEventListener('progress', event => {
      if (event.lengthComputable && event.total > 0) onProgress(Math.round(event.loaded / event.total * 100));
    });
    xhr.addEventListener('error', () => reject(Object.assign(new Error(BACKEND_DOWN), { network: true })));
    xhr.addEventListener('load', () => {
      let data;
      try { data = JSON.parse(xhr.responseText); } catch { reject(Object.assign(new Error('BAD_JSON'), { status: xhr.status })); return; }
      if (xhr.status < 200 || xhr.status >= 300) {
        reject(Object.assign(new Error(typeof data?.error === 'string' ? data.error : 'The request could not be completed.'), { status: xhr.status, error_code: data?.error_code || null }));
        return;
      }
      resolve(data);
    });
    xhr.send(formData);
  });
}
function uploadProgressMarkup(label) {
  return `<div class="upload-progress"><div class="upload-progress-head"><span>${label}</span><span class="upload-progress-value">0%</span></div><div class="progress-track" role="progressbar" aria-label="Upload progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><span></span></div><div class="upload-progress-status" role="status" aria-live="polite">Preparing upload…</div></div>`;
}
function updateUploadProgress(el, percent) {
  const bar = el.querySelector('[role="progressbar"]');
  if (!bar) return;
  bar.setAttribute('aria-valuenow', String(percent));
  bar.querySelector('span').style.width = `${percent}%`;
  el.querySelector('.upload-progress-value').textContent = `${percent}%`;
  el.querySelector('.upload-progress-status').textContent = percent >= 100 ? 'Upload complete. Waiting for scan results…' : `Uploading file: ${percent}%`;
}
function friendlyError(err) {
  if (err.message === 'BAD_JSON') return 'The server sent an answer we could not read. Please try again later.';
  if (err.error_code === 'USERNAME_TAKEN') return 'That username is already in use. Choose a different username and try again.';
  if (err.error_code === 'EMAIL_ALREADY_REGISTERED') return 'This email already has a NexGuard account. Log in or use password reset.';
  if (err.status === 409) return err.message || 'Those account details are already in use. Check the email and username, then try again.';
  if (err.status === 413) {
    if (err.error_code === 'QR_IMAGE_TOO_LARGE' || (typeof err.message === 'string' && err.message.trim())) {
      return err.message;
    }
    const cap = Number(capabilities.maxUploadMb) || 0;
    return cap > 0 ? `This file is too large. The limit is ${cap} MB.` : 'This upload exceeds the server size limit.';
  }
  if (err.status === 429) return err.message || 'Too many requests. Please wait a moment and try again.';
  if (err.network) return BACKEND_DOWN;
  if (err.status === 503 && ['EMAIL_NOT_CONFIGURED', 'EMAIL_DELIVERY_FAILED', 'PERSISTENCE_UNAVAILABLE'].includes(err.error_code)) {
    return err.message || 'This service is temporarily unavailable. Please try again later.';
  }
  if (err.status >= 500) {
    const reference = /^[A-Z]{2,5}-[A-F0-9]{10}$/.test(err.diagnostics_id || '')
      ? ` Reference: ${err.diagnostics_id}.` : '';
    return `The server had a problem. Please try again later.${reference}`;
  }
  if (err.status) return err.message;
  return 'We cannot reach the NexGuard server. Make sure it is running, then try again.';
}
function historyStatusForScan(s) {
  if (s.status === 'no_detection') {
    if (Array.isArray(s.indicators) && s.indicators.length > 0) return 'Warning signs found';
    if (s.partial_result) return 'Partly checked (nothing found)';
  }
  return statusText(s.status);
}
async function loadServerHistory({ append = false, announce = true } = {}) {
  if (!state.user) { renderHistory(); if (announce) $('#historyLive').textContent = 'Showing scan history from this browser tab.'; return; }
  if (state.historyLoading) return;
  state.historyLoading = true;
  if (!append) showHistorySkeleton();
  else { const b = $('#loadMoreHistoryButton'); b.disabled = true; b.textContent = 'Loading…'; }
  try {
    const offset = append ? state.historyOffset : 0;
    const d = await apiRequest(`/api/scans?limit=30&offset=${offset}`);
    const page = (Array.isArray(d.scans) ? d.scans : []).map(s => ({ scanId: s.scan_id, name: s.target_name, type: s.target_type === 'URL' ? 'URL' : s.target_type === 'APK' ? 'APK' : s.target_type === 'QR' ? 'QR' : getExtension(s.target_name), targetType: s.target_type, externalConsented: s.external_lookups ? Boolean(s.external_lookups.consented) : null, status: historyStatusForScan(s), rawStatus: s.status, riskLevel: s.risk_level || (s.status === 'threat_detected' ? 'HIGH' : 'UNDETERMINED'), sha256: s.sha256 || '', scannedAt: s.scanned_at || '', partialResult: Boolean(s.partial_result), coverage: s.coverage || null, indicators: Array.isArray(s.indicators) ? s.indicators : [], time: new Date(s.last_seen_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }));
    state.history = append ? [...state.history, ...page] : page;
    state.historyOffset = offset + page.length;
    state.historyHasMore = Boolean(d.has_more);
    renderHistory();
    $('#historyTable').removeAttribute('aria-busy');
    if (announce) $('#historyLive').textContent = append ? `Loaded ${page.length} more scans.` : `Loaded ${page.length} saved scans.`;
  } catch (err) {
    $('#historyTable').removeAttribute('aria-busy');
    if (!append) renderHistory();
    $('#historyLive').textContent = 'Could not refresh saved scan history.';
    throw err;
  } finally {
    state.historyLoading = false;
    const b = $('#loadMoreHistoryButton'); if (b) { b.disabled = false; b.textContent = 'Load more'; }
  }
}

$('#refreshHistoryButton')?.addEventListener('click', async () => {
  const button = $('#refreshHistoryButton'); button.disabled = true; button.setAttribute('aria-busy', 'true'); button.innerHTML = '<span class="button-spinner" aria-hidden="true"></span>Refreshing…';
  try { await loadServerHistory(); }
  catch (err) { toast(friendlyError(err)); }
  finally { button.disabled = false; button.removeAttribute('aria-busy'); button.textContent = 'Refresh'; }
});
$('#loadMoreHistoryButton')?.addEventListener('click', () => loadServerHistory({ append: true }).catch(err => toast(friendlyError(err))));
const historySentinel = $('#historyMoreSentinel');
if (historySentinel && 'IntersectionObserver' in window) {
  const historyObserver = new IntersectionObserver(entries => {
    if (entries.some(entry => entry.isIntersecting) && state.route === 'history' && state.user && state.historyHasMore && !state.historyLoading) {
      loadServerHistory({ append: true }).catch(err => toast(friendlyError(err)));
    }
  }, { rootMargin: '180px' });
  historyObserver.observe(historySentinel);
}
const historyScroll = $('.history-panel .table-scroll');
if (historyScroll) {
  let touchStartY = 0;
  historyScroll.addEventListener('touchstart', event => { if (historyScroll.scrollTop <= 0) touchStartY = event.touches[0]?.clientY || 0; }, { passive: true });
  historyScroll.addEventListener('touchmove', event => { const y = event.touches[0]?.clientY || 0; if (touchStartY && y - touchStartY > 10 && historyScroll.scrollTop <= 0) event.preventDefault(); }, { passive: false });
  historyScroll.addEventListener('touchend', event => {
    const endY = event.changedTouches[0]?.clientY || 0;
    if (touchStartY && endY - touchStartY > 72 && historyScroll.scrollTop <= 0 && state.route === 'history') $('#refreshHistoryButton')?.click();
    touchStartY = 0;
  }, { passive: true });
}
function renderScanLoaderHTML(kind) {
  const copy = {
    URL: { title: 'Checking this link…', sub: 'Inspecting link structure and configured online threat lists without opening the site.', steps: ['Reading link', 'Checking patterns', 'Checking threat lists'] },
    QR: { title: 'Checking this QR code…', sub: 'Decoding safely and inspecting any link inside without opening it.', steps: ['Decoding QR', 'Checking structure', 'Checking threat lists'] },
    APK: { title: 'Analyzing this APK…', sub: 'Reading app manifest, permissions, patterns, and online hash reputations.', steps: ['Reading APK', 'Checking manifest', 'Checking online lists'] },
    FILE: { title: 'Checking this file…', sub: 'Running local structure and pattern checks plus online hash lookups. Large files take longer.', steps: ['Reading file', 'Checking patterns', 'Checking online lists'] }
  }[kind] || { title: 'Checking…', sub: 'Please wait while NexGuard runs all available checks.', steps: ['Reading item', 'Checking patterns', 'Checking online lists'] };
  return `
    <div class="ng-loader" role="status" aria-live="polite" aria-busy="true">
      <div class="ng-loader-orb" aria-hidden="true">
        <span class="ng-loader-ring ng-loader-ring-a"></span>
        <span class="ng-loader-ring ng-loader-ring-b"></span>
        <span class="ng-loader-sweep"></span>
        <svg viewBox="0 0 24 24" class="ng-loader-shield"><path d="M12 3 5 6v5.2c0 4.5 3 8.3 7 9.8 4-1.5 7-5.3 7-9.8V6l-7-3Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/></svg>
      </div>
      <div class="ng-loader-body">
        <h2>${escapeHTML(copy.title)}</h2>
        <p>${escapeHTML(copy.sub)}</p>
        <div class="ng-loader-bar" aria-hidden="true"><span></span></div>
        <div class="ng-loader-steps">${copy.steps.map((s, i) => `<span class="ng-loader-step" style="--step-i:${i}"><i></i>${escapeHTML(s)}</span>`).join('')}</div>
      </div>
    </div>`;
}

async function serverCheck(o) {
  setBusyUI(true);
  const el = o.resultEl; el.hidden = false; el.dataset.tone = 'idle';
  el.classList.remove('scan-just-finished');
  el.innerHTML = renderScanLoaderHTML(o.kind);
  try {
    let data;
    if (o.kind === 'URL') data = await apiRequest('/api/scan/url', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: o.url, allow_external_lookups: o.allowExternalLookups === true }) });
    else { const fd = new FormData(); fd.append('file', o.file, o.file.name); fd.append('allow_external_lookups', o.allowExternalLookups === true ? 'true' : 'false'); fd.append('allow_file_sharing', o.allowFileSharing === true ? 'true' : 'false'); el.insertAdjacentHTML('beforeend', uploadProgressMarkup('Sending file securely')); const hosted = capabilities.hostedRuntime === true; data = await apiUpload(`/api/scan/${o.kind === 'APK' ? 'apk' : 'file'}`, hosted ? o.file : fd, value => updateUploadProgress(el, value), hosted ? { 'Content-Type': 'application/octet-stream', 'X-NexGuard-Filename': encodeURIComponent(o.file.name), 'X-NexGuard-File-Consent': o.allowFileSharing === true ? 'true' : 'false', 'X-NexGuard-Hash-Consent': o.allowExternalLookups === true ? 'true' : 'false' } : {}); }
    renderResult(o.kind, data);
    el.classList.remove('scan-just-finished'); void el.offsetWidth; el.classList.add('scan-just-finished');
    if (state.user) { try { await loadServerHistory(); } catch (err) { if (!err.network) toast(friendlyError(err)); } }
    else addHistory(o.name, o.histType, historyStatusForScan(data), data.risk_level, { externalConsented: data.external_lookups ? Boolean(data.external_lookups.consented) : null });
  } catch (err) { renderResultError(o.kind, friendlyError(err), err); }
  finally { setBusyUI(false); }
}
window.addEventListener('nexguard:retry', e => $({ FILE: '#scanFileButton', URL: '#checkUrlButton', APK: '#analyzeApkButton', QR: '#scanQrImageButton' }[e.detail.kind])?.click());

async function startCheck(o) {
  if (state.busy) return;
  return serverCheck(o);
}

$('#scanFileButton').addEventListener('click', () => {
  const file = state.chosenFile;
  if (!file) { toast('Choose a supported file first.'); return; }
  if (!validateSelectedFile(file, 'general')) return;
  const cloud = false;
  if (cloud && !$('#fileCloudConsent').checked) { toast('Confirm file sharing before using the hosted scanner.'); return; }
  startCheck({ resultEl: $('#fileResult'), kind: 'FILE', file, name: file.name, size: file.size, histType: getExtension(file.name), allowExternalLookups: true, allowFileSharing: false });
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
  startCheck({ resultEl: $('#urlResult'), kind: 'URL', url: value, allowExternalLookups: true, name: parsed.hostname, size: 0, histType: 'URL' });
});

$('#analyzeApkButton').addEventListener('click', () => {
  const file = state.chosenApk;
  if (!file) { toast('Choose an APK file first.'); return; }
  if (!validateSelectedFile(file, 'apk')) return;
  const cloud = false;
  if (cloud && !$('#apkCloudConsent').checked) { toast('Confirm APK sharing before using the hosted scanner.'); return; }
  startCheck({ resultEl: $('#apkResult'), kind: 'APK', file, name: file.name, size: file.size, histType: 'APK', allowExternalLookups: true, allowFileSharing: false });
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
  cached: 'Cached result',
  ready: 'Ready'
};
const STEP_STATUS_LABEL = {
  completed: 'Completed',
  warning_found: 'Warning found',
  unavailable: 'Unavailable',
  timed_out: 'Timed out',
  failed: 'Failed / Inconclusive',
  not_run: 'Not run',
  cached: 'Cached',
  ready: 'Ready'
};
const STEP_STATUS_CLASS = {
  completed: 'step-ok',
  warning_found: 'step-bad',
  unavailable: 'step-muted',
  timed_out: 'step-warn',
  failed: 'step-bad',
  not_run: 'step-muted',
  cached: 'step-ok',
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
  if (d.status === 'warnings_found') return { risk, tone: high ? 'bad' : 'warn', label: 'Warning signs found', note: d.note || 'One or more checks found something suspicious. Do not treat this item as safe.' };
  if (d.status === 'no_detection') {
    if (hasIndicators) return { risk, tone: high ? 'bad' : 'warn', label: d.partial_result ? 'Warning signs found (we could not finish all checks)' : 'Warning signs found (no match in our lists)', note: d.note || 'Look at what we found below. Not matching a known threat does not mean this is safe.' };
    if (d.partial_result) return { risk, tone: high ? 'bad' : 'warn', label: 'Some checks finished, no threat found', note: d.note || 'Some checks were skipped or could not run. “No threat found” does not mean this item is safe.' };
    return { risk, tone: high ? 'bad' : mid ? 'warn' : 'ok', label: 'No problems found in the checks we ran', note: 'Nothing matched a known threat. This does not guarantee the item is safe.' };
  }
  if (d.status === 'inconclusive') {
    if (hasIndicators && risk !== 'UNDETERMINED') return { risk, tone: high ? 'bad' : 'warn', label: 'Warning signs found (we could not finish all checks)', note: d.note || 'Our automatic checks found warning signs, but the online threat lists did not run. Do not trust this item.' };
    return { risk: 'UNDETERMINED', tone: 'idle', label: 'We could not confirm this', note: d.note || 'We could not confirm this is safe. Treat it as untrusted.' };
  }
  return { risk, tone: 'idle', label: 'Scan failed', note: d.note || 'The scan did not finish. Please try again later.' };
}

const EXTERNAL_ENGINE_IDS = new Set(['safe_browsing', 'phishtank', 'domain_age']);
function engineScopeLabel(engine) {
  const scope = engine?.scope || (EXTERNAL_ENGINE_IDS.has(engine?.id) ? 'external' : 'local');
  return scope === 'external' ? 'Online check (only with your permission)' : 'Checked on this device';
}

/* ---- Plain-language helpers for the user-facing (non-technical) parts of a report ---- */
// Swaps a handful of developer words for everyday ones. Only used for the short
// summary text shown in the main report — the "Technical details" section keeps
// the original wording untouched.
const PLAIN_WORD_SWAPS = [
  [/\bRDAP\b(?:\s*\(domain age\))?/gi, 'domain age check'],
  [/\bGSB\b/gi, 'Google Safe Browsing'],
  [/\bheuristics?\s+checks\b/gi, 'automatic checks'],
  [/\bheuristics?\b/gi, 'automatic checks'],
  [/\bpipeline\b/gi, 'process'],
  [/\bproviders?\b/gi, 'services'],
  [/\breputation check incomplete\b/gi, 'we could not finish all checks'],
  [/\bpartial[- ]result\b/gi, 'partly finished'],
  [/\bno known malware\/feed match\b/gi, 'no match in our lists'],
  [/\bconfidence:\s*(high|medium|low)\b/gi, ''],
  [/\s{2,}/g, ' ']
];
function plainLanguage(text) {
  let out = String(text || '');
  for (const [pattern, replacement] of PLAIN_WORD_SWAPS) out = out.replace(pattern, replacement);
  return out.trim();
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
      <p class="coverage-note">Checks on this device never send your file or link anywhere. Online checks only run if you say yes. A check marked “Skipped” or “Could not check” did not run — and “no match found” never proves something is safe.</p>
    </div>`;
}

function renderPipelineStepsHTML(steps) {
  if (!Array.isArray(steps) || !steps.length) return '';
  return `
    <h3 class="rp-sub">How we checked this, step by step</h3>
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
        <strong>What was inside the QR code</strong>
        <span class="type-pill">${escapeHTML(qrInfo.content_label || qrInfo.content_type || 'QR')}</span>
      </div>
      <div class="hash-value">
        <code>${escapeHTML(qrInfo.safe_display || qrInfo.decoded_content || '')}</code>
        <button class="btn btn-secondary btn-small" type="button" data-copy-qr>Copy</button>
      </div>
      <p class="fine-print">Shown as plain text only. NexGuard never opens a QR link for you.</p>
    </div>`;
}

function renderExternalLookupStatusHTML(ext) {
  if (!ext || typeof ext !== 'object') return '';
  const cfg = ext.configured || {};
  const configuredList = [
    cfg.circl_hashlookup ? 'CIRCL hashlookup' : '',
    cfg.malwarebazaar ? 'MalwareBazaar' : '',
    cfg.safe_browsing ? 'Google Safe Browsing' : '',
    cfg.phishtank ? 'PhishTank' : '',
    cfg.rdap ? 'Domain age lookup' : ''
  ].filter(Boolean);
  const ranList = Array.isArray(ext.ran) ? ext.ran : [];
  const cachedList = Array.isArray(ext.cached) ? ext.cached : [];
  return `
    <div class="safe-callout" style="margin:12px 0">
      <strong>Online checks: ${ext.consented ? 'You allowed them' : 'Off (only on-device checks were used)'}</strong>
      <p>${escapeHTML(ext.summary || '')}</p>
      ${ext.data_sent === 'sha256_only' ? '<p class="fine-print">Only a fingerprint of the file was sent — never the file itself. A fingerprint can still match a known file.</p>' : ''}
      <p class="fine-print" style="margin-top:4px">Available for this item: ${escapeHTML(configuredList.length ? configuredList.join(', ') : 'None set up')} · Ran this time: ${escapeHTML(ranList.length ? ranList.join(', ') : 'None')} · From an earlier check: ${escapeHTML(cachedList.length ? cachedList.join(', ') : 'None')}</p>
    </div>`;
}

/* ---- New-user-facing building blocks for the result page (see PART 2 of the redesign brief) ---- */

// 1 + 2: one clear headline plus one short explanatory sentence.
function resultHeadline(d, v, isPartial, hasIndicators) {
  if (d.status === 'qr_non_url') return { headline: `QR code decoded: ${d.qr_info?.content_label || 'not a web link'}`, sub: d.note ? plainLanguage(d.note) : 'This QR code holds text or another kind of content, not a website link, so we did not run the link checks.' };
  if (d.status === 'scan_error') return { headline: 'We could not check this', sub: 'The check did not finish. Please try again in a little while.' };
  const risk = String(v.risk || '').toUpperCase();
  if (risk === 'HIGH' || risk === 'CRITICAL') return { headline: 'This looks dangerous', sub: d.status === 'threat_detected' ? 'This matches something already known to be harmful.' : 'We found strong warning signs. Treat it as unsafe.' };
  if (risk === 'MEDIUM' || hasIndicators) return { headline: 'This looks risky', sub: 'We found a few things worth a second look before you trust it.' };
  if (isPartial) return { headline: 'We could not fully check this', sub: 'Some checks did not run, so we cannot fully confirm this is safe.' };
  return { headline: 'No problems found in the checks we ran', sub: 'That is a good sign, but no check can promise something is 100% safe.' };
}

// 3: a simple four-step risk meter. The exact number only appears in Technical details.
const RISK_METER_STEPS = ['Low', 'Medium', 'High', 'Very high'];
function riskMeterIndex(risk) {
  switch (String(risk || '').toUpperCase()) {
    case 'CRITICAL': return 3;
    case 'HIGH': return 2;
    case 'MEDIUM': return 1;
    case 'LOW': return 0;
    default: return -1;
  }
}
function renderRiskMeterHTML(risk) {
  const idx = riskMeterIndex(risk);
  if (idx === -1) {
    return `<div class="risk-meter risk-meter-unknown" role="img" aria-label="Risk level: not enough information">
      <span class="risk-meter-caption">Risk level</span>
      <span class="risk-meter-value">Not enough information yet</span>
    </div>`;
  }
  return `<div class="risk-meter" role="img" aria-label="Risk level: ${escapeHTML(RISK_METER_STEPS[idx])}">
    <span class="risk-meter-caption">Risk level</span>
    <div class="risk-meter-track">
      ${RISK_METER_STEPS.map((label, i) => `<span class="risk-meter-seg${i <= idx ? ' is-filled' : ''}${i === idx ? ' is-current' : ''}" data-step="${i}"></span>`).join('')}
    </div>
    <span class="risk-meter-value">${escapeHTML(RISK_METER_STEPS[idx])}</span>
  </div>`;
}

// Plain-English explanations for threat keywords that actually appear in the report findings.
const THREAT_KEYWORD_HINTS = [
  { re: /\bransom/i, label: 'Ransomware', hint: 'Can lock or encrypt your files and demand money to restore them.' },
  { re: /\btrojan/i, label: 'Trojan', hint: 'Pretends to be a normal app or file while hiding harmful actions inside.' },
  { re: /\bspyware|keylog/i, label: 'Spyware', hint: 'Can secretly watch activity, steal passwords, messages, or location data.' },
  { re: /\bstealer|infostealer|credential/i, label: 'Stealer', hint: 'Tries to steal saved passwords, browser cookies, or wallet data.' },
  { re: /\bbanker|banking/i, label: 'Banking threat', hint: 'Targets banking apps, UPI/OTP codes, or payment details.' },
  { re: /\bbackdoor|\brat\b/i, label: 'Backdoor / RAT', hint: 'May let an attacker remotely control your device without permission.' },
  { re: /\badware/i, label: 'Adware', hint: 'Shows aggressive unwanted ads and may track your browsing.' },
  { re: /\b(pua|pup|potentially unwanted)\b/i, label: 'Potentially unwanted app (PUA/PUP)', hint: 'Not always a virus, but often bundles ads, trackers, or risky behavior.' },
  { re: /\briskware/i, label: 'Riskware', hint: 'A tool that can be safe in some cases but is often misused for harm.' },
  { re: /\bphish|social engineering/i, label: 'Phishing', hint: 'Tries to trick you into entering passwords, card numbers, or OTPs.' },
  { re: /\bdropper|downloader/i, label: 'Dropper', hint: 'Can silently download or install more harmful files on your device.' },
  { re: /\bminer|cryptominer/i, label: 'Miner', hint: 'Uses your device processor/battery in the background without permission.' },
  { re: /\bworm/i, label: 'Worm', hint: 'Can spread itself automatically to other devices or contacts.' },
  { re: /\beicar/i, label: 'EICAR test file', hint: 'A harmless standard test file used to verify antivirus detection.' }
];

function renderThreatGlossaryHTML(textList) {
  const joined = (textList || []).join(' ');
  const matches = THREAT_KEYWORD_HINTS.filter(item => item.re.test(joined)).slice(0, 4);
  if (!matches.length) return '';
  return `<div class="result-block"><h3 class="rp-sub">What these labels mean</h3><ul class="found-list">${matches.map(m => `<li><strong>${escapeHTML(m.label)}:</strong> ${escapeHTML(m.hint)}</li>`).join('')}</ul></div>`;
}

// 4: "What we found" — at most 5 short, plain-language bullets.
function renderWhatWeFoundHTML(ind, isPartial, hasHeadlineFindings) {
  if (hasHeadlineFindings && ind.length) {
    const bullets = ind.slice(0, 5).map(f => {
      const text = plainLanguage(f.evidence || f.title || '');
      if (!text) return '';
      const src = String(f.source || '').trim();
      return (src && !text.toLowerCase().includes(src.toLowerCase())) ? `${src}: ${text}` : text;
    }).filter(Boolean);
    if (bullets.length) {
      return `<div class="result-block"><h3 class="rp-sub">What we found</h3><ul class="found-list">${bullets.map(b => `<li>${escapeHTML(b)}</li>`).join('')}</ul></div>${renderThreatGlossaryHTML(bullets)}`;
    }
  }
  if (isPartial) {
    return `<div class="result-block"><h3 class="rp-sub">What we found</h3><ul class="found-list"><li>Some checks did not run, so we may be missing information.</li></ul></div>`;
  }
  return `<div class="result-block"><h3 class="rp-sub">What we found</h3><ul class="found-list found-list-clean"><li>Nothing suspicious turned up in the checks we ran.</li></ul></div>`;
}

// VirusTotal-style vendor analysis breakdown (only renders real provider-returned data).
function renderVendorAnalysisHTML(externalLookups) {
  const providers = Array.isArray(externalLookups?.provider_results) ? externalLookups.provider_results : [];
  const labelFor = { virustotal: 'VirusTotal', vt_url: 'VirusTotal', meta_hash: 'MetaDefender' };
  const rich = providers.filter(p => p && p.status === 'ok' && p.details && ((p.details.flagged || []).length > 0 || (p.details.clean || []).length > 0 || (p.details.threat_label || '').length > 0));
  if (!rich.length) return '';
  return rich.map(p => {
    const det = p.details;
    const name = labelFor[p.provider] || p.provider;
    const flagged = Array.isArray(det.flagged) ? det.flagged : [];
    const clean = Array.isArray(det.clean) ? det.clean : [];
    const other = Array.isArray(det.other) ? det.other : [];
    const cats = Array.isArray(det.categories) ? det.categories : [];
    const fams = Array.isArray(det.families) ? det.families : [];
    const counts = det.counts || {};
    const total = Number.isFinite(counts.total) ? counts.total : (flagged.length + clean.length + other.length);
    const mal = Number.isFinite(counts.malicious) ? counts.malicious : flagged.length;
    const rowsHTML = [
      ...flagged.map(r => `<div class="vendor-row is-flagged"><span class="vendor-eng">${escapeHTML(r.engine)}</span><span class="vendor-res"><i class="vendor-dot-bad" aria-hidden="true">!</i>${escapeHTML(r.result)}</span></div>`),
      ...clean.map(eng => `<div class="vendor-row is-clean"><span class="vendor-eng">${escapeHTML(eng)}</span><span class="vendor-res"><i class="vendor-dot-ok" aria-hidden="true">✓</i>Undetected</span></div>`),
      ...other.map(r => `<div class="vendor-row is-other"><span class="vendor-eng">${escapeHTML(r.engine)}</span><span class="vendor-res"><i class="vendor-dot-muted" aria-hidden="true">–</i>${escapeHTML(r.result || '—')}</span></div>`)
    ].join('');
    return `
      <div class="result-block vendor-panel">
        <div class="vendor-head">
          <h3 class="rp-sub">${escapeHTML(name)} — Security vendors' analysis</h3>
          <span class="vendor-count${mal === 0 ? ' is-clean' : ''}">${mal}/${total} flagged</span>
        </div>
        ${(det.threat_label || cats.length || fams.length) ? `
          <div class="vendor-meta">
            ${det.threat_label ? `<div class="vendor-meta-item"><span>Popular threat label</span><strong class="vendor-label-bad">${escapeHTML(det.threat_label)}</strong></div>` : ''}
            ${cats.length ? `<div class="vendor-meta-item"><span>Threat categories</span><div class="vendor-tags">${cats.map(c => `<span class="vendor-tag">${escapeHTML(c)}</span>`).join('')}</div></div>` : ''}
            ${fams.length ? `<div class="vendor-meta-item"><span>Family labels</span><div class="vendor-tags">${fams.map(f => `<span class="vendor-tag vendor-tag-fam">${escapeHTML(f)}</span>`).join('')}</div></div>` : ''}
          </div>` : ''}
        ${rowsHTML ? `<div class="vendor-grid">${rowsHTML}</div>` : ''}
      </div>`;
  }).join('');
}

// 5: "What you should do" — 2–3 clear actions (strips any leaked developer/setup strings).
function sanitizeUserAction(text) {
  const s = String(text || '').trim();
  if (!s) return '';
  if (/update_feeds|\.py\b|API_KEY|Backend\/|feeds\/|credentials|GSB_|PHISHTANK_/i.test(s)) {
    return "We couldn't check this against an extra threat list — the risk level above already reflects everything we were able to check.";
  }
  return plainLanguage(s);
}
function renderWhatToDoHTML(nextActions) {
  const seen = new Set();
  const actions = (nextActions || [])
    .map(sanitizeUserAction)
    .filter(a => a && !seen.has(a) && seen.add(a))
    .slice(0, 3);
  if (!actions.length) return '';
  return `<div class="result-block"><h3 class="rp-sub">What you should do</h3><ul class="do-list">${actions.map(a => `<li>${escapeHTML(a)}</li>`).join('')}</ul></div>`;
}

// Honest check states: never display Checked unless backend confirmed completion.
const CHECK_STATE_SIMPLE = {
  completed: 'checked', cached: 'checked', ready: 'checked', warning_found: 'checked',
  not_run: 'skipped',
  unavailable: 'unavailable',
  timed_out: 'timed-out',
  failed: 'failed'
};
const CHECK_STATE_LABEL = {
  checked: 'Checked',
  skipped: 'Skipped',
  unavailable: 'Unavailable',
  'timed-out': 'Timed out',
  failed: 'Failed'
};

function renderRiskAndCoverageHTML(risk, score, coverage, isPartial) {
  const validLevels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNDETERMINED'];
  const level = validLevels.includes(risk) ? risk : 'UNDETERMINED';
  const prettyLevel = { LOW: 'Low', MEDIUM: 'Medium', HIGH: 'High', CRITICAL: 'Critical', UNDETERMINED: 'Undetermined' }[level];
  const hasScore = level !== 'UNDETERMINED' && Number.isFinite(score);
  const clamped = hasScore ? Math.max(0, Math.min(100, Math.round(score))) : null;
  const partialLow = isPartial && level === 'LOW';
  const r = 30;
  const circ = 2 * Math.PI * r;
  const riskOffset = hasScore ? circ * (1 - clamped / 100) : circ;

  const hiddenChecks = new Set(['phishtank', 'urlscan', 'safe_browsing', 'web_risk']);
  const engines = (Array.isArray(coverage?.engines) ? coverage.engines : []).filter(e => !hiddenChecks.has(e?.id));
  const total = engines.length || (Number.isFinite(coverage?.total) ? coverage.total : 0);
  const completed = engines.length
    ? engines.filter(e => CHECK_STATE_SIMPLE[e.status] === 'checked').length
    : (Number.isFinite(coverage?.completed) ? coverage.completed : 0);
  const covRatio = total > 0 ? Math.max(0, Math.min(1, completed / total)) : 0;
  const covOffset = circ * (1 - covRatio);
  const covLabel = total > 0 ? `${completed} of ${total} checks completed.` : 'Coverage unavailable.';
  const riskClass = partialLow ? 'is-partial-tone' : `risk-${riskClassForLevel(level)}`;
  const riskAria = hasScore
    ? `Risk: ${prettyLevel}, score ${clamped} out of 100 (${clamped}% of risk scale). Risk score is not the probability of malware.`
    : `Risk: Undetermined. No reliable numeric score is available.`;

  return `
    <div class="rp-indicators-grid">
      <div class="rp-donut-card ${riskClass}" role="group" aria-label="${escapeHTML(riskAria)}">
        <div class="rp-donut" role="img" aria-label="${escapeHTML(riskAria)}">
          <svg viewBox="0 0 72 72" aria-hidden="true">
            <circle class="rp-donut-track" cx="36" cy="36" r="${r}"/>
            ${hasScore ? `<circle class="rp-donut-fill" cx="36" cy="36" r="${r}" style="stroke-dasharray:${circ.toFixed(1)};stroke-dashoffset:${riskOffset.toFixed(1)}"/>` : ''}
          </svg>
          <div class="rp-donut-center"><strong>${hasScore ? `${clamped}/100` : '—'}</strong></div>
        </div>
        <div class="rp-donut-meta">
          <span class="rp-donut-eyebrow">Risk</span>
          <strong class="rp-donut-title">${escapeHTML(partialLow ? `${prettyLevel} (partial)` : prettyLevel)}</strong>
          <p>${hasScore ? `${clamped}% of risk scale — not the probability of malware.` : 'No reliable score — not the probability of malware.'}</p>
        </div>
      </div>
      <div class="rp-donut-card is-coverage" role="group" aria-label="Scan coverage: ${escapeHTML(covLabel)} Not malware probability.">
        <div class="rp-donut" role="img" aria-label="${escapeHTML(covLabel)}">
          <svg viewBox="0 0 72 72" aria-hidden="true">
            <circle class="rp-donut-track" cx="36" cy="36" r="${r}"/>
            ${total > 0 ? `<circle class="rp-donut-fill cov-fill" cx="36" cy="36" r="${r}" style="stroke-dasharray:${circ.toFixed(1)};stroke-dashoffset:${covOffset.toFixed(1)}"/>` : ''}
          </svg>
          <div class="rp-donut-center"><strong>${total > 0 ? `${completed}/${total}` : '—'}</strong></div>
        </div>
        <div class="rp-donut-meta">
          <span class="rp-donut-eyebrow">Scan coverage</span>
          <strong class="rp-donut-title">${escapeHTML(covLabel)}</strong>
          <p>Not malware probability.</p>
        </div>
      </div>
    </div>`;
}

function clearCheckReason(engine) {
  const status = String(engine?.status || '');
  const raw = String(engine?.detail || '').trim();
  if (status === 'not_run') {
    if (/already reported a threat/i.test(raw)) return 'Skipped because another service already flagged this file as harmful.';
    return 'Not requested.';
  }
  if (status === 'timed_out' || status === 'failed') {
    return "This check didn't respond in time — it's not included in the risk score above.";
  }
  if (status === 'unavailable') {
    if (/raw ip/i.test(raw)) return 'Not applicable to raw IP addresses.';
    return 'Not available in this demo.';
  }
  return plainLanguage(raw);
}

function renderChecksWeRanHTML(coverage, externalLookups) {
  if (!coverage || !Array.isArray(coverage.engines) || !coverage.engines.length) return '';
  const hiddenChecks = new Set(['phishtank', 'urlscan', 'safe_browsing', 'web_risk']);
  const rows = coverage.engines.filter(e => !hiddenChecks.has(e?.id)).map(e => {
    const state = CHECK_STATE_SIMPLE[e.status] || 'skipped';
    return { name: e.name, state, reason: clearCheckReason(e) };
  });
  const checked = rows.filter(r => r.state === 'checked');
  const unavailable = rows.filter(r => r.state === 'unavailable' || r.state === 'timed-out' || r.state === 'failed');
  const skipped = rows.filter(r => r.state === 'skipped');
  const listHTML = items => `<ul class="checks-ran-list">${items.map(r =>
    `<li class="check-row check-${r.state}"><span class="check-dot" aria-hidden="true"></span><span class="check-name">${escapeHTML(r.name)}</span><span class="check-state-pill">${escapeHTML(CHECK_STATE_LABEL[r.state])}</span>${r.reason ? `<span class="check-reason">${escapeHTML(r.reason)}</span>` : ''}</li>`
  ).join('')}</ul>`;

  return `<div class="result-block"><h3 class="rp-sub">Checks we ran</h3>
    ${checked.length ? `<div class="checks-group">${listHTML(checked)}</div>` : '<p class="muted-copy">No checks completed.</p>'}
    ${unavailable.length ? `<details class="checks-expand"><summary>Unavailable / failed checks (${unavailable.length})</summary>${listHTML(unavailable)}</details>` : ''}
    ${skipped.length ? `<details class="checks-expand"><summary>Skipped checks (${skipped.length})</summary>${listHTML(skipped)}</details>` : ''}
    ${externalLookups ? `<p class="fine-print">${externalLookups.consented ? 'Online checks were allowed for this scan.' : 'Online checks were off — only local checks ran.'}</p>` : ''}
  </div>`;
}

function renderResult(kind, d) {
  const el = $(RESULT_EL[kind] || RESULT_EL.FILE), v = resultView(d);
  if (kind === 'QR' && $('#qrLinkBadge')) {
    $('#qrLinkBadge').hidden = d.qr_info?.content_type !== 'url';
  }
  const missingSource = d.status === 'inconclusive' ? (d.note || (kind === 'URL' ? 'We did not have everything needed to fully check this link.' : 'No malware check could be completed.')) : '';
  const score = Number.isFinite(d.risk_score) ? Math.max(0, Math.min(100, Math.round(d.risk_score))) : null;
  const ind = (d.indicators || []).map(i => ({ severity: String(i.severity || '').toLowerCase(), title: i.title || 'Finding', evidence: i.evidence || i.explanation || '', source: i.source || '' }));
  const riskClass = riskClassForLevel(v.risk);
  const nextActions = Array.isArray(d.next_actions) && d.next_actions.length
    ? d.next_actions
    : [{ ok: 'Open files only from sources you trust, and keep your antivirus on.', warn: 'Do not open it yet. Ask the sender, or scan with another trusted tool.', bad: 'Do not open, install or click it. Delete it, and tell the sender if you know them.', idle: 'Try again later. Until then, treat the item as untrusted.' }[v.tone]];
  const summary = `${v.label} - Risk ${v.risk}${score !== null ? ` (${score}/100)` : ''}\nItem: ${d.target_name || 'n/a'}\nSHA-256: ${d.sha256 || 'n/a'}\nScan ID: ${d.scan_id || 'n/a'}\nDiagnostics ID: ${d.diagnostics_id || 'n/a'}`;
  const isPartial = Boolean(d.partial_result || d.status === 'inconclusive' || d.status === 'scan_error');
  const hasIndicators = ind.length > 0;
  const { headline, sub } = resultHeadline(d, v, isPartial, hasIndicators);

  const partialLow = isPartial && v.risk === 'LOW';
  const pillClass = partialLow ? 'is-partial-tone' : `risk-${riskClass}`;
  const tone = (isPartial && v.tone === 'ok') ? 'warn' : v.tone;

  el.hidden = false; el.dataset.tone = tone;
  el.classList.remove('risk-low', 'risk-medium', 'risk-high', 'risk-critical', 'risk-undetermined', 'is-partial-result');
  el.classList.add(`risk-${riskClass}`);
  if (isPartial) el.classList.add('is-partial-result');
  el.innerHTML = `
    ${d.history_saved === false ? '<div class="partial-banner">This result was not saved. Saving results needs a connected server, which is not available here.</div>' : ''}
    ${d.status === 'threat_detected' ? '<div class="threat-banner">This matches something already known to be harmful</div>' : ''}
    ${d.already_scanned ? `<div class="repeat-banner"><strong>Already checked before.</strong> First checked on ${escapeHTML(new Date(d.scanned_at).toLocaleString())}. <span class="seen-chip">Seen before · ${Number(d.times_submitted) || 2} times</span></div>` : ''}
    ${renderQrPreviewHTML(d.qr_info)}

    <div class="verdict-block">
      <div class="scan-complete-chip">Scan complete</div>
      <span class="rp-pill ${pillClass}">${escapeHTML(v.risk === 'UNDETERMINED' ? 'UNDETERMINED' : (partialLow ? `${v.risk} (PARTIAL)` : v.risk))}</span>
      <h2 class="verdict-headline">${escapeHTML(headline)}</h2>
      <p class="verdict-sub">${escapeHTML(sub)}</p>
      ${renderRiskAndCoverageHTML(v.risk, score, d.coverage, isPartial)}
    </div>

    ${renderWhatWeFoundHTML(ind, isPartial, hasIndicators)}
    ${renderVendorAnalysisHTML(d.external_lookups)}
    ${renderWhatToDoHTML(nextActions)}
    ${renderChecksWeRanHTML(d.coverage, d.external_lookups)}

    ${d.apk_info ? `<div class="apk-metadata"><h3 class="rp-sub">App details</h3><div class="rp-meta"><div><span>App name</span><strong>${escapeHTML(d.apk_info.app_name || 'Unknown')}</strong></div><div><span>Package</span><strong>${escapeHTML(d.apk_info.package_name || 'Unknown')}</strong></div><div><span>Version</span><strong>${escapeHTML(d.apk_info.version_name || 'Unknown')} (${escapeHTML(d.apk_info.version_code || 'Unknown')})</strong></div><div><span>Permissions requested</span><strong>${Number(d.apk_info.requested_permissions) || 0}</strong></div></div><p class="fine-print">These details are reported by the app file itself. They do not prove the app is safe or who really made it. Full technical numbers are in Technical details below.</p></div>` : ''}
    ${d.sha256 ? `<div class="rp-hash"><span>File fingerprint (SHA-256)</span><div class="hash-value"><code>${escapeHTML(d.sha256)}</code><button class="btn btn-secondary btn-small" type="button" data-copy-hash>Copy</button></div></div>` : ''}

    <details class="rp-diagnostics tech-details">
      <summary>Technical details</summary>
      <div class="rp-meta" style="margin-top:10px"><div><span>Item</span><strong>${escapeHTML(d.target_name || '—')}</strong></div><div><span>Type</span><strong>${escapeHTML(d.target_type || kind)}</strong></div><div><span>Checked</span><strong>${escapeHTML(d.scanned_at ? new Date(d.scanned_at).toLocaleString() : '—')}</strong></div><div><span>Scan ID</span><strong>${escapeHTML(d.scan_id || '—')}</strong></div>${score !== null ? `<div><span>Risk score</span><strong>${score}/100</strong></div>` : ''}</div>
      ${d.apk_info ? `<div class="rp-meta" style="margin-top:10px"><div><span>SDK / Permissions</span><strong>Min ${escapeHTML(d.apk_info.min_sdk || '?')} · Target ${escapeHTML(d.apk_info.target_sdk || '?')} · ${Number(d.apk_info.requested_permissions) || 0} perms</strong></div><div><span>Exported components</span><strong>${d.apk_info.manifest_parsed === false ? 'Manifest unreadable' : `${Number(d.apk_info.exported_total) || 0} total (${Number(d.apk_info.exported_activities) || 0} act · ${Number(d.apk_info.exported_services) || 0} svc · ${Number(d.apk_info.exported_receivers) || 0} rcv · ${Number(d.apk_info.exported_providers) || 0} prv)`}</strong></div><div><span>Build flags</span><strong>${d.apk_info.manifest_parsed === false ? 'Manifest unreadable' : (d.apk_info.debuggable ? 'Debuggable (android:debuggable=true)' : 'Debuggable flag off')}</strong></div></div>${d.apk_info.cert_sha256 ? `<div class="rp-hash" style="margin-top:8px"><span>Cert SHA-256</span><div class="hash-value"><code>${escapeHTML(d.apk_info.cert_sha256)}</code></div></div>` : ''}` : ''}
      ${missingSource && !d.partial_result ? `<p class="missing-source">${escapeHTML(missingSource)}</p>` : ''}
      ${renderCoverageHTML(d.coverage)}
      ${renderExternalLookupStatusHTML(d.external_lookups)}
      ${renderPipelineStepsHTML(d.pipeline_steps)}
      <h3 class="rp-sub">Full score breakdown</h3>
      ${renderWhyBreakdownHTML(d.why_breakdown, ind)}
      <div class="diag-grid" style="margin-top:10px">
        <div><span>Diagnostics ID</span><code>${escapeHTML(d.diagnostics_id || '—')}</code></div>
        <div><span>Reason code</span><code>${escapeHTML(d.inconclusive_reason || 'NONE')}</code></div>
        <div><span>Scan ID</span><code>${escapeHTML(d.scan_id || '—')}</code></div>
      </div>
    </details>

    <div class="inline-feedback">
      <div class="inline-feedback-head"><strong>Was this helpful?</strong><span>Feedback does not change this result automatically. <a class="text-link" href="#privacy" data-route="privacy">Privacy notice</a></span></div>
      <div class="inline-feedback-controls">
        <select class="text-input" data-fb-category aria-label="Feedback category">
          <option value="helpful_report">Helpful report</option>
          <option value="false_positive">Flagged safe item as risky</option>
          <option value="false_negative">Missed a real threat</option>
          <option value="unclear_explanation">Explanation was unclear</option>
          <option value="other">Other</option>
        </select>
        <input class="text-input" type="text" data-fb-comment maxlength="300" aria-label="Optional feedback note" aria-describedby="feedbackNotePrivacy" placeholder="Optional note…">
        <button class="btn btn-secondary btn-small" type="button" data-fb-submit>Send feedback</button>
      </div>
      <p class="fine-print" id="feedbackNotePrivacy">Do not include OTPs, passwords, PINs, CVVs, card numbers, or private links. Notes stay with the connected NexGuard service, are not shown publicly, and are deleted after 90 days by default.</p>
      <p class="form-success" data-fb-status role="status" hidden></p>
      <p class="form-error" data-fb-error role="alert" hidden></p>
    </div>
    <div class="rp-actions"><button class="btn btn-secondary btn-small" type="button" data-copy>Copy report</button><button class="btn btn-secondary btn-small" type="button" data-prepare-report>Prepare scam report</button></div>
    <p class="fine-print">No check can promise something is 100% safe. This only shows what we were able to look at.</p>`;
  $('[data-copy]', el).addEventListener('click', () => copyText(summary, 'Report copied.'));
  $('[data-prepare-report]', el)?.addEventListener('click', () => prepareComplaintFromScan(kind, d));
  $('[data-copy-hash]', el)?.addEventListener('click', () => copyText(d.sha256, 'Hash copied'));
  $('[data-copy-qr]', el)?.addEventListener('click', () => copyText(d.qr_info?.safe_display || d.qr_info?.decoded_content || '', 'QR content copied'));
  $('[data-fb-submit]', el)?.addEventListener('click', async btnEv => {
    const btn = btnEv.currentTarget;
    const statusEl = $('[data-fb-status]', el);
    const errEl = $('[data-fb-error]', el);
    if (statusEl) { statusEl.textContent = ''; statusEl.hidden = true; }
    if (errEl) { errEl.textContent = ''; errEl.hidden = true; }
    if (!capabilities.feedback) {
      if (errEl) { errEl.textContent = 'Sending feedback is not available right now.'; errEl.hidden = false; }
      return;
    }
    const category = $('[data-fb-category]', el).value;
    const comment = $('[data-fb-comment]', el).value.trim();
    btn.disabled = true; btn.textContent = 'Sending…';
    try {
      const fbRes = await apiRequest('/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: d.scan_id || null, target_type: d.target_type || kind, category, comment })
      });
      if (statusEl) {
        statusEl.textContent = fbRes?.message || 'Thanks — your feedback was recorded.';
        statusEl.hidden = false;
      }
      toast('Thanks for the feedback.');
      $('[data-fb-comment]', el).value = '';
      btn.textContent = 'Sent ✓';
    } catch (err) {
      const msg = friendlyError(err);
      if (errEl) { errEl.textContent = msg; errEl.hidden = false; }
      toast(msg);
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
  const canRetry = errObj?.error_code !== 'BINARY_UPLOADS_DISABLED' && capabilities.apiConfigured;
  el.classList.remove('risk-low', 'risk-medium', 'risk-high', 'risk-critical', 'risk-undetermined');
  el.classList.add('risk-undetermined');
  el.hidden = false; el.dataset.tone = 'idle';
  el.innerHTML = `<div class="rp-error"><div class="rp-icon">!</div><div>
    <h2>Something went wrong</h2>
    <p>${escapeHTML(message || 'We could not complete the scan. Please try again later.')}</p>
    ${actions.length ? `<ul class="next-action-list">${actions.map(a => `<li>${escapeHTML(a)}</li>`).join('')}</ul>` : ''}
    ${codes ? `<p class="fine-print">Detected ${codes.length} QR codes. Crop to a single code before scanning.</p>` : ''}
    ${(errObj?.error_code || errObj?.diagnostics_id) ? `<details class="rp-diagnostics tech-details"><summary>Technical details</summary><div class="diag-grid"><div><span>Error code</span><code>${escapeHTML(errObj.error_code || 'UNKNOWN')}</code></div><div><span>Diagnostics ID</span><code>${escapeHTML(errObj.diagnostics_id || '—')}</code></div></div></details>` : ''}
    ${canRetry ? '<button class="btn btn-secondary btn-small" type="button" data-retry>Try again</button>' : ''}
  </div></div>`;
  $('[data-retry]', el)?.addEventListener('click', () => window.dispatchEvent(new CustomEvent('nexguard:retry', { detail: { kind } })));
}
window.NexGuard = { showResult: renderResult, showError: renderResultError };

/* Design preview: open the site with ?preview in the address to see sample results. Sample data, not a real scan. */
if (new URLSearchParams(location.search).has('preview')) {
  const base = { target_name: 'sample_report.pdf', target_type: 'FILE', scan_id: 'DEMO-0001', diagnostics_id: 'NGD-PREVIEW', scanned_at: new Date().toISOString(), sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08' };
  const sampleCov = (yaraStatus = 'completed') => ({
    completed: [yaraStatus, 'completed'].filter(s => s === 'completed' || s === 'warning_found').length,
    total: 2,
    partial: yaraStatus !== 'completed' && yaraStatus !== 'warning_found',
    summary: `${[yaraStatus, 'completed'].filter(s => s === 'completed' || s === 'warning_found').length} of 2 checks completed`,
    engines: [
      { id: 'file_structure', name: 'File Structure, Archive & Macro Checks', status: 'completed', detail: 'Sample structure check.' },
      { id: 'yara', name: 'YARA Pattern Rules', status: yaraStatus, detail: 'Sample YARA status; rule-based checks are limited and do not prove safety.' }
    ]
  });
  const SAMPLES = {
    'No threats': { ...base, status: 'no_detection', risk_level: 'LOW', risk_score: 10, indicators: [], coverage: sampleCov() },
    'Suspicious': { ...base, status: 'warnings_found', partial_result: true, risk_level: 'MEDIUM', risk_score: 55, coverage: sampleCov('warning_found'), indicators: [{ severity: 'medium', title: 'File contains macros', evidence: 'Hidden commands may run if you enable content.' }, { severity: 'medium', title: 'Suspicious text pattern', evidence: 'Rule matched: Suspicious_PowerShell_Words' }] },
    'Threat': { ...base, status: 'threat_detected', risk_level: 'CRITICAL', risk_score: 90, coverage: sampleCov('warning_found'), indicators: [{ severity: 'high', title: 'Hash matches a listed malware sample', evidence: 'Example MalwareBazaar hash match (sample data)' }, { severity: 'high', title: 'File type does not match its name', evidence: 'Name says .pdf, contents look like EXE' }] },
    'Could not scan': { ...base, status: 'inconclusive', partial_result: true, inconclusive_reason: 'ENGINE_UNAVAILABLE', risk_level: 'UNDETERMINED', risk_score: null, coverage: sampleCov('unavailable'), indicators: [] },
    'Error': null
  };
  const bar = document.createElement('div'); bar.className = 'preview-bar';
  bar.innerHTML = '<span>DESIGN PREVIEW · sample data, not a real scan</span>' + Object.keys(SAMPLES).map(k => `<button type="button">${escapeHTML(k)}</button>`).join('');
  document.body.appendChild(bar);
  bar.addEventListener('click', e => {
    const k = e.target.closest('button')?.textContent; if (!k) return;
    const kind = { url: 'URL', apk: 'APK', qr: 'QR' }[state.route] || 'FILE';
    if (!['file', 'url', 'apk', 'qr'].includes(state.route)) navigate('file');
    setTimeout(() => SAMPLES[k] ? renderResult(kind, { ...SAMPLES[k], target_type: kind }) : renderResultError(kind), 450);
  });
}

function setAccountMode(mode, { preserveNotice = false } = {}) {
  state.accountMode = mode;
  const registering = mode === 'register';
  $('#loginTab').classList.toggle('active', !registering);
  $('#registerTab').classList.toggle('active', registering);
  $('#loginTab').setAttribute('aria-selected', String(!registering));
  $('#registerTab').setAttribute('aria-selected', String(registering));
  $('#confirmPasswordWrap').hidden = !registering;
  $('#accountUsernameWrap').hidden = !registering;
  $('#accountUsername').required = registering;
  $('#accountEmail').name = registering ? 'email' : 'identifier';
  $('#accountEmail').type = registering ? 'email' : 'text';
  $('#accountEmail').autocomplete = registering ? 'email' : 'username';
  $('#accountEmail').placeholder = registering ? 'you@example.com' : 'you@example.com or username';
  $('#accountIdentifierLabel').textContent = registering ? 'Email address' : 'Email or username';
  $('#forgotPasswordLink').hidden = registering;
  $('#passwordResetFlow').hidden = true;
  $('#registrationVerifyFlow').hidden = true;
  $('#accountForm').hidden = false;
  state.pendingRegistrationEmail = '';
  $('#accountConfirmPassword').required = registering;
  $('#accountPassword').autocomplete = registering ? 'new-password' : 'current-password';
  $('#accountSubmitButton').innerHTML = `${registering ? 'Create account' : 'Login'} <span>→</span>`;
  $('#accountError').hidden = true;
  if (!preserveNotice && $('#accountNotice')) { $('#accountNotice').textContent = ''; $('#accountNotice').hidden = true; }
}
function setFormError(id, message) {
  const el = $(id); if (!el) return;
  el.textContent = message || ''; el.hidden = !message;
}
function setFormNotice(id, message) {
  const el = $(id); if (!el) return;
  el.textContent = message || ''; el.hidden = !message;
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
[$('#loginTab'), $('#registerTab')].forEach((tab, idx, list) => {
  tab?.addEventListener('keydown', event => {
    if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
      event.preventDefault();
      const target = event.key === 'Home' ? list[0] : event.key === 'End' ? list[1] : list[(idx + 1) % list.length];
      setAccountMode(target.id === 'registerTab' ? 'register' : 'login');
      target.focus();
    }
  });
});
$('#backToLoginButton')?.addEventListener('click', () => {
  $('#passwordResetFlow').hidden = true;
  $('#accountForm').hidden = false;
  setAccountMode('login');
  $('#accountEmail').focus();
});

function showPasswordResetStep(step) {
  $$('[data-reset-step]').forEach(form => { form.hidden = Number(form.dataset.resetStep) !== step; });
  $('#resetPasswordEmailLabel').textContent = $('#resetEmail').value.trim();
}
$('#forgotPasswordLink').addEventListener('click', () => {
  const identifier = $('#accountEmail').value.trim();
  $('#resetEmail').value = validEmail(identifier) ? identifier : '';
  $('#accountForm').hidden = true;
  $('#passwordResetFlow').hidden = false;
  setFormNotice('#accountNotice', '');
  setFormError('#accountError', '');
  $('#resetRequestNotice').hidden = true;
  $('#resetContinueToOtpButton').hidden = true;
  showPasswordResetStep(1);
  $('#resetEmail').focus();
});
$('#resetOtp').addEventListener('input', event => { event.currentTarget.value = event.currentTarget.value.replace(/\D/g, '').slice(0, 6); });
$('#registrationOtp').addEventListener('input', event => { event.currentTarget.value = event.currentTarget.value.replace(/\D/g, '').slice(0, 6); });
$('#deleteAccountOtp').addEventListener('input', event => { event.currentTarget.value = event.currentTarget.value.replace(/\D/g, '').slice(0, 6); });
$('#resetRequestForm').addEventListener('submit', async event => {
  event.preventDefault();
  const email = $('#resetEmail').value.trim(), button = $('#resetRequestButton');
  setFormError('#resetRequestError', '');
  if (!validEmail(email)) { setFormError('#resetRequestError', 'Enter a valid email address.'); return; }
  button.disabled = true; button.textContent = 'Sending…';
  try {
    const data = await apiRequest('/api/forgot-password', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email }) });
    $('#resetRequestNotice').textContent = data.message || 'A reset code was sent to your registered email address.';
    $('#resetRequestNotice').hidden = false;
    $('#resetOtp').value = data.dev_otp || '';
    $('#resetContinueToOtpButton').hidden = false;
  } catch (err) { setFormError('#resetRequestError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Request reset code'; }
});
$('#resetContinueToOtpButton').addEventListener('click', () => {
  showPasswordResetStep(2);
  $('#resetOtp').focus();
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
    setAccountMode('login', { preserveNotice: true });
    $('#accountEmail').value = email;
    $('#accountPassword').value = '';
    $('#accountConfirmPassword').value = '';
    $('#resetOtp').value = '';
    $('#resetNewPassword').value = '';
    $('#resetConfirmPassword').value = '';
    setFormNotice('#accountNotice', 'Password updated. Please log in with your new password.');
    toast('Password updated, please log in');
  } catch (err) { setFormError('#resetPasswordError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Reset password'; }
});
$('#accountForm').addEventListener('submit', async event => {
  event.preventDefault();
  setFormNotice('#accountNotice', '');
  if (!capabilities.accounts) {
    setFormError('#accountError', 'Accounts are disabled in this static demo without a persistent backend.');
    return;
  }
  const identifier = $('#accountEmail').value.trim(), email = identifier, password = $('#accountPassword').value;
  const username = $('#accountUsername').value.trim();
  const registering = state.accountMode === 'register', button = $('#accountSubmitButton');
  if (registering) {
    state.pendingRegistrationEmail = '';
  }
  setFormError('#accountError', '');
  if (registering && !validEmail(email)) { setFormError('#accountError', 'Enter a valid email address.'); return; }
  if (!registering && !identifier) { setFormError('#accountError', 'Enter your email address or username.'); return; }
  if (registering && !/^[A-Za-z][A-Za-z0-9_]{2,31}$/.test(username)) { setFormError('#accountError', 'Username must be 3–32 characters, start with a letter, and use only letters, numbers, or underscores.'); return; }
  if (registering && ['admin','support','root','nexguard','system','help','api','null','undefined'].includes(username.toLowerCase())) { setFormError('#accountError', 'That username is reserved. Choose another one.'); return; }
  if (password.length < 8) { setFormError('#accountError', 'Password must be at least 8 characters.'); return; }
  if (registering && $('#accountConfirmPassword').value !== password) { setFormError('#accountError', 'Passwords do not match.'); return; }
  button.disabled = true;
  button.textContent = registering ? 'Creating account…' : 'Logging in…';
  try {
    if (registering) {
      const result = await apiRequest('/api/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, email, password }) });
      if (result.code_sent !== true) { setFormError('#accountError', 'The server did not confirm delivery of a verification code. Please try again.'); return; }
      state.pendingRegistrationEmail = email;
      $('#registrationEmailLabel').textContent = email;
      $('#accountPassword').value = ''; $('#accountConfirmPassword').value = '';
      $('#registrationVerifyFlow').hidden = false;
      $('#accountForm').hidden = true;
      setFormNotice('#registrationNotice', result.message);
      setFormError('#registrationError', '');
      $('#registrationOtp').focus();
    } else {
      const d = await apiRequest('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ identifier, password }) });
      const user = d.user || d;
      state.accountRevision++;
      state.user = { email: user.email || email, username: user.username || '', name: user.username || user.email || email };
      renderAccount();
      try { await loadServerHistory(); } catch { /* login remains successful if history refresh is unavailable */ }
      toast('You are logged in.');
      navigate('history');
    }
  } catch (err) {
    const message = friendlyError(err); setFormError('#accountError', message); if (!err.network) toast(message);
  } finally { button.disabled = false; button.innerHTML = `${state.accountMode === 'register' ? 'Create account' : 'Login'} <span>→</span>`; }
});

$('#registrationVerifyForm').addEventListener('submit', async event => {
  event.preventDefault();
  const otp = $('#registrationOtp').value.trim(), button = $('#registrationVerifyButton');
  setFormError('#registrationError', '');
  if (!/^\d{6}$/.test(otp)) { setFormError('#registrationError', 'Enter the 6-digit code.'); return; }
  button.disabled = true; button.textContent = 'Verifying…';
  try {
    const result = await apiRequest('/api/register/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: state.pendingRegistrationEmail, otp }) });
    $('#registrationVerifyFlow').hidden = true;
    $('#registrationOtp').value = '';
    state.pendingRegistrationEmail = '';
    state.accountRevision++;
    state.user = { email: result.email, username: result.username, name: result.username || result.email };
    renderAccount();
    try { await loadServerHistory(); } catch { /* account creation remains successful */ }
    setFormNotice('#accountNotice', 'Thank you! Your account has been registered successfully.');
    toast('Thank you! Your account has been registered successfully.');
  } catch (err) { setFormError('#registrationError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Verify and create account'; }
});

$('#registrationResendButton').addEventListener('click', async event => {
  const button = event.currentTarget;
  setFormError('#registrationError', ''); button.disabled = true; button.textContent = 'Sending…';
  try {
    const result = await apiRequest('/api/register/resend', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: state.pendingRegistrationEmail }) });
    if (result.code_sent !== true) throw new Error('The server did not confirm delivery of a new verification code.');
    setFormNotice('#registrationNotice', result.message || 'A new verification code was sent.');
  } catch (err) { setFormError('#registrationError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Send a new code'; }
});

$('#registrationBackButton').addEventListener('click', () => {
  $('#registrationVerifyFlow').hidden = true;
  $('#accountForm').hidden = false;
  $('#registrationOtp').value = '';
  state.pendingRegistrationEmail = '';
  setFormError('#registrationError', '');
  $('#accountEmail').focus();
});

$('#requestDeleteAccountButton').addEventListener('click', async event => {
  const button = event.currentTarget;
  setFormError('#deleteAccountError', '');
  $('#deleteAccountForm').hidden = false;
  $('#deleteAccountOtp').disabled = true;
  $('#confirmDeleteAccountButton').disabled = true;
  setFormNotice('#deleteAccountNotice', 'Requesting a one-time code for the email address on your account…');
  button.disabled = true; button.textContent = 'Sending code…';
  try {
    const result = await apiRequest('/api/account/delete/request', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    $('#deleteAccountForm').hidden = false;
    setFormNotice('#deleteAccountNotice', result.message || 'A code was sent to the email address on your account.');
    $('#deleteAccountOtp').disabled = false;
    $('#confirmDeleteAccountButton').disabled = false;
    $('#deleteAccountOtp').focus();
  } catch (err) {
    setFormNotice('#deleteAccountNotice', '');
    setFormError('#deleteAccountError', friendlyError(err));
    $('#deleteAccountForm').hidden = false;
    $('#deleteAccountOtp').disabled = true;
    $('#confirmDeleteAccountButton').disabled = true;
  }
  finally { button.disabled = false; button.textContent = 'Request deletion code'; }
});

$('#deleteAccountForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (!window.confirm('Permanently delete your account and its account-linked data? This cannot be undone.')) return;
  const button = $('#confirmDeleteAccountButton'), otp = $('#deleteAccountOtp').value.trim();
  setFormError('#deleteAccountError', '');
  if (!/^\d{6}$/.test(otp)) { setFormError('#deleteAccountError', 'Enter the 6-digit code.'); return; }
  button.disabled = true; button.textContent = 'Deleting…';
  try {
    const result = await apiRequest('/api/account/delete/confirm', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ otp }) });
    state.accountRevision++; state.user = null; state.history.length = 0;
    $('#deleteAccountForm').reset(); $('#deleteAccountForm').hidden = true;
    renderAccount(); navigate('account'); toast(result.message || 'Your account was deleted.');
  } catch (err) { setFormError('#deleteAccountError', friendlyError(err)); }
  finally { button.disabled = false; button.textContent = 'Permanently delete account'; }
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
      Object.assign(capabilities, health.capabilities, { capabilitiesConfirmed: true });
      applyCapabilitiesUI();
    } else {
      Object.assign(capabilities, {
        capabilitiesConfirmed: false,
        fileScan: false,
        apkScan: false,
        qrImageUpload: false,
        maxUploadMb: 0,
      });
      applyCapabilitiesUI();
      const banner = $('#deploymentCapabilityBanner');
      if (banner) {
        banner.hidden = false;
        banner.innerHTML = '<span class="note-mark">!</span><p><strong>Could not confirm upload limits:</strong> The connected scanning service gave an answer we did not expect, so we can\'t confirm the current upload size limit. Please restart NexGuard\'s scanning service.</p>';
      }
    }
  } catch {
    Object.assign(capabilities, {
      capabilitiesConfirmed: false,
      fileScan: false,
      apkScan: false,
      qrImageUpload: false,
      maxUploadMb: 0,
    });
    applyCapabilitiesUI();
    const banner = $('#deploymentCapabilityBanner');
    if (banner) {
      const isCrossOriginLocal = location.protocol === 'file:' || location.origin !== API_BASE;
      banner.hidden = false;
      banner.innerHTML = isCrossOriginLocal
        ? '<span class="note-mark">!</span><p><strong>This page and the scanning service don\'t match up:</strong> Your browser is blocking this request for security reasons. Open NexGuard from the same address its scanning service is running on.</p>'
        : '<span class="note-mark">!</span><p><strong>Can\'t reach the NexGuard scanning service:</strong> Make sure it is running on your computer, then reload this page.</p>';
    }
    state.user = null;
    renderAccount();
    return;
  }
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
  state.user = user ? { email: user.email, username: user.username || '', name: user.username || user.email } : null;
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
  setFormNotice('#supportNotice', '');
  if (!state.user) {
    const msg = 'Please log in or create an account to send a support request.';
    setFormError('#supportError', msg);
    toast(msg);
    $('#accountNavButton')?.click();
    return;
  }
  if (!capabilities.support) {
    setFormError('#supportError', 'Sending support messages is turned off on this preview.');
    return;
  }
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  if (hasSensitiveSecret($('#supportName').value, $('#supportTopic').value, $('#supportMessage').value)) {
    showSecretRedactionError('#supportError', 'Do not include passwords, PINs, OTPs, CVVs, or card numbers in support messages.', () => {
      $('#supportMessage').value = redactSensitiveText($('#supportMessage').value);
    });
    return;
  }
  const button = $('#supportSubmitButton'); button.disabled = true; button.textContent = 'Sending…';
  setFormError('#supportError', '');
  const payload = Object.fromEntries(new FormData(form).entries());
  try {
    const res = await apiRequest('/api/support', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    form.reset();
    const attached = res?.attached_scan
      ? ` Attached scan: ${res.attached_scan.scan_id} · ${res.attached_scan.target_type} · ${res.attached_scan.status} · Risk ${res.attached_scan.risk_level}.`
      : '';
    setFormNotice('#supportNotice', `${res?.message || 'Your support request was received.'}${attached}`);
    toast(res?.email_delivery === 'sent' ? 'Support request saved; email copy sent to NexGuard.' : 'Support request saved; email copy could not be sent.');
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
  const owned = state.user ? state.history.filter(item => item.scanId) : [];
  base.textContent = !state.user
    ? 'Sign in to attach a saved scan'
    : (owned.length ? 'None (user claims only — no NexGuard scan linked)' : 'No saved scans yet — run a scan first to attach one');
  sel.appendChild(base);
  owned.forEach(item => {
    const opt = document.createElement('option');
    opt.value = item.scanId;
    opt.textContent = `${item.scanId} · ${item.type} · ${item.name} (${item.status})`;
    sel.appendChild(opt);
  });
  if (owned.some(item => item.scanId === prev)) sel.value = prev;
  sel.disabled = false;
  if (hint) {
    hint.textContent = state.user
      ? (owned.length ? 'Selecting a scan adds verified NexGuard findings in Section 2 separately from your claims.' : 'No saved scans on your account yet. Run a scan first if you want to attach one.')
      : 'Please log in or create an account to submit a report and attach a saved scan.';
  }
}
function populateSupportScanOptions() {
  const sel = $('#supportLinkedScan');
  const hint = $('#supportLinkedScanHint');
  if (!sel) return;
  const prev = sel.value;
  sel.replaceChildren();
  const none = document.createElement('option');
  none.value = '';
  const owned = state.user ? state.history.filter(item => item.scanId) : [];
  none.textContent = !state.user
    ? 'Sign in to attach a saved scan'
    : (owned.length ? 'No scan attached' : 'No saved scans yet — run a scan first to attach one');
  sel.appendChild(none);
  owned.forEach(item => {
    const option = document.createElement('option');
    option.value = item.scanId;
    option.textContent = `${item.scanId} · ${item.targetType || item.type} · ${item.rawStatus || item.status} · ${item.riskLevel || 'UNDETERMINED'}`;
    sel.appendChild(option);
  });
  if (owned.some(item => item.scanId === prev)) sel.value = prev;
  sel.disabled = false;
  if (hint) hint.textContent = state.user
    ? (owned.length ? 'The selected scan ID, target type, recorded verdict, and risk level will be included with your message.' : 'No saved scans yet. Run a scan first if you want to attach one.')
    : 'Please log in or create an account to send a support message or attach a saved scan.';
}
$('#supportLinkedScan')?.addEventListener('change', event => {
  const selected = state.history.find(item => item.scanId === event.currentTarget.value);
  const hint = $('#supportLinkedScanHint');
  if (hint && selected) {
    hint.textContent = `Attached: ${selected.scanId} · ${selected.targetType || selected.type} · ${selected.rawStatus || selected.status} · Risk ${selected.riskLevel || 'UNDETERMINED'}. This is a stored NexGuard result, not verification of your support claim.`;
  } else if (hint) {
    populateSupportScanOptions();
  }
});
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
    <ul class="complaint-channel-list">${(channels || []).map(ch => {
      const safeUrl = safeHttpUrl(ch.url);
      return `<li><strong>${escapeHTML(ch.name)}</strong>${safeUrl ? ` — <a class="text-link" href="${escapeHTML(safeUrl)}" target="_blank" rel="noopener noreferrer">Open official portal ↗</a>` : ''}<br>${escapeHTML(ch.note)}</li>`;
    }).join('')}</ul>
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
    if (!state.user) {
      const msg = 'Please log in or create an account to submit a report.';
      setFormError('#complaintReviewError', msg);
      toast(msg);
      $('#accountNavButton')?.click();
      return;
    }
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
      showComplaintResult(result.complaint, result.tracking_token, editedDraft, result.email_delivery);
      pendingComplaintPayload = null;
    } catch (err) {
      const message = friendlyError(err); setFormError('#complaintReviewError', message); if (!err.network) toast(message);
    } finally {
      if (saveBtn.isConnected) { saveBtn.disabled = false; saveBtn.textContent = 'Save private draft & get tracking code'; }
    }
  });
  el.scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'nearest' });
}
function showComplaintResult(complaint, trackingToken = '', editedDraft = '', emailDelivery = '') {
  const el = $('#complaintResult');
  const guidance = complaint.guidance || COMPLAINT_CATEGORY_GUIDANCE[complaint.category] || COMPLAINT_CATEGORY_GUIDANCE.other;
  const userClaims = complaint.user_claims || {};
  const timeline = (complaint.timeline || []).map(item => `<li><strong>${escapeHTML(COMPLAINT_STATUS_LABELS[item.status] || item.status)}</strong><span>${escapeHTML(new Date(item.created_at).toLocaleString())}</span>${item.note ? `<p>${escapeHTML(item.note)}</p>` : ''}</li>`).join('');
  el.hidden = false;
  el.innerHTML = `<div class="panel-heading"><div><p class="eyebrow">COMPLAINT ${escapeHTML(complaint.reference)}</p><h3>${escapeHTML(COMPLAINT_STATUS_LABELS[complaint.status] || complaint.status)}</h3></div><span class="step-chip">${escapeHTML(complaint.category.replaceAll('_', ' '))}</span></div>
    <p class="form-success" role="status">${emailDelivery === 'sent' ? 'Your report was saved and an email copy was sent to the NexGuard team.' : emailDelivery === 'failed' ? 'Your report was saved, but the email copy could not be sent to the team.' : 'Your report was received and saved.'} Review your editable draft before submitting it to an official service.</p>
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
  if (!state.user) {
    const msg = 'Please log in or create an account to submit a report.';
    setFormError('#complaintError', msg);
    toast(msg);
    $('#accountNavButton')?.click();
    return;
  }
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
    setFormError('#trackError', 'Tracking reports is turned off on this preview.');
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
        toast('Complaint status updated.');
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


renderHistory();
showRoute(readHashRoute(), false).then(() => {
  if (state.route === 'home') heroVisual.start();
  runReveal(shownPage);
  scrollToPageTarget(readHashSubtarget());
});
restoreAccount();

/* ---- QR Code Scanner (browser-only image decoding + device camera) ---- */
const QR_IMAGE_EXTENSIONS = new Set(['PNG', 'JPG', 'JPEG', 'WEBP', 'GIF', 'BMP']);
const QR_MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const QR_IMAGE_ERROR_TEXT = {
  DECODER_UNAVAILABLE: 'This browser does not have a QR decoder available. Update the browser or type the link into URL Scanner.',
  IMAGE_UNREADABLE: 'This image could not be decoded. Try a clear PNG, JPG, WEBP, GIF, or BMP image.',
  IMAGE_TOO_LARGE: 'The image dimensions are too large for safe browser decoding. Crop it around the QR code and try again.',
  MULTIPLE_CODES: 'This image contains multiple QR codes. Crop it so only one code is visible.',
  NO_CODE: 'No QR code was found. Try a sharper image with the full code in frame.'
};

function resetQrSelection(message) {
  state.chosenQr = null;
  if ($('#qrInput')) $('#qrInput').value = '';
  if ($('#qrFileSummary')) $('#qrFileSummary').hidden = true;
  if ($('#qrResult')) $('#qrResult').hidden = true;
  if (message) toast(message);
}
function handleQrFile(file) {
  if (!file) return;
  if (!capabilities.capabilitiesConfirmed) {
    resetQrSelection('QR scan capability could not be confirmed from the backend yet.');
    return;
  }
  if (!capabilities.qrScan) {
    resetQrSelection('QR checks need a configured NexGuard backend.');
    return;
  }
  if (file.size <= 0) {
    resetQrSelection('The selected QR image is empty (0 bytes).');
    return;
  }
  const qrLimitMb = Number(capabilities.qrMaxUploadMb) || 5;
  const qrLimitBytes = qrLimitMb * 1024 * 1024;
  if (file.size > qrLimitBytes) {
    resetQrSelection(`QR image exceeds the ${qrLimitMb} MB browser decoding limit (${formatSize(file.size)}).`);
    return;
  }
  const ext = getExtension(file.name);
  if (!QR_IMAGE_EXTENSIONS.has(ext)) {
    resetQrSelection('Select a valid QR image (PNG, JPG, WEBP, GIF, or BMP).');
    return;
  }
  state.chosenQr = file;
  $('#qrFileSummary').hidden = false;
  $('#qrSelectedName').textContent = file.name;
  $('#qrSelectedDetails').textContent = `${ext} image · ${formatSize(file.size)}`;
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
  if (!capabilities.capabilitiesConfirmed || !capabilities.qrScan) {
    renderResultError('QR', 'QR checks need a confirmed backend.', { error_code: 'QR_BACKEND_UNAVAILABLE' });
    return;
  }
  let source = null;
  let objectUrl = '';
  try {
    if (typeof createImageBitmap === 'function') {
      source = await createImageBitmap(blob);
    } else {
      objectUrl = URL.createObjectURL(blob);
      source = new Image();
      source.src = objectUrl;
      await source.decode();
    }
    const decoded = await window.NexGuardQrDecoder.decodeQr(source);
    if (!decoded.ok) {
      renderResultError('QR', QR_IMAGE_ERROR_TEXT[decoded.error] || QR_IMAGE_ERROR_TEXT.IMAGE_UNREADABLE,
        { error_code: decoded.error });
      return;
    }
    await submitQrContent(decoded.content, 'browser_image', filename);
  } catch {
    renderResultError('QR', QR_IMAGE_ERROR_TEXT.IMAGE_UNREADABLE, { error_code: 'IMAGE_UNREADABLE' });
  } finally {
    if (typeof source?.close === 'function') source.close();
    if (objectUrl) URL.revokeObjectURL(objectUrl);
  }
}

async function submitQrContent(content, source, historyLabel = 'QR code') {
  if (state.busy) return;
  setBusyUI(true);
  const el = $('#qrResult');
  el.hidden = false; el.dataset.tone = 'idle';
  el.innerHTML = '<div class="rp-busy" role="status" aria-live="polite"><div class="rp-spinner" aria-hidden="true"></div><div><h2>Checking decoded QR…</h2><p>Only the decoded text is sent for analysis. NexGuard never opens extracted links.</p></div></div>';
  try {
    const data = await apiRequest('/api/scan/qr', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        content,
        source,
        allow_external_lookups: true
      })
    });
    renderResult('QR', data);
    if (state.user && data.scan_id) { try { await loadServerHistory(); } catch { /* optional */ } }
    else addHistory(data.target_name || historyLabel, 'QR', historyStatusForScan(data), data.risk_level, {
      externalConsented: data.external_lookups ? Boolean(data.external_lookups.consented) : null
    });
  } catch (err) {
    renderResultError('QR', friendlyError(err), err);
  } finally {
    setBusyUI(false);
  }
}

$('#scanQrImageButton')?.addEventListener('click', async () => {
  if (!capabilities.capabilitiesConfirmed || !capabilities.qrScan) {
    toast('QR checks need a confirmed backend.');
    return;
  }
  if (!state.chosenQr) { toast('Choose a QR image or scan with your camera first.'); return; }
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
  if (!capabilities.capabilitiesConfirmed || !capabilities.qrScan) {
    toast('QR scanning requires a configured NexGuard backend.');
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    toast('Camera access is not supported in this browser. Select a QR image instead.');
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
    toast('Could not access camera. Check permissions or select a QR image.');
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

  const decoded = await window.NexGuardQrDecoder.decodeQr(canvas);
  if (!decoded.ok) {
    renderResultError('QR', QR_IMAGE_ERROR_TEXT[decoded.error] || QR_IMAGE_ERROR_TEXT.IMAGE_UNREADABLE,
      { error_code: decoded.error });
    return;
  }
  stopQrCamera();
  submitQrContent(decoded.content, 'browser_camera', 'Camera QR');
});

/* ---- Feedback Quality Dashboard ---- */
async function loadFeedbackDashboard() {
  const btn = $('#refreshFeedbackButton');
  if (!capabilities.feedback) {
    const bars = $('#feedbackCategoryBars');
    if (bars) bars.innerHTML = '<p class="muted-copy">Feedback quality metrics require a live NexGuard backend with persistent storage.</p>';
    return;
  }
  if (btn) { btn.disabled = true; btn.textContent = 'Refreshing…'; }
  try {
    const data = await apiRequest('/api/feedback/summary');
    $('#fbTotalCount').textContent = String(data.total || 0);
    const byCat = Object.fromEntries((data.categories || []).map(c => [c.category, c]));
    $('#fbHelpfulCount').textContent = String(byCat.helpful_report?.count || 0);
    $('#fbFalsePositiveCount').textContent = String(byCat.false_positive?.count || 0);
    $('#fbFalseNegativeCount').textContent = String(byCat.false_negative?.count || 0);

    const bars = $('#feedbackCategoryBars');
    if (bars) {
      bars.innerHTML = (data.categories || []).map(c => {
        const cnt = Number(c.count) || 0;
        const pct = Math.max(0, Math.min(100, Number(c.percentage) || 0));
        return `
        <div class="feedback-bar-row">
          <div class="feedback-bar-head"><span>${escapeHTML(FEEDBACK_LABELS[c.category] || c.category)}</span><strong>${cnt} (${pct}%)</strong></div>
          <div class="feedback-track"><span style="width:${pct}%"></span></div>
        </div>
      `;
      }).join('');
    }
    const recent = $('#feedbackRecentList');
    if (recent) recent.textContent = 'Individual feedback notes are private and are not shown here. This dashboard displays aggregate category counts only.';
  } catch (err) {
    toast(friendlyError(err));
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Refresh'; }
  }
}

$('#refreshFeedbackButton')?.addEventListener('click', loadFeedbackDashboard);
