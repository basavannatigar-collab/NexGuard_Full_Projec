/* NexGuard motion layer v3 (sits on top of app.js; touches no scan logic) */
(() => {
  'use strict';
  const RM = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  let LITE = false; const subs = []; let q = 0;
  const tick = () => { if (!q) q = requestAnimationFrame(() => { q = 0; subs.forEach(f => f()); }); };
  addEventListener('scroll', tick, { passive: true }); addEventListener('resize', tick);

  function stars() {   // drifting network of stars; red "malware" dots turn amber when the cursor-scanner touches them
    const c = document.createElement('canvas'); c.className = 'fx-stars'; c.setAttribute('aria-hidden', 'true'); document.body.prepend(c);
    const x = c.getContext('2d'); let w, h, P = [], R = [], mx = -9e3, my = -9e3, raf = 0, last = 0;
    const size = () => { const d = Math.min(devicePixelRatio || 1, 1.5); w = innerWidth; h = innerHeight; c.width = w * d; c.height = h * d; x.setTransform(d, 0, 0, d, 0, 0);
      P = Array.from({ length: Math.min(46, Math.round(w * h / 30000)) }, () => ({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - .5) * .14, vy: (Math.random() - .5) * .14, r: Math.random() * 1.4 + .4, z: Math.random() * .8 + .2, p: Math.random() * 6.3, bad: Math.random() < .08, ok: 0 })); };
    const draw = () => { x.clearRect(0, 0, w, h); const n = LITE ? 40 : P.length;
      for (let i = 0; i < n; i++) { const p = P[i]; p.x += p.vx; p.y += p.vy; p.p += .03;
        if (p.x < -10) p.x = w + 10; else if (p.x > w + 10) p.x = -10; if (p.y < -10) p.y = h + 10; else if (p.y > h + 10) p.y = -10;
        const dx = p.x - mx, dy = p.y - my, near = dx * dx + dy * dy < 19600;
        if (p.bad && !p.ok && near) { p.ok = 1; R.push({ x: p.x, y: p.y, t: 0 }); }
        if (!LITE) { for (let j = i + 1; j < n; j++) { const o = P[j], ax = p.x - o.x, ay = p.y - o.y, d = ax * ax + ay * ay; if (d < 12100) { x.strokeStyle = 'rgba(76,201,240,' + ((1 - d / 12100) * .16).toFixed(3) + ')'; x.beginPath(); x.moveTo(p.x, p.y); x.lineTo(o.x, o.y); x.stroke(); } }
          if (near) { x.strokeStyle = 'rgba(124,108,255,' + (.35 * (1 - Math.sqrt(dx * dx + dy * dy) / 140)).toFixed(3) + ')'; x.beginPath(); x.moveTo(p.x, p.y); x.lineTo(mx, my); x.stroke(); } }
        x.globalAlpha = (.4 + .6 * Math.abs(Math.sin(p.p))) * p.z; x.fillStyle = p.bad && !p.ok ? '#e5484d' : p.ok ? '#7c6cff' : '#a6b5c7';
        x.beginPath(); x.arc(p.x, p.y, p.bad ? p.r + .6 : p.r, 0, 6.283); x.fill(); }
      x.globalAlpha = 1; if (!LITE) for (let k = R.length - 1; k >= 0; k--) { const r = R[k]; r.t += .03; if (r.t >= 1) { R.splice(k, 1); continue; } x.strokeStyle = 'rgba(124,108,255,' + (1 - r.t).toFixed(2) + ')'; x.beginPath(); x.arc(r.x, r.y, r.t * 42, 0, 6.283); x.stroke(); } };
    const loop = t => { if (t - last > 30) { last = t; draw(); } raf = document.hidden ? 0 : requestAnimationFrame(loop); };
    size(); addEventListener('resize', () => { size(); if (RM) draw(); });
    addEventListener('pointermove', e => { mx = e.clientX; my = e.clientY; }, { passive: true }); document.addEventListener('pointerleave', () => { mx = my = -9e3; });
    if (RM) return draw(); document.addEventListener('visibilitychange', () => { if (!document.hidden && !raf) raf = requestAnimationFrame(loop); }); raf = requestAnimationFrame(loop);
  }

  function carousel() {   // 3D carousel: scroll flips the cards; arrows, dots, keys, swipe and click also work
    const r = $('#fxCar'); if (!r) return;
    const cards = $$('.fx-card', r), dots = $$('.fx-dot'), cnt = $('#fxCnt'), N = cards.length; let a = 0, moved = false, sx = null, si = -1;
    const go = n => { a = (n + N) % N;
      cards.forEach((c, i) => { let o = i - a; if (o > N / 2) o -= N; if (o < -N / 2) o += N; c.style.setProperty('--o', o); c.style.setProperty('--a', Math.abs(o)); c.classList.toggle('on', o === 0); c.setAttribute('aria-hidden', o !== 0); });
      dots.forEach((d, i) => d.classList.toggle('on', i === a)); cnt.textContent = (a + 1) + ' of ' + N; };
    cards.forEach((c, i) => c.addEventListener('click', () => { if (!moved) go(i); }));
    dots.forEach((d, i) => d.addEventListener('click', () => go(i)));
    $('#fxPrev').addEventListener('click', () => go(a - 1)); $('#fxNext').addEventListener('click', () => go(a + 1));
    r.addEventListener('keydown', e => { if (e.key === 'ArrowLeft') go(a - 1); if (e.key === 'ArrowRight') go(a + 1); });
    r.addEventListener('pointerdown', e => { sx = e.clientX; moved = false; });
    r.addEventListener('pointerup', e => { if (sx === null) return; const d = e.clientX - sx; sx = null; if (Math.abs(d) > 50) { moved = true; go(a + (d < 0 ? 1 : -1)); } });
    r.addEventListener('pointermove', e => { const c = e.target.closest('.fx-card'); if (!c) return; const b = c.getBoundingClientRect();
      c.style.setProperty('--mx', ((e.clientX - b.left) / b.width * 100).toFixed(1) + '%'); c.style.setProperty('--my', ((e.clientY - b.top) / b.height * 100).toFixed(1) + '%'); }, { passive: true });
    const sc = $('#fxScroll');
    if (sc) subs.push(() => { const span = sc.offsetHeight - innerHeight; if (span <= 0) return; const p = Math.min(.999, Math.max(0, -sc.getBoundingClientRect().top / span)), i = Math.floor(p * N); if (i !== si) { si = i; go(i); } });
    go(0);
  }

  function wire() {   // glowing wire draws down the page and lights each step
    const s = $('#fxWire'); if (!s) return; const l = $('.fx-wire-l', s), st = $$('.fx-step', s);
    subs.push(() => { const r = l.getBoundingClientRect(), vh = innerHeight; if (r.height <= 0) return;
      l.style.setProperty('--wp', Math.min(1, Math.max(0, (vh * .6 - r.top) / r.height)).toFixed(3));
      st.forEach(e => e.classList.toggle('on', e.getBoundingClientRect().top < vh * .72)); });
  }

  function watchdog() {   // if this PC drops below ~40 fps, switch to a lighter look automatically
    if (RM) return; let n = 0, t0 = 0, sum = 0;
    const f = t => { if (t0) { sum += t - t0; n++; } t0 = t; if (n < 90) requestAnimationFrame(f); else if (sum / n > 24) { LITE = true; document.body.classList.add('fx-lite'); } };
    setTimeout(() => requestAnimationFrame(f), 2500);
  }

  function laser() {                                   // moving light bar while a /api/scan request is in flight
    if (!window.fetch) return; const b = document.createElement('div'); b.className = 'fx-laser'; document.body.append(b);
    const orig = window.fetch.bind(window); let n = 0;
    window.fetch = (i, o) => { const u = typeof i === 'string' ? i : (i && i.url) || '', scan = u.includes('/api/scan/');
      if (scan) { n++; b.classList.add('on'); document.body.classList.add('fx-scanning'); }
      return orig(i, o).finally(() => { if (scan && --n <= 0) { n = 0; b.classList.remove('on'); document.body.classList.remove('fx-scanning'); } }); };
  }

  function heroPause() {                               // stop the hero canvas while it is scrolled out of view
    const h = $('.home-hero'); if (!h || typeof heroVisual === 'undefined') return;
    new IntersectionObserver(e => { if (e[0].isIntersecting) { if ($('#page-home').classList.contains('active')) heroVisual.start(); } else heroVisual.stop(); }).observe(h);
  }

  function results() {                                 // risk-score count-up + "scan complete" shield on every result card
    $$('#fileResult, #urlResult, #apkResult, #qrResult').forEach(el => new MutationObserver(m => {
      if (RM || m.every(r => [...r.addedNodes].every(n => n.classList && [...n.classList].some(k => k.startsWith('fx-'))))) return;
      const b = $('.rp-ring b', el); if (!b) return; const to = parseInt(b.textContent, 10);
      if (!isNaN(to)) { const t0 = performance.now(), f = now => { const k = Math.min(1, (now - t0) / 1100); b.textContent = Math.round(to * (1 - Math.pow(1 - k, 3))); if (k < 1) requestAnimationFrame(f); }; b.textContent = 0; requestAnimationFrame(f); }
      const d = document.createElement('div'); d.className = 'fx-done'; d.setAttribute('aria-hidden', 'true');
      d.innerHTML = '<svg viewBox="0 0 120 120"><path d="M60 8 100 24v32c0 28-18 46-40 56C38 102 20 84 20 56V24Z"/><path class="c" d="' + (el.dataset.tone === 'ok' ? 'M40 62l14 14 28-32' : 'M60 38v28M60 80v1') + '"/></svg><span>SCAN COMPLETE</span>';
      el.append(d); setTimeout(() => d.remove(), 2300);
    }).observe(el, { childList: true }));
  }

  function assistant() {                               // floating help chat (rule-based answers, no server needed)
    const KB = [
      [/apk|android/i, 'Yes. Choose a real .apk file (not .xapk, .apkm or .zip). It is never installed; only package details and requested permissions are read.'],
      [/confirm|undetermined|inconclusive|unknown/i, '"Could not confirm" means no engine or threat list could give an answer, for example ClamAV is not running. Treat the item as untrusted and try again later.'],
      [/score|risk|level|low|medium|high|critical/i, 'The score runs 0 to 100: LOW up to 30, MEDIUM 31 to 60, HIGH 61 to 80, CRITICAL above 80. It is a warning signal, not proof.'],
      [/keep|store|saved|privacy|delete|upload/i, 'Uploaded files are scanned and then removed. Only the result (name, SHA-256, verdict) stays in history so a repeat check is instant.'],
      [/100|guarantee|safe|sure/i, 'No scan can prove something is 100% safe. A result shows only what our checks found, so keep your antivirus on.'],
      [/how|work|check|engine|clam|yara/i, 'You submit a file, link, QR code, or APK. NexGuard runs local static checks (structure, ClamAV, YARA, APK manifest) and optional opt-in URL checks, then reports per-check coverage and a LOW to CRITICAL risk level. Nothing is ever opened or run.']];
    const chips = [['How does it work?', 'how does it work'], ['What is the risk score?', 'risk score'], ['Can I scan an APK?', 'apk'], ['Why "Could not confirm"?', 'could not confirm']];
    const bot = document.createElement('button'); bot.className = 'fx-bot'; bot.type = 'button'; bot.setAttribute('aria-expanded', 'false');
    bot.innerHTML = '<i aria-hidden="true">✦</i><span><b>NexGuard Assistant</b><small>Ask a question</small></span>';
    const box = document.createElement('div'); box.className = 'fx-chat'; box.hidden = true; box.setAttribute('role', 'dialog'); box.setAttribute('aria-label', 'NexGuard Assistant');
    box.innerHTML = '<div class="fx-ch-h"><span>NexGuard Assistant</span><button type="button" aria-label="Close">×</button></div><div class="fx-msgs" role="log" aria-live="polite"></div><div class="fx-q"></div><form class="fx-in"><input maxlength="200" placeholder="Type a question..." aria-label="Your question"><button>Send</button></form>';
    document.body.append(box, bot);
    const msgs = $('.fx-msgs', box), q = $('.fx-q', box), inp = $('input', box);
    const say = (t, u) => { const m = document.createElement('div'); m.className = 'fx-m' + (u ? ' u' : ''); m.textContent = t; msgs.append(m); msgs.scrollTop = msgs.scrollHeight; return m; };
    const ask = t => { say(t, true); const hit = KB.find(k => k[0].test(t)); setTimeout(() => say(hit ? hit[1] : 'I can help with how scans work, risk scores, APKs and results. Pick a question below, or use Contact support for anything else.'), 450); };
    chips.forEach(([l, v]) => { const b = document.createElement('button'); b.type = 'button'; b.textContent = l; b.onclick = () => ask(v); q.append(b); });
    const toggle = on => { box.hidden = !on; bot.setAttribute('aria-expanded', on); if (on) { if (!msgs.children.length) say('Hi! I answer quick questions about NexGuard. This is a simple help bot, not a security verdict.'); inp.focus(); } };
    bot.onclick = () => toggle(box.hidden); $('.fx-ch-h button', box).onclick = () => toggle(false);
    box.addEventListener('keydown', e => { if (e.key === 'Escape') { toggle(false); bot.focus(); } });
    $('form', box).onsubmit = e => { e.preventDefault(); const t = inp.value.trim(); if (t) { inp.value = ''; ask(t); } };
  }

  laser();
  const start = () => { stars(); carousel(); wire(); heroPause(); results(); assistant(); watchdog(); subs.forEach(f => f()); };
  document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', start) : start();
})();
