/* NexGuard motion layer v3 (sits on top of app.js; touches no scan logic) */
(() => {
  'use strict';
  const RM = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const subs = []; let q = 0;
  const tick = () => { if (!q) q = requestAnimationFrame(() => { q = 0; subs.forEach(f => f()); }); };
  addEventListener('scroll', tick, { passive: true }); addEventListener('resize', tick);

  function carousel() {   // Information carousel: arrows, dots, keys, swipe and click also work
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
    go(0);
  }

  function wire() {   // glowing wire draws down the page and lights each step
    const s = $('#fxWire'); if (!s) return; const l = $('.fx-wire-l', s), st = $$('.fx-step', s);
    subs.push(() => { const r = l.getBoundingClientRect(), vh = innerHeight; if (r.height <= 0) return;
      l.style.setProperty('--wp', Math.min(1, Math.max(0, (vh * .6 - r.top) / r.height)).toFixed(3));
      st.forEach(e => e.classList.toggle('on', e.getBoundingClientRect().top < vh * .72)); });
  }

  function heroPause() {                               // stop the hero canvas while it is scrolled out of view
    const h = $('.home-hero'); if (!h || typeof heroVisual === 'undefined') return;
    new IntersectionObserver(e => { if (e[0].isIntersecting) { if ($('#page-home').classList.contains('active')) heroVisual.start(); } else heroVisual.stop(); }).observe(h);
  }

  function assistant() {                               // floating help chat (rule-based answers, no server needed)
    const isStatic = window.NEXGUARD_CAPABILITIES?.mode === 'static_demo';
    const KB = [
      [/apk|android/i, isStatic ? 'APK uploads are disabled in static demo mode (0 MB). Run NexGuard locally via start_nexguard.bat for static .apk inspection.' : 'Yes. Choose a real .apk file (not .xapk, .apkm or .zip). It is never installed; only package details and requested permissions are read.'],
      [/confirm|undetermined|inconclusive|unknown/i, '"Could not confirm" means no relevant detection check completed. Check the coverage panel for unavailable or skipped checks. Treat the item as untrusted.'],
      [/score|risk|level|low|medium|high|critical/i, 'The score runs 0 to 100: LOW up to 30, MEDIUM 31 to 60, HIGH 61 to 80, CRITICAL above 80. It is a warning signal, not proof.'],
      [/keep|store|saved|privacy|delete|upload/i, isStatic ? 'In static demo mode, no files, URLs, accounts, or complaints are uploaded to a server. Your draft tools stay in this browser.' : 'Uploaded files are scanned and then removed. Only scan metadata (name, SHA-256, verdict) stays in local SQLite so repeat checks are cached.'],
      [/100|guarantee|safe|sure/i, 'No scan can prove something is 100% safe. A result shows only what our checks found, so keep your antivirus on.'],
      [/how|work|check|engine|clam|yara/i, isStatic ? 'You are viewing static demo mode (uploads and live API scans disabled). Open ?preview for sample reports, draft scam reports locally, or run NexGuard locally via start_nexguard.bat.' : 'You submit a file, link, QR code, or APK. NexGuard runs available local static checks (structure, YARA rules, APK manifest) and optional opt-in URL or SHA-256 reputation checks, then reports per-check coverage and a LOW to CRITICAL risk level. Nothing is ever opened or run.']];
    const chips = [['How does it work?', 'how does it work'], ['What is the risk score?', 'risk score'], ['Can I scan an APK?', 'apk'], ['Why "Could not confirm"?', 'could not confirm']];
    const bot = document.createElement('button'); bot.className = 'fx-bot'; bot.type = 'button'; bot.setAttribute('aria-expanded', 'false');
    bot.innerHTML = '<i aria-hidden="true">✦</i><span><b>NexGuard Assistant</b><small>Ask a question</small></span>';
    const box = document.createElement('div'); box.className = 'fx-chat'; box.hidden = true; box.setAttribute('role', 'dialog'); box.setAttribute('aria-modal', 'true'); box.setAttribute('aria-label', 'NexGuard Assistant');
    box.innerHTML = '<div class="fx-ch-h"><span>NexGuard Assistant</span><button type="button" aria-label="Close">×</button></div><div class="fx-msgs" role="log" aria-live="polite"></div><div class="fx-q"></div><form class="fx-in"><input maxlength="200" placeholder="Type a question..." aria-label="Your question"><button>Send</button></form>';
    document.body.append(box, bot);
    const msgs = $('.fx-msgs', box), q = $('.fx-q', box), inp = $('input', box);
    const say = (t, u) => { const m = document.createElement('div'); m.className = 'fx-m' + (u ? ' u' : ''); m.textContent = t; msgs.append(m); msgs.scrollTop = msgs.scrollHeight; return m; };
    const ask = t => { say(t, true); const hit = KB.find(k => k[0].test(t)); setTimeout(() => say(hit ? hit[1] : 'I can help with how scans work, risk scores, APKs and results. Pick a question below, or use Contact support for anything else.'), 450); };
    chips.forEach(([l, v]) => { const b = document.createElement('button'); b.type = 'button'; b.textContent = l; b.onclick = () => ask(v); q.append(b); });
    const toggle = on => { box.hidden = !on; bot.setAttribute('aria-expanded', on); if (on) { if (!msgs.children.length) say('Hi! I answer quick questions about NexGuard. This is a simple help bot, not a security verdict.'); inp.focus(); } };
    bot.onclick = () => toggle(box.hidden); $('.fx-ch-h button', box).onclick = () => { toggle(false); bot.focus(); };
    box.addEventListener('keydown', e => { if (e.key === 'Escape') { toggle(false); bot.focus(); } });
    $('form', box).onsubmit = e => { e.preventDefault(); const t = inp.value.trim(); if (t) { inp.value = ''; ask(t); } };
  }

  function liquidNavMover() { // Liquid-glass bar spring mover + pointer spotlight (VengeanceUI + React Bits pattern)
    const nav = $('#nav');
    if (!nav) return;
    const mover = $('.nav-mover', nav);
    const links = $$('.nav-link', nav);
    if (!mover || !links.length) return;

    const isMobile = () => innerWidth <= 900;
    let curX = 0, curW = 0, velX = 0, velW = 0, targetX = 0, targetW = 0;
    let initialized = false, animId = 0, hoveredLink = null;

    const measure = el => {
      if (!el || isMobile()) return null;
      const nr = nav.getBoundingClientRect();
      const er = el.getBoundingClientRect();
      if (!nr.width || !er.width) return null;
      return { x: er.left - nr.left, w: er.width };
    };

    const activeTarget = () => hoveredLink || $('.nav-link.active', nav);

    const paint = (x, w) => {
      mover.style.transform = `translate3d(${x.toFixed(2)}px, 0, 0)`;
      mover.style.width = `${Math.max(0, w).toFixed(2)}px`;
    };

    const stepSpring = () => {
      animId = 0;
      const k = 0.24, damp = 0.72;
      velX = (velX + (targetX - curX) * k) * damp;
      velW = (velW + (targetW - curW) * k) * damp;
      curX += velX;
      curW += velW;
      paint(curX, curW);
      if (Math.abs(targetX - curX) > 0.2 || Math.abs(targetW - curW) > 0.2 || Math.abs(velX) > 0.05 || Math.abs(velW) > 0.05) {
        animId = requestAnimationFrame(stepSpring);
      } else {
        curX = targetX; curW = targetW; velX = 0; velW = 0;
        paint(curX, curW);
      }
    };

    const syncMover = (immediate = false) => {
      const box = measure(activeTarget());
      if (!box) {
        nav.classList.remove('has-mover');
        if (animId) { cancelAnimationFrame(animId); animId = 0; }
        return;
      }
      nav.classList.add('has-mover');
      targetX = box.x;
      targetW = box.w;
      if (immediate || !initialized || RM || matchMedia('(prefers-reduced-motion: reduce)').matches) {
        initialized = true;
        curX = targetX; curW = targetW; velX = 0; velW = 0;
        paint(curX, curW);
        return;
      }
      if (!animId) animId = requestAnimationFrame(stepSpring);
    };

    nav.addEventListener('pointerleave', () => {
      hoveredLink = null;
      syncMover(false);
    });
    links.forEach(link => {
      link.addEventListener('pointerenter', () => { hoveredLink = link; syncMover(false); });
      link.addEventListener('focus', () => {
        if (link.matches(':focus-visible')) { hoveredLink = link; syncMover(false); }
      });
      link.addEventListener('blur', () => {
        if (hoveredLink === link) { hoveredLink = null; syncMover(false); }
      });
      link.addEventListener('click', () => { hoveredLink = null; requestAnimationFrame(() => syncMover(false)); });
    });

    addEventListener('nexguard:nav', () => { hoveredLink = null; syncMover(false); });
    addEventListener('resize', () => syncMover(true), { passive: true });
    if (typeof ResizeObserver !== 'undefined') {
      new ResizeObserver(() => syncMover(true)).observe(nav);
    }
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => syncMover(true)).catch(() => { });
    }
    requestAnimationFrame(() => syncMover(true));
  }

  const start = () => { liquidNavMover(); carousel(); wire(); heroPause(); assistant(); subs.forEach(f => f()); };
  document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', start) : start();
})();
