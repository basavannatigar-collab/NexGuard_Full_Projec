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

  const start = () => { liquidNavMover(); carousel(); wire(); heroPause(); subs.forEach(f => f()); };
  document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', start) : start();
})();
