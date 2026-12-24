/*!
 * Big M UI — kit.js v0.1.0
 * Behaviour for the components in components.css. No dependencies, no build step.
 * Load it at the end of <body> (or with `defer`). Everything lives under window.BM.
 */
(function () {
  'use strict';
  const BM = (window.BM = window.BM || {});
  BM.version = '0.1.0';
  const root = document.documentElement;

  /* ---------- Helpers ---------- */
  BM.esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  /* ---------- Icons ----------
     <i data-icon="copy"></i> is replaced with an inline SVG on load (BM.hydrate re-runs it for new markup).
     In templates use BM.icon('copy'). Add your own: BM.icons.myicon = '<path d="..."/>'. */
  BM.icons = {
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
  more: '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  minus: '<path d="M5 12h14"/>',
  fit: '<path d="M9 4H4v5m11-5h5v5M4 15v5h5m11-5v5h-5"/><rect x="8" y="9" width="8" height="6" rx="1"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  trash: '<path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14"/>',
  power: '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.8 0"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 16v-4M12 8h.01"/>',
  check: '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
  alert: '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
  left: '<path d="m15 18-6-6 6-6"/>', right: '<path d="m9 18 6-6-6-6"/>',
  eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeoff: '<path d="M3 3l18 18"/><path d="M10.6 5.1A10.6 10.6 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4.1M6.6 6.6A17 17 0 0 0 2 12s3.6 7 10 7a10.5 10.5 0 0 0 4.4-1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
  qr: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3M21 14v.01M14 21h3M21 17v4"/>',
  download: '<path d="M12 3v12"/><path d="m7 11 5 5 5-5"/><path d="M5 21h14"/>',
  branch: '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="6" r="2"/><path d="M6 7v10m2-3h4a6 6 0 0 0 6-6"/>',
  key: '<circle cx="8" cy="8" r="4"/><path d="m11 11 9 9m-4-4 3-3m-6 0 3-3"/>',
  unlink: '<path d="m10 13 4-4m-6 6-2 2a3 3 0 1 1-4-4l3-3m11-1 2-2a3 3 0 1 1 4 4l-3 3M3 3l18 18"/>',
  userRemove: '<circle cx="9" cy="7" r="3"/><path d="M3 20v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2m2-10 5 5m0-5-5 5"/>',
  refresh: '<path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v5h-5"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  laptop: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  server: '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  swap: '<path d="M4 8h13l-3-3M20 16H7l3 3"/>',
  up: '<path d="m18 15-6-6-6 6"/>', down: '<path d="m6 9 6 6 6-6"/>', updown: '<path d="m7 15 5 5 5-5"/><path d="m7 9 5-5 5 5"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  };
  BM.icon = name => '<svg class="bm-i" viewBox="0 0 24 24" aria-hidden="true">' + (BM.icons[name] || '') + '</svg>';
  BM.hydrate = scope => (scope || document).querySelectorAll('i[data-icon]').forEach(el => { el.outerHTML = BM.icon(el.getAttribute('data-icon')); });

  /* ---------- Theme ----------
     Include theme-init.js in <head> to avoid a flash. Any element with data-bm-theme-toggle becomes a theme switch. */
  function syncToggles() {
    const dark = BM.theme.get() === 'dark';
    document.querySelectorAll('[data-bm-theme-toggle]').forEach(b => {
      b.innerHTML = BM.icon(dark ? 'sun' : 'moon');
      b.setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
    });
  }
  BM.theme = {
    get: () => root.dataset.theme || 'light',
    set(t) {
      root.dataset.theme = t;
      try { localStorage.setItem('bm-theme', t); } catch (e) {}
      syncToggles();
      document.dispatchEvent(new CustomEvent('bm:theme', { detail: { theme: t } }));
    },
    toggle() { BM.theme.set(BM.theme.get() === 'dark' ? 'light' : 'dark'); },
  };
  document.addEventListener('click', e => { if (e.target.closest && e.target.closest('[data-bm-theme-toggle]')) BM.theme.toggle(); });

  /* ---------- Toast (global) ----------
     A manual popover, so it renders in the top layer and stays visible above modal dialogs.
     For feedback tied to one button prefer BM.flash(). */
  let toastEl, tTimer, tHide, tOpen = false;
  BM.toast = (msg, ms) => {
    if (!toastEl) {
      toastEl = document.createElement('div');
      toastEl.className = 'bm-toast';
      toastEl.setAttribute('role', 'status');
      toastEl.setAttribute('popover', 'manual');
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = msg;
    clearTimeout(tTimer); clearTimeout(tHide);
    if (toastEl.showPopover && !tOpen) { toastEl.showPopover(); tOpen = true; }
    requestAnimationFrame(() => toastEl.classList.add('bm-show'));
    tTimer = setTimeout(() => {
      toastEl.classList.remove('bm-show');
      tHide = setTimeout(() => { if (toastEl.hidePopover && tOpen) { toastEl.hidePopover(); tOpen = false; } }, 200);
    }, ms || 1800);
  };

  /* ---------- Local feedback: the button itself confirms the action ---------- */
  BM.flash = (btn, text) => {
    const html = btn.dataset.bmHtml || (btn.dataset.bmHtml = btn.innerHTML);
    btn.innerHTML = BM.icon('check') + (text || 'Copied');
    clearTimeout(btn._bmT); btn._bmT = setTimeout(() => { btn.innerHTML = html; }, 1500);
  };

  /* ---------- Clipboard (falls back to execCommand on non-secure origins) ---------- */
  BM.copy = async text => {
    try { await navigator.clipboard.writeText(text); return; } catch (e) {}
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand('copy'); ta.remove();
    if (!ok) throw new Error('Clipboard unavailable');
  };

  /* ---------- Modal events ----------
     Every <dialog> emits "bm:modal-open" and "bm:modal-close" on itself (they bubble to document), however it was
     opened or closed: showModal(), close(), Esc, a form method=dialog button.
     detail = { id, dialog, returnValue }. Page scroll is locked while a dialog is open. */
  const emit = (dlg, name, extra) => dlg.dispatchEvent(new CustomEvent(name, { bubbles: true, detail: Object.assign({ id: dlg.id, dialog: dlg }, extra) }));
  ['showModal', 'show'].forEach(m => {
    const orig = HTMLDialogElement.prototype[m];
    if (!orig) return;
    HTMLDialogElement.prototype[m] = function () {
      const was = this.open, r = orig.apply(this, arguments);
      if (!was && this.open) emit(this, 'bm:modal-open');
      return r;
    };
  });
  document.addEventListener('close', e => {   // "close" does not bubble, so listen in the capture phase
    if (e.target instanceof HTMLDialogElement) emit(e.target, 'bm:modal-close', { returnValue: e.target.returnValue });
  }, true);
  document.addEventListener('bm:modal-open', () => root.classList.add('bm-modal-open'));
  document.addEventListener('bm:modal-close', () => { if (!document.querySelector('dialog[open]')) root.classList.remove('bm-modal-open'); });

  /* ---------- Ask: confirm / prompt dialog ----------
     const ok   = await BM.ask({ title, desc, ok: 'Revoke', danger: true });           // true | null
     const name = await BM.ask({ title, field: 'Username', value, validate: v => '' }); // string | null
     validate returns an error message (or '' when fine). Esc and Cancel resolve to null. */
  let uid = 0;
  BM.ask = o => new Promise(resolve => {
    const dlg = document.createElement('dialog');
    dlg.className = 'bm-dialog';
    const id = 'bm-ask-' + (++uid);
    dlg.innerHTML =
      '<div class="bm-dialog-scroll bm-scroll"><form novalidate><h2></h2>' + (o.desc ? '<p></p>' : '') +
      (o.field ? '<div class="bm-field"><label for="' + id + '"></label><input id="' + id + '" class="bm-input" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="' + (o.maxlength || 64) + '"></div><div class="bm-err" role="alert"></div>' : '') +
      '<div class="bm-dlg-foot"><button type="button" class="bm-btn" data-cancel></button><button type="submit" class="bm-btn bm-' + (o.danger ? 'danger' : 'primary') + '"></button></div></form></div>';
    dlg.querySelector('h2').textContent = o.title || '';
    if (o.desc) dlg.querySelector('p').textContent = o.desc;
    const input = dlg.querySelector('input'), err = dlg.querySelector('.bm-err');
    if (o.field) { dlg.querySelector('label').textContent = o.field; input.value = o.value || ''; }
    dlg.querySelector('[data-cancel]').textContent = o.cancel || 'Cancel';
    dlg.querySelector('[type=submit]').textContent = o.ok || 'OK';
    let result = null;
    dlg.querySelector('form').addEventListener('submit', e => {
      e.preventDefault();
      const v = input ? input.value.trim() : true;
      const msg = input && o.validate ? o.validate(v) : '';
      if (msg) { err.textContent = msg; input.focus(); return; }
      result = v; dlg.close();
    });
    dlg.querySelector('[data-cancel]').addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => { dlg.remove(); resolve(result); });
    document.body.appendChild(dlg);
    dlg.showModal();
    if (input) { input.focus(); input.select(); } else dlg.querySelector('[type=submit]').focus();
  });

  /* ---------- Menu: floating action menu next to a button ----------
     BM.menu(button, [{ label, icon, danger, onSelect }, '-', ...]) — '-' is a divider. Esc, outside click and resize close it. */
  let menuEl = null, menuAnchor = null;
  BM.closeMenu = () => { if (menuEl) { menuEl.remove(); menuEl = null; menuAnchor = null; } };
  BM.menu = (anchor, items) => {
    BM.closeMenu();
    menuAnchor = anchor;
    menuEl = document.createElement('div');
    menuEl.className = 'bm-menu'; menuEl.setAttribute('role', 'menu');
    menuEl.style.cssText = 'position:fixed;z-index:30';
    items.forEach(it => {
      if (it === '-') { menuEl.appendChild(document.createElement('hr')); return; }
      const b = document.createElement('button');
      b.type = 'button'; b.setAttribute('role', 'menuitem');
      if (it.danger) b.className = 'bm-dng';
      b.innerHTML = (it.icon ? BM.icon(it.icon) : '') + BM.esc(it.label);
      b.addEventListener('click', () => { BM.closeMenu(); anchor.focus(); if (it.onSelect) it.onSelect(); });
      menuEl.appendChild(b);
    });
    document.body.appendChild(menuEl);
    const r = anchor.getBoundingClientRect(), w = menuEl.offsetWidth, h = menuEl.offsetHeight;
    menuEl.style.left = Math.max(8, Math.min(r.right - w, innerWidth - w - 8)) + 'px';
    menuEl.style.top = (r.bottom + h + 12 > innerHeight ? r.top - h - 4 : r.bottom + 4) + 'px';
    const first = menuEl.querySelector('button'); if (first) first.focus();
  };
  document.addEventListener('click', e => {
    if (menuEl && !menuEl.contains(e.target) && !(menuAnchor && menuAnchor.contains(e.target))) BM.closeMenu();
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') BM.closeMenu(); });
  window.addEventListener('resize', () => BM.closeMenu());

  /* ---------- Init ---------- */
  function init() {
    if (!root.dataset.theme) {
      let t = null;
      try { t = localStorage.getItem('bm-theme'); } catch (e) {}
      root.dataset.theme = t || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    }
    BM.hydrate();
    syncToggles();
  }
  if (document.body) init(); else document.addEventListener('DOMContentLoaded', init);
})();
