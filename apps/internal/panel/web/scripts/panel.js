const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const P = {
  check: '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
  alert: '<path d="M12 3 2 21h20L12 3z"/><path d="M12 9v5m0 3h.01"/>',
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
  qr: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3M21 14v.01M14 21h3M21 17v4"/>',
  download: '<path d="M12 3v12"/><path d="m7 11 5 5 5-5"/><path d="M5 21h14"/>',
  moreVertical: '<circle cx="12" cy="5" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="12" cy="19" r="1"/>',
  more: '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  minus: '<path d="M5 12h14"/>',
  fit: '<path d="M9 4H4v5m11-5h5v5M4 15v5h5m11-5v5h-5"/><rect x="8" y="9" width="8" height="6" rx="1"/>',
  close: '<path d="m6 6 12 12M18 6 6 18"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  privacy: '<path d="M12 3 4 6v5c0 5 3.2 8.5 8 10 4.8-1.5 8-5 8-10V6z"/><path d="m9 12 2 2 4-4"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  trash: '<path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14"/>',
  branch: '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="6" r="2"/><path d="M6 7v10m2-3h4a6 6 0 0 0 6-6"/>',
  key: '<circle cx="8" cy="8" r="4"/><path d="m11 11 9 9m-4-4 3-3m-6 0 3-3"/>',
  refresh: '<path d="M20 8a8 8 0 0 0-13-3L4 8m0-4v4h4m-4 8a8 8 0 0 0 13 3l3-3m0 4v-4h-4"/>',
  unlink: '<path d="m10 13 4-4m-6 6-2 2a3 3 0 1 1-4-4l3-3m11-1 2-2a3 3 0 1 1 4 4l-3 3M3 3l18 18"/>',
  userRemove: '<circle cx="9" cy="7" r="3"/><path d="M3 20v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2m2-10 5 5m0-5-5 5"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  device: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/>',
  server: '<rect x="4" y="3" width="16" height="7" rx="2"/><rect x="4" y="14" width="16" height="7" rx="2"/><path d="M8 7h.01M8 18h.01m4-11h4m-4 11h4"/>',
  relay: '<path d="M3 7h17m-4-4 4 4-4 4M21 17H4m4-4-4 4 4 4"/>',
  internet: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><ellipse cx="12" cy="12" rx="4" ry="9"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  power: '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.8 0"/>',
};
const icon = n => `<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${P[n]}</svg>`;

for (const button of document.querySelectorAll('[data-dialog-close]')) {
  button.innerHTML = icon('close');
  button.addEventListener('click', () => {
    const dialog = button.closest('dialog');
    const event = new Event('cancel', { cancelable: true });
    if (dialog.dispatchEvent(event)) dialog.close();
  });
}

let nativeFieldError;
document.addEventListener('invalid', event => {
  const field = event.target;
  if (!field.closest('dialog')) return;
  event.preventDefault();
  if (nativeFieldError) {
    nativeFieldError.field.removeAttribute('aria-invalid');
    nativeFieldError.message.remove();
  }
  const message = document.createElement('span');
  message.className = 'route-field-error';
  message.textContent = field.validationMessage;
  message.setAttribute('role', 'alert');
  field.closest('label, .modal-field')?.append(message);
  field.setAttribute('aria-invalid', 'true');
  nativeFieldError = {field, message};
  field.focus();
}, true);
document.addEventListener('input', event => {
  if (nativeFieldError?.field !== event.target) return;
  nativeFieldError.field.removeAttribute('aria-invalid');
  nativeFieldError.message.remove();
  nativeFieldError = null;
});
const displayAliases = new Map();
const exampleNames = ['Alex Morgan', 'Jamie Jordan', 'Taylor Reed', 'Sam Parker', 'Casey Brooks', 'Robin Ellis', 'Morgan Blake', 'Avery Quinn'];
const exampleSites = ['Cedar', 'Maple', 'Birch', 'Willow', 'Hazel', 'Juniper', 'Aspen', 'Alder'];
let streamerMode = false;
try { streamerMode = sessionStorage.getItem('np-streamer') === 'on'; } catch {}

function exampleValue(group, value, format) {
  if (!streamerMode || !value) return value;
  if (!displayAliases.has(group)) displayAliases.set(group, new Map());
  const aliases = displayAliases.get(group);
  if (!aliases.has(value)) aliases.set(value, format(aliases.size));
  return aliases.get(value);
}

const display = {
  user: name => exampleValue('user', name, i => exampleNames[i % exampleNames.length] +
    (i < exampleNames.length ? '' : ' ' + (Math.floor(i / exampleNames.length) + 1))),
  node: (id, name, type) => id === 'device' ? 'Users' : streamerMode
    ? exampleValue('node', id, i => type + ' ' + exampleSites[i % exampleSites.length] + (i >= exampleSites.length ? ' ' + (i + 1) : ''))
    : name,
  route: route => streamerMode
    ? exampleValue('route', route.id, i => 'Route ' + (i + 1) + ' · ' + exampleSites[i % exampleSites.length])
    : route.caption ?? route.label,
  private: () => streamerMode,
  endpoint(value) {
    if (!streamerMode || !value) return value;
    const match = /^(.*):(\d+)$/.exec(value);
    const host = match?.[1] ?? value;
    const fakeHost = exampleValue('host', host, i => {
      const blocks = ['192.0.2', '198.51.100', '203.0.113'];
      if (i >= blocks.length * 240) return 'node-' + (i + 1) + '.example.net';
      return blocks[Math.floor(i / 240)] + '.' + (10 + i % 240);
    });
    const port = match ? exampleValue('port:' + host, match[2], i => String(18443 + i * 7)) : '';
    return fakeHost + (port ? ':' + port : '');
  },
};
const topology = createPanelTopology($('#topology'), {
  escape: esc,
  icon,
  display,
  loadUserRoutes: api.availableUserRoutes,
  onUserRouteError: error => toast(error.message),
  configure: (hops, exitId) => openRouteEditor('compose', undefined, hops, exitId),
});

let users = [], query = '', filter = 'all', busy = false;
let signedIn = false;
let routeAccess = false;
let setupRequest = 0;
let shareSession = null;
let setupConfig;
let retryView = 'users';

function setTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('np-theme', t); } catch (e) {}
  $('#theme').innerHTML = icon(t === 'dark' ? 'sun' : 'moon');
}

let toastTimer;
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('show'), 1800);
}

/* ---------- Dialog (one reusable instance) ---------- */
function ask({ title, desc = '', field, value = '', ok, danger, validate }) {
  const dlg = $('#dlg'), input = $('#dlgInput'), err = $('#dlgErr'), okBtn = $('#dlgOk');
  $('#dlgTitle').textContent = title; $('#dlgDesc').textContent = desc;
  $('#dlgField').hidden = !field; $('#dlgLabel').textContent = field || '';
  input.value = value; err.textContent = '';
  okBtn.textContent = ok; okBtn.className = 'btn ' + (danger ? 'danger' : 'primary');
  return new Promise(resolve => {
    const done = v => { dlg.close(); cleanup(); resolve(v); };
    const onSubmit = e => {
      e.preventDefault();
      const v = input.value.trim();
      const msg = field && validate ? validate(v) : '';
      if (msg) { err.textContent = msg; input.focus(); return; }
      done(field ? v : true);
    };
    const onCancel = () => done(null);
    const onNativeCancel = e => { e.preventDefault(); done(null); };
    const cleanup = () => {
      $('#dlgForm').removeEventListener('submit', onSubmit);
      $('#dlgCancel').removeEventListener('click', onCancel);
      dlg.removeEventListener('cancel', onNativeCancel);
    };
    $('#dlgForm').addEventListener('submit', onSubmit);
    $('#dlgCancel').addEventListener('click', onCancel);
    dlg.addEventListener('cancel', onNativeCancel);
    dlg.showModal();
    (field ? input : $('#dlgCancel')).focus();
    if (field) input.select();
  });
}
