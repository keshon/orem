function formatTraffic(bytes) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: unit === 0 ? 0 : 1 }).format(value) + ' ' + units[unit];
}

function render() {
  const active = users.filter(u => u.enabled).length;
  $('#stats').innerHTML = [
    ['Total users', users.length], ['Active', active], ['Disabled', users.length - active],
  ].map(([k, v]) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('');
  $('#add').disabled = busy;

  const q = (streamerMode ? '' : query).trim().toLowerCase();
  const list = users.filter(u =>
    (filter === 'all' || (filter === 'active') === u.enabled) && u.name.toLowerCase().includes(q));

  $('#rows').innerHTML = list.map(u => `
    <tr class="${u.enabled ? '' : 'off'}" data-name="${esc(u.name)}">
      <td><div class="who"><span class="av">${esc(display.user(u.name)[0])}</span><span class="nm">${esc(display.user(u.name))}</span>${!streamerMode && u.trafficBytes !== undefined ? `<span class="mobile-traffic" title="Traffic recorded by managed exits">${esc(formatTraffic(u.trafficBytes))}</span>` : ''}<span class="user-date">${esc(streamerMode ? '—' : u.created || '—')}</span></div></td>
      <td class="col-created">${esc(streamerMode ? '—' : u.created || '\u2014')}</td>
      <td class="col-traffic">${esc(!streamerMode && u.trafficBytes !== undefined ? formatTraffic(u.trafficBytes) : '—')}</td>
      <td class="col-protocols"><div class="protocol-chips">${subscriptionChips(u)}</div></td>
      <td class="col-status"><span class="state">
        <button class="sw" role="switch" aria-checked="${u.enabled}" aria-label="${u.enabled ? 'Disable' : 'Enable'} ${esc(u.name)}" data-act="toggle" ${busy || (u.enabled && active === 1) ? 'disabled' : ''}></button>
        <span class="badge">${u.enabled ? 'Active' : 'Disabled'}</span></span></td>
      <td class="r"><span class="acts">
        <button class="btn sm share-btn" data-act="share" aria-haspopup="dialog" aria-label="Share connection for ${esc(u.name)}" ${u.enabled && !busy && !streamerMode ? '' : 'disabled'}>${icon('qr')}<span>Share</span></button>
        <button class="icon-btn" data-act="menu" aria-label="More actions for ${esc(u.name)}" aria-haspopup="menu" ${busy ? 'disabled' : ''}>${icon('moreVertical')}</button>
      </span></td>
    </tr>`).join('');

  const empty = $('#empty');
  empty.hidden = list.length > 0;
  if (!list.length) empty.textContent = users.length ? 'No users match your search or filter.' : 'No users yet. Add the first one to get started.';
  $('#foot').innerHTML = icon('lock') + '<span>Share subscription and profile links privately.</span>';
}

const NAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const validName = (current) => v => {
  if (!NAME_RE.test(v)) return 'Use 1-32 lowercase letters, digits, underscores or hyphens. Start with a letter.';
  if (v !== current && users.some(u => u.name.toLowerCase() === v.toLowerCase())) return 'That name is already taken.';
  return '';
};

/* ---------- Actions ---------- */
async function reload() {
  const data = await api.list();
  if (!signedIn) return;
  users = data.users;
  routeAccess = data.routeAccess;
  render();
}
async function run(fn, okMsg) {
  if (busy) return;
  busy = true;
  render();
  toast('Applying change...');
  try {
    await fn();
    await reload();
    if (signedIn) toast(okMsg);
  } catch (error) {
    toast(error.message);
    if (signedIn) await reload().catch(() => {});
  } finally {
    busy = false;
    render();
  }
}

async function addUser() {
  const name = await ask({ title: 'Add user', desc: 'Creates credentials and share links for this user.', field: 'Username', ok: 'Add user', validate: validName('') });
  if (name) run(() => api.create(name), `Added ${name}`);
}
async function renameUser(u) {
  const name = await ask({ title: 'Rename user', desc: 'Existing links keep working. New exports use the new name.', field: 'New username', value: u.name, ok: 'Save', validate: validName(u.name) });
  if (name && name !== u.name) run(() => api.rename(u.name, name), `Renamed to ${name}`);
}
async function rotatePassword(u) {
  const yes = await ask({ title: `Replace password for ${u.name}?`, desc: 'Old profiles cannot open new tunnels. Refresh the existing subscription or share the new profiles.', ok: 'Replace password', danger: true });
  if (yes) run(() => api.rotatePassword(u.name), 'Password replaced');
}
async function revokeUser(u) {
  const yes = await ask({ title: `Revoke ${u.name}?`, desc: 'Deletes this account and invalidates its links. Existing connections may reconnect.', ok: 'Revoke', danger: true });
  if (yes) run(() => api.revoke(u.name), `Revoked ${u.name}`);
}
function toggleUser(u) {
  const next = !u.enabled;
  run(() => api.setEnabled(u.name, next), `${u.name} ${next ? 'enabled' : 'disabled'}`);
}
const userRoutesDialog = $('#user-routes-dialog');
let editingUserRoutes;

async function editUserRoutes(user) {
  const editor = { user };
  editingUserRoutes = editor;
  const all = $('#user-routes-all');
  const options = $('#user-routes-options');
  const save = $('#user-routes-save');
  $('#user-routes-title').textContent = 'Allowed routes for ' + user.name;
  $('#user-routes-error').textContent = '';
  const list = $('#user-routes-list');
  list.replaceChildren();
  $('#user-routes-lock-hint').hidden = true;
  all.checked = !user.routes;
  all.disabled = save.disabled = true;
  userRoutesDialog.showModal();
  try {
    const config = await api.setup();
    if (editingUserRoutes !== editor || !userRoutesDialog.open || !signedIn) return;
    for (const route of configuredRoutes(config)) {
      const label = document.createElement('label');
      const field = document.createElement('input');
      field.type = 'checkbox';
      field.value = route.id;
      field.checked = user.routes?.includes(route.id) ?? false;
      label.className = 'route-next-option';
      const name = document.createElement('span');
      name.textContent = route.label;
      label.append(field, name);
      list.append(label);
    }
    all.disabled = save.disabled = false;
    options.disabled = all.checked;
    $('#user-routes-lock-hint').hidden = !all.checked;
    updateScrollFade(list);
  } catch {
    if (editingUserRoutes === editor && userRoutesDialog.open) {
      $('#user-routes-error').textContent = 'Could not load the configured routes.';
    }
  }
}

$('#user-routes-list').addEventListener('scroll', event => updateScrollFade(event.currentTarget), { passive: true });
$('#user-routes-all').addEventListener('change', event => {
  $('#user-routes-options').disabled = event.target.checked;
  $('#user-routes-lock-hint').hidden = !event.target.checked;
  updateScrollFade($('#user-routes-list'));
});
$('#user-routes-cancel').addEventListener('click', () => userRoutesDialog.close());
$('#user-routes-form').addEventListener('submit', event => {
  event.preventDefault();
  if ($('#user-routes-save').disabled) return;
  const all = $('#user-routes-all').checked;
  const ids = all ? [] : [...document.querySelectorAll('#user-routes-options input:checked')].map(field => field.value);
  if (!all && !ids.length) {
    $('#user-routes-error').textContent = 'Select at least one route.';
    return;
  }
  userRoutesDialog.close();
  run(() => api.setUserRoutes(editingUserRoutes.user.name, { all, ids }), 'Allowed routes updated');
});

/* ---------- Row menu ---------- */
let menuEl = null;
function closeMenu() { if (menuEl) { menuEl.remove(); menuEl = null; } }
function openMenu(btn, u) {
  closeMenu();
  menuEl = document.createElement('div'); menuEl.className = 'menu'; menuEl.setAttribute('role', 'menu');
  const canDisable = !u.enabled || users.filter(user => user.enabled).length > 1;
  menuEl.innerHTML = `
    <button class="mobile-link" role="menuitem" data-m="share" ${u.enabled && !streamerMode ? '' : 'disabled'}>${icon('qr')}Share</button>
    <button role="menuitem" data-m="rename">${icon('edit')}Rename</button>
    ${routeAccess ? `<button role="menuitem" data-m="routes">${icon('branch')}Allowed routes</button>` : ''}
    <button role="menuitem" data-m="toggle" ${canDisable ? '' : 'disabled'}>${icon('power')}${u.enabled ? 'Disable' : 'Enable'}</button>
    <hr>
    <button role="menuitem" data-m="rotatePassword">${icon('key')}Replace proxy password</button>
    <button role="menuitem" data-m="rotateSubscription" ${u.enabled ? '' : 'disabled'}>${icon('refresh')}Replace subscription URL</button>
    <button role="menuitem" data-m="revokeSubscription">${icon('unlink')}Revoke subscription URL</button>
    <hr><button role="menuitem" class="dng" data-m="revoke" ${canDisable ? '' : 'disabled'}>${icon('userRemove')}Revoke</button>`;
  document.body.appendChild(menuEl);
  const r = btn.getBoundingClientRect(), w = menuEl.offsetWidth, h = menuEl.offsetHeight;
  menuEl.style.left = Math.max(8, Math.min(r.right - w, innerWidth - w - 8)) + 'px';
  menuEl.style.top = Math.max(8, r.bottom + h + 12 > innerHeight ? r.top - h - 4 : r.bottom + 4) + 'px';
  menuEl.addEventListener('click', e => {
    const m = e.target.closest('[data-m]'); if (!m) return;
    closeMenu(); btn.focus();
    ({ share: openShare, rename: renameUser, routes: editUserRoutes, toggle: toggleUser, revoke: revokeUser, rotatePassword, rotateSubscription, revokeSubscription })[m.dataset.m](u);
  });
  [...menuEl.querySelectorAll('button:not(:disabled)')].find(button => button.getClientRects().length)?.focus();
}

/* ---------- Wiring ---------- */
$('#rows').addEventListener('click', e => {
  const b = e.target.closest('[data-act]'); if (!b) return;
  const u = users.find(x => x.name === b.closest('tr').dataset.name); if (!u) return;
  if (b.dataset.act === 'toggle') toggleUser(u);
  else if (b.dataset.act === 'share') openShare(u);
  else if (b.dataset.act === 'menu') openMenu(b, u);
});
document.addEventListener('click', e => { if (menuEl && !menuEl.contains(e.target) && !e.target.closest('[data-act="menu"]')) closeMenu(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeMenu(); });
window.addEventListener('resize', closeMenu);
for (const button of document.querySelectorAll('[data-view]')) {
  button.addEventListener('click', () => showView(button.dataset.view));
}
$('#q').addEventListener('input', e => { query = e.target.value; render(); });
$('#filter').addEventListener('click', e => {
  const b = e.target.closest('[data-f]'); if (!b) return;
  filter = b.dataset.f;
  document.querySelectorAll('#filter button').forEach(x => x.setAttribute('aria-pressed', x === b));
  render();
});
$('#add').addEventListener('click', addUser);

const savingProtocols = new Set();
function subscriptionChips(user) {
  const locked = busy || savingProtocols.has(user.name);
  return [['naive+https', 'Naive'], ['hysteria2', 'Hysteria 2']].map(([protocol, label]) =>
    `<button type="button" class="protocol-chip" data-protocol="${protocol}" aria-label="${label} in subscription for ${esc(user.name)}" aria-pressed="${!(user.disabledSubscriptionProtocols ?? []).includes(protocol)}" ${locked ? 'disabled' : ''}>${label}</button>`
  ).join('');
}
$('#rows').addEventListener('click', async event => {
  const button = event.target.closest('[data-protocol]');
  if (!button || button.disabled) return;
  const name = button.closest('tr').dataset.name;
  if (savingProtocols.has(name)) return;
  savingProtocols.add(name);
  const input = {protocol: button.dataset.protocol, enabled: button.getAttribute('aria-pressed') !== 'true'};
  render();
  try {
    const disabled = await request('users/' + encodeURIComponent(name) + '/subscription-protocol', input);
    const user = users.find(user => user.name === name);
    if (user) user.disabledSubscriptionProtocols = disabled;
  } catch (error) {
    toast(error.message);
  } finally {
    savingProtocols.delete(name);
    render();
  }
});
