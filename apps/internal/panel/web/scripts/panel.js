async function request(path, data, id, timeoutMs) {
  const options = data === undefined ? {} : {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  };
  if (id) options.headers['X-Panel-Operation'] = id;
  let response;
  const abort = timeoutMs ? new AbortController() : null;
  const timer = abort && setTimeout(() => abort.abort(), timeoutMs);
  if (abort) options.signal = abort.signal;
  try {
    response = await fetch('./' + path, options);
  } catch (failure) {
    if (abort?.signal.aborted) throw new Error('The controller did not respond in time. Preparation may have been applied. Retry with the same settings or discard the prepared entry.');
    throw failure;
  } finally {
    if (timer) clearTimeout(timer);
  }
  if (!response.ok) {
    if (response.status === 401) showSession(false);
    const error = new Error((await response.text()).trim() || response.statusText);
    error.status = response.status;
    error.field = response.headers.get('X-OREM-Field');
    throw error;
  }
  if (response.status !== 204 && response.status !== 202) return response.json();
}

async function change(path, data) {
  const id = crypto.randomUUID();
  try {
    await request(path, data, id);
  } catch (error) {
    if (error.status && error.status < 500) throw error;
  }

  const deadline = Date.now() + 240000;
  const start = Date.now();
  while (Date.now() < deadline) {
    let result;
    try {
      result = await request('operations/' + id);
    } catch (error) {
      const waitingForStart = error.status === 404 && Date.now() - start < 12000;
      if (error.status && error.status < 500 && !waitingForStart) throw error;
    }
    if (result?.done) {
      if (result.error) throw new Error(result.error);
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  throw new Error('No confirmation yet. Refresh the user list to check the result.');
}

const userPath = name => 'users/' + encodeURIComponent(name);
const api = {
  list: () => request('details'),
  setup: () => request('setup'),
  saveProtocols: disabled => request('setup/protocols', { disabled }),
  upgrades: () => request('setup/upgrades'),
  releases: () => request('setup/releases'),
  releaseDigest: version => request('setup/releases/' + encodeURIComponent(version)),
  startUpgrades: data => request('setup/upgrades', data),
  availableUserRoutes: name => request('setup/user-routes/' + encodeURIComponent(name), {}),
  routeLatency: id => request('setup/routes/' + encodeURIComponent(id) + '/latency', {}),
  health: () => request('setup/health'),
  transportProfiles: name => request(userPath(name) + '/transport-profiles', {}),
  registerNode: (id, data) => request('setup/nodes/' + encodeURIComponent(id), data),
  registerExit: (id, users) => request('setup/exits/' + encodeURIComponent(id), { users }),
  registerRelay: (id, route, upstream) => request('setup/relays/' + encodeURIComponent(id), { route, upstream }),
  registerManagedRelay: (id, address) => request('setup/relays/' + encodeURIComponent(id), { address }),
  setRelayUpstream: (id, expected, upstream) => request('setup/relays/' + encodeURIComponent(id) + '/upstream', { expected, upstream }),
  saveRoute: draft => request('setup/routes', draft),
  managedListener: (node, action, draft) => {
    const transitWait = action === 'prepare' ? Math.max(0, Math.min(draft.transits?.length || 0, 7) - 1) * 32000 : 0;
    const timeout = 60000 + (action === 'prepare' ? 45000 : 0) + transitWait + (draft.allProtocols ? 120000 : 0);
    return request('setup/relays/' + encodeURIComponent(node) + '/listener/' + action, draft, undefined, timeout);
  },
  reconnect: (action, draft) => request('setup/reconnect/' + action, draft),
  renameNode: (id, label, code) => request('setup/node-label', { id, label, code }),
  inviteRelay: (route, exitId) => request('setup/relay-invitations/' + encodeURIComponent(route), { exitId }),
  setUserRoutes: (name, policy) => change(userPath(name) + '/routes', policy),
  create: name => change('users', { name }),
  rename: (name, to) => change(userPath(name) + '/rename', { name: to }),
  setEnabled: (name, enabled) => change(userPath(name) + '/access/' + (enabled ? 'enable' : 'disable'), {}),
  rotatePassword: name => change(userPath(name) + '/password-rotate', {}),
  revoke: name => change(userPath(name) + '/revoke', {}),
  link: (name, route) => request(userPath(name) + '/link/' + route, {}),
  subscription: (name, action) => request(userPath(name) + '/subscription/' + action, {}),
  session: () => request('session'),
  signIn: () => request('session', {}),
  logout: () => request('logout', {}),
};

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

function showSession(active) {
  signedIn = active;
  $('#workspace').hidden = !active;
  $('#panel-nav').hidden = !active;
  $('#logout').hidden = !active;
  $('#signed-out').hidden = active;
  $('#unavailable').hidden = true;
  if (!active) {
    closeMenu();
    showView('users');
    setupConfig = null;
    topology.clear();
    clearShare();
    $('#setup-status').textContent = '';
    users = [];
    query = '';
    filter = 'all';
    $('#q').value = '';
    for (const button of document.querySelectorAll('#filter button')) {
      button.setAttribute('aria-pressed', button.dataset.f === filter);
    }
    $('#toast').classList.remove('show');
    $('#toast').textContent = '';
    for (const dialog of document.querySelectorAll('dialog[open]')) {
      if (dialog.id === 'dlg') $('#dlgCancel').click();
      else dialog.close();
    }
    $('#link-value').value = '';
    clearExitCredentials();
    $('#refresh-exits').hidden = true;
    render();
  }
}

function showUnavailable(view) {
  retryView = view;
  $('#workspace').hidden = true;
  $('#signed-out').hidden = true;
  $('#unavailable').hidden = false;
  $('#unavailable-title').focus();
}

async function showView(view) {
  const request = ++setupRequest;
  closeSetupMenus();
  $('#users-view').hidden = view !== 'users';
  $('#setup-view').hidden = view !== 'setup';
  for (const button of document.querySelectorAll('[data-view]')) {
    button.setAttribute('aria-pressed', button.dataset.view === view);
  }
  if (view !== 'setup') return;

  setupConfig = null;
  $('#add-node').disabled = true;
  $('#compose-route').disabled = true;
  $('#add-exit').hidden = true;
  $('#add-exit-route').hidden = true;
  const status = $('#setup-status');
  topology.clear();
  $('#refresh-exits').hidden = true;
  registeredExits = [];
  availableExits = [];
  $('#exit-status').textContent = '';
  status.textContent = 'Reading configuration\u2026';
  try {
    const [config, accounts] = await Promise.all([api.setup(), api.list()]);
    if (request !== setupRequest || !signedIn) return;
    applySetup({ ...config, graphUsers: accounts.users });
    $('#add-node').disabled = false;
    $('#compose-route').disabled = !config.nodes.some(node => node.role === 'relay');
    status.textContent = '';
  } catch {
    if (request === setupRequest && signedIn) showUnavailable('setup');
  }
}

let registeredExits = [];
let availableExits = [];
const nodeLabel = (config, key, fallback) => config.nodes.find(node => node.id === key)?.name ?? fallback;

function applySetup(config) {
  setupConfig = config;
  $('#manage-upgrades').disabled = !config.nodeRegistration || Boolean(config.nodeStatusUnavailable);
  const form = $('#protocol-switches');
  for (const input of form.querySelectorAll('input[type="checkbox"]')) {
    input.checked = !(config.disabledProtocols ?? []).includes(input.value);
    input.disabled = !config.nodeRegistration || Boolean(config.nodeStatusUnavailable);
  }
  form.querySelector('button').disabled = true;
  delete form.dataset.dirty;
  delete form.dataset.awaiting;
  const pending = config.protocolPending?.length ? `Waiting for ${config.protocolPending.join(', ')} to apply the policy.` : 'Protocol policy applied.';
  const upgrade = config.protocolUpgrade?.length ? ` Update agents on ${config.protocolUpgrade.join(', ')}.` : '';
  $('#protocols-menu .protocol-pending-dot').hidden = !config.nodeStatusUnavailable && !config.protocolPending?.length && !config.protocolUpgrade?.length;
  $('#protocol-switch-status').textContent = !config.nodeRegistration ? 'Managed nodes are required.' :
    config.nodeStatusUnavailable ? 'Node status unavailable.' : pending + upgrade;
  registeredExits = config.nodes.flatMap(node => node.role === 'exit' && node.policy ? [node.policy] : []);
  availableExits = config.nodes.filter(node => node.role === 'exit' && node.policy && !node.address && !node.masterCandidate).map(node => node.policy);
  $('#add-exit').hidden = !config.nodeRegistration;
  $('#add-managed-relay').hidden = !config.nodeRegistration || !config.enrollment;
  $('#add-exit').disabled = Boolean(config.nodeStatusUnavailable);
  $('#refresh-exits').hidden = !config.nodeRegistration;
  $('#add-exit-route').hidden = availableExits.length === 0;
  $('#exit-status').textContent = config.nodeStatusUnavailable ? 'Could not refresh node status.' : '';
  renderTopology(config);
}

const setupMenus = [...document.querySelectorAll('.topology-toolbar > .toolbar-dropdown')];

function closeSetupMenus() {
  for (const menu of setupMenus) menu.open = false;
}

document.addEventListener('pointerdown', event => {
  for (const menu of setupMenus) {
    if (menu.open && !menu.contains(event.target)) menu.open = false;
  }
});

document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || document.querySelector('dialog[open]')) return;
  const menu = setupMenus.find(menu => menu.open);
  if (!menu) return;
  event.preventDefault();
  event.stopPropagation();
  menu.open = false;
  menu.querySelector('summary').focus();
}, true);

for (const menu of setupMenus) {
  menu.addEventListener('click', event => {
    const action = event.target.closest('.toolbar-menu > button');
    if (!action) return;
    menu.open = false;
    if (document.activeElement === action) menu.querySelector('summary').focus();
  });
}

$('#protocol-switches').addEventListener('change', event => {
  const form = event.currentTarget;
  form.dataset.dirty = '';
  form.querySelector('button').disabled = false;
});

$('#protocol-switches').addEventListener('submit', async event => {
  event.preventDefault();
  if (!setupConfig?.nodeRegistration || setupConfig.nodeStatusUnavailable) return;
  const form = event.currentTarget;
  const button = form.querySelector('button');
  const status = $('#protocol-switch-status');
  button.disabled = true;
  const disabled = [...form.querySelectorAll('input[type="checkbox"]:not(:checked)')].map(input => input.value);
  for (const input of form.querySelectorAll('input')) input.disabled = true;
  status.textContent = 'Publishing protocol policy…';
  try {
    await api.saveProtocols(disabled);
    form.dataset.awaiting = '';
    delete form.dataset.dirty;
    if (!await refreshNodes()) status.textContent = 'Settings saved. Waiting to refresh node status.';
  } catch (error) {
    status.textContent = error.message;
    button.disabled = false;
    for (const input of form.querySelectorAll('input')) input.disabled = false;
  }
});

async function refreshNodes() {
  const current = ++setupRequest;
  try {
    const [config, accounts] = await Promise.all([api.setup(), api.list()]);
    if (current === setupRequest && signedIn && setupConfig) {
      applySetup({ ...config, graphUsers: accounts.users });
      return true;
    }
  } catch {
    if (current === setupRequest && signedIn) $('#exit-status').textContent = 'Could not refresh node status.';
  }
}

$('#test-routes').addEventListener('click', async event => {
  const button = event.currentTarget;
  const summary = $('#check-menu summary');
  const label = $('#check-menu-label');
  if (!setupConfig || button.disabled) return;
  const config = setupConfig;
  const routes = configuredRoutes(config);
  const showProgress = completed => {
    button.textContent = `Testing routes ${completed}/${routes.length}`;
    label.textContent = `Check ${completed}/${routes.length}`;
    summary.style.setProperty('--test-progress', `${completed / routes.length * 100}%`);
  };
  button.disabled = true;
  summary.dataset.testing = '';
  showProgress(0);
  try {
    for (const [index, route] of routes.entries()) {
      if (setupConfig !== config || !signedIn) break;
      topology.setTiming(route.id, { status: 'Testing…' });
      const result = await api.routeLatency(route.id).catch(() => ({ status: 'Test unavailable' }));
      if (setupConfig !== config || !signedIn) break;
      topology.setTiming(route.id, result);
      showProgress(index + 1);
    }
  } finally {
    delete summary.dataset.testing;
    summary.style.removeProperty('--test-progress');
    button.disabled = false;
    button.textContent = 'Test routes';
    label.textContent = 'Check';
  }
});

$('#refresh-exits').addEventListener('click', () => void refreshNodes());
setInterval(async () => {
  const config = setupConfig;
  if (!signedIn || !config || $('#topology').hidden || $('#test-routes').disabled) return;
  if ((config.protocolPending?.length || Object.hasOwn($('#protocol-switches').dataset, 'awaiting')) && !Object.hasOwn($('#protocol-switches').dataset, 'dirty')) {
    await refreshNodes();
    return;
  }
  try {
    const results = await api.health();
    if (config === setupConfig && signedIn) {
      for (const [id, timing] of Object.entries(results)) topology.setTiming(id, timing);
    }
  } catch {
    // The existing results retain their timestamps while the controller is unavailable.
  }
}, 30000);
const addNodeDialog = $('#add-node-dialog');
const unifiedNodeDialog = $('#unified-node-dialog');
let nodeRegistrationSession;
function showNodeStep(step) {
  const session = nodeRegistrationSession;
  if (!session) return;
  session.step = step;
  $('#unified-node-fields').hidden = step !== 0;
  $('#unified-node-access').hidden = step !== 1;
  $('#unified-node-install').hidden = step !== 2;
  $('#unified-node-connection').hidden = step !== 3;
  $('#unified-node-register').hidden = step !== 1;
  $('#unified-node-back').hidden = step !== 1;
  $('#unified-node-next').hidden = step === 1 || step === 2 || (step === 3 && session.ready);
  $('#unified-node-next').disabled = step === 3;
  $('#unified-node-copy').hidden = step !== 2;
  $('#unified-node-close').hidden = step === 1;
  $('#unified-node-close').textContent = step === 0 ? 'Cancel' : 'Close';
  $('#unified-node-next').textContent = step === 0 ? 'Continue' : 'Checking…';
  $('#unified-node-route').hidden = step !== 3 || !session.ready;
  const titles = ['Add node', 'Who can use this exit?', 'Install the agent', session.ready ? 'Node connected' : 'Connecting node'];
  const descriptions = ['Connect a server to OREM. Its role determines the settings below.', 'Select the users whose access policies will be sent to this server.', 'Registration is ready. Run the install command as root on the server.', session.ready ? 'The server is ready. Add a route to make it available to users.' : 'The agent is checking the connection and applying its first policy.'];
  $('#unified-node-title').textContent = titles[step];
  $('#unified-node-description').textContent = descriptions[step];
  for (const item of $('#unified-node-steps').children) {
    const index = Number(item.dataset.nodeStep);
    item.classList.toggle('complete', index < step);
    if (index === step) item.setAttribute('aria-current', 'step');
    else item.removeAttribute('aria-current');
  }
  $('#unified-node-error').textContent = '';
  unifiedNodeDialog.querySelector('.modal-body').scrollTop = 0;
}
function readNodeForm() {
  const role = $('#unified-node-role').value;
  const relay = role !== 'exit', exit = role !== 'relay';
  return { id: $('#unified-node-id').value.trim(), relay, exit, payload: {
    address: $('#unified-node-address').value.trim(), linkPort: Number($('#unified-link-port').value),
    firstPort: relay ? Number($('#unified-first-port').value) : 0,
    lastPort: relay ? Number($('#unified-last-port').value) : 0,
    gatewayPort: exit ? Number($('#unified-gateway-port').value) : 0,
    exitHost: exit ? $('#unified-exit-host').value.trim().toLowerCase() : '',
    ingress: exit ? $('#unified-exit-ingress').value : '',
    webUpstream: exit ? $('#unified-web-upstream').value.trim() : '',
    legacyRoot: !$('#unified-master-fields').hidden ? $('#unified-legacy-root').value.trim() : '',
    users: exit ? [...$('#unified-exit-users').querySelectorAll('input:checked')].map(input => input.value) : [],
  }};
}
function nodeFormIssue(issue) {
  if (issue[0] !== 'exit-users') showNodeStep(0);
  showNodeFieldIssue($('#unified-' + (['id', 'address'].includes(issue[0]) ? 'node-' : '') + issue[0]), issue[1]);
}
function advanceNodeStep() {
  if (nodeRegistrationSession?.id) { showNodeStep(3); void refreshNodes().then(renderNodeConnection); return; }
  const {id, payload, relay, exit} = readNodeForm();
  const issue = validateNodeForm(id, payload, relay, exit, false);
  if (issue) { nodeFormIssue(issue); return; }
  if (exit) showNodeStep(1);
  else $('#unified-node-form').requestSubmit($('#unified-node-register'));
}
function renderNodeConnection() {
  const session = nodeRegistrationSession;
  if (!session?.id || !unifiedNodeDialog.open) return;
  const node = setupConfig?.nodes.find(node => node.policy?.id === session.id);
  const policy = node?.policy;
  session.ready = Boolean(policy?.online && !policy.pending && policy.applied > 0 && policy.applied >= policy.published);
  if (policy?.pending) session.awaitingEnrollment = true;
  const connected = policy && !policy.pending && (session.awaitingEnrollment || policy.online || policy.applied > 0);
  if (session.step === 2 && connected) showNodeStep(3);
  if (session.step !== 3) return;
  const rows = [
    ['Registration accepted', true, 'Identity saved'],
    ['Policy applied', Boolean(policy?.applied > 0 && policy.applied >= policy.published), policy?.applied ? 'Version ' + policy.applied : 'Waiting'],
    [session.payload.exitHost ? 'HTTPS entry verified by agent' : 'Relay agent', session.ready, session.ready ? 'Ready' : 'Waiting for acknowledgement'],
  ];
  $('#unified-node-checks').innerHTML = rows.map(([name, ok, detail]) => `<li class="${ok ? '' : 'pending'}">${icon(ok ? 'check' : 'refresh')}<span>${name}</span><small>${esc(detail)}</small></li>`).join('');
  $('#unified-node-attention').textContent = session.ready
    ? 'Registration, keys and policy are stored on the node.'
    : 'You can close this dialog. The server continues connecting in the background. If installation reports an error, keep the registration and check the agent journal.';
  $('#unified-node-title').textContent = session.ready ? 'Node connected' : 'Connecting node';
  $('#unified-node-description').textContent = session.ready ? 'The server is ready. Add a route to make it available to users.' : 'Waiting for the agent to acknowledge its policy and listeners.';
  $('#unified-node-route').hidden = !session.ready;
  $('#unified-node-next').hidden = session.ready;
  const delayed = !session.ready && Date.now() - session.registeredAt > 90000;
  $('#unified-node-next').disabled = !delayed;
  $('#unified-node-next').textContent = delayed ? 'Check again' : 'Checking…';
  if (delayed) $('#unified-node-attention').textContent = 'The agent has not confirmed readiness yet. Check the install output and its systemd journal. The registration is saved; do not delete the node to retry.';
}
$('#unified-node-next').addEventListener('click', advanceNodeStep);
$('#unified-node-back').addEventListener('click', () => showNodeStep(0));
$('#unified-node-route').addEventListener('click', () => {
  const session = nodeRegistrationSession;
  if (!session?.ready) return;
  unifiedNodeDialog.close();
  if (session.payload.exitHost) openExitRoute(session.id);
  else openRouteEditor('compose', undefined, [session.payload.address + ':' + session.payload.firstPort]);
});
setInterval(async () => {
  if (!signedIn || !unifiedNodeDialog.open || !nodeRegistrationSession?.id) return;
  await refreshNodes();
  renderNodeConnection();
}, 3000);
function syncNodeCapabilities() {
  const role = $('#unified-node-role').value;
  const relay = role !== 'exit', exit = role !== 'relay';
  $('#unified-relay-fields').hidden = !relay;
  $('#unified-exit-fields').hidden = !exit;
  $('#unified-relay-fields').querySelectorAll('input').forEach(input => { input.disabled = !relay; });
  $('#unified-exit-fields').querySelectorAll('input').forEach(input => { input.disabled = !exit; });
  $('#unified-exit-host').required = exit;
  $('#unified-gateway-field').hidden = !exit;
  $('#unified-gateway-port').disabled = !exit;
  $('#unified-gateway-port').required = exit;
  $('#unified-ingress-hint').textContent = $('#unified-exit-ingress').value === 'traefik'
    ? 'Uses the running Traefik and its watched file provider.'
    : 'Caddy needs public TCP ports 80 and 443.';
  const master = exit && $('#unified-exit-host').value.trim().toLowerCase() === setupConfig?.exit;
  $('#unified-web-upstream').required = master;
  $('#unified-web-hint').textContent = (master ? 'Required for the existing controller. ' : 'Leave empty to show the default page. ') +
    'Use a separate HTTPS origin or a loopback HTTP address with a port. Never point it back to the public exit.';
  $('#unified-master-fields').hidden = !master;
  $('#unified-master-fields').querySelectorAll('input').forEach(input => { input.disabled = !master; input.required = master; });
}
let nodeFieldIssue;
function clearNodeFieldIssue() {
  if (!nodeFieldIssue) return;
  const { field, message, description } = nodeFieldIssue;
  field.removeAttribute('aria-invalid');
  if (description) field.setAttribute('aria-describedby', description);
  else field.removeAttribute('aria-describedby');
  message.remove();
  nodeFieldIssue = null;
}
function showNodeFieldIssue(field, text) {
  clearNodeFieldIssue();
  const message = document.createElement('span');
  message.className = 'route-field-error';
  message.id = 'node-field-error';
  message.setAttribute('role', 'alert');
  message.textContent = text;
  const description = field.getAttribute('aria-describedby');
  field.closest('label, fieldset').append(message);
  field.setAttribute('aria-invalid', 'true');
  field.setAttribute('aria-describedby', [description, message.id].filter(Boolean).join(' '));
  nodeFieldIssue = { field, message, description };
  const details = field.closest('details');
  if (details) details.open = true;
  field.focus();
}
function validateNodeForm(id, payload, relay, exit, checkUsers = true) {
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(id) || ['local', 'direct'].includes(id)) {
    return ['id', 'Start with a lowercase letter. Use up to 32 lowercase letters, digits or hyphens. Local and direct are reserved.'];
  }
  const octets = payload.address.split('.');
  if (octets.length !== 4 || octets.some(part => !/^(?:0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) ||
      payload.address === '0.0.0.0' || (Number(octets[0]) >= 224 && Number(octets[0]) <= 239) || payload.address.startsWith('10.247.')) {
    return ['address', "Enter an IPv4 address outside OREM's private link range."];
  }
  const port = value => Number.isInteger(value) && value >= 1024 && value <= 65535;
  if (payload.linkPort !== 443 && !port(payload.linkPort)) return ['link-port', 'Use UDP 443 or a port from 1024 to 65535.'];
  if (relay && !port(payload.firstPort)) return ['first-port', 'Enter a TCP port from 1024 to 65535.'];
  if (relay && (!port(payload.lastPort) || payload.lastPort < payload.firstPort || payload.lastPort - payload.firstPort >= 32)) {
    return ['last-port', 'Choose an inclusive range of up to 32 TCP ports.'];
  }
  if (!exit) return;
  if (!payload.exitHost) return ['exit-host', 'Enter the public hostname.'];
  if (!port(payload.gatewayPort)) return ['gateway-port', 'Enter a TCP port from 1024 to 65535.'];
  if (!payload.webUpstream && $('#unified-web-upstream').required) return ['web-upstream', 'Enter the existing website origin.'];
  if (payload.webUpstream) {
    const origin = URL.parse(payload.webUpstream);
    if (!origin || !/^https?:\/\/[^/?#\s]+$/.test(payload.webUpstream) || origin.username || origin.password ||
        origin.hostname.replace(/\.$/, '') === payload.exitHost) return ['web-upstream', 'Enter a separate origin URL without a path, credentials, query or fragment.'];
    if (origin.protocol === 'http:' && (!/^http:\/\/(?:127\.0\.0\.1|\[::1\]):\d+$/.test(payload.webUpstream) || !port(Number(origin.port)))) {
      return ['web-upstream', 'Use HTTPS or HTTP on 127.0.0.1 or [::1] with a port from 1024 to 65535.'];
    }
  }
  if ($('#unified-legacy-root').required && !payload.legacyRoot.startsWith('/')) return ['legacy-root', 'Enter the absolute path to the existing controller checkout.'];
  if (checkUsers && !payload.users.length) return ['exit-users', 'Select at least one user.'];
}
function openUnifiedNode() {
  nodeRegistrationSession = {step: 0};
  clearNodeFieldIssue();
  $('#unified-node-form').reset();
  $('#unified-node-network').open = false;
  const list = $('#unified-exit-users');
  list.querySelectorAll('label').forEach(label => label.remove());
  for (const user of users) {
    const label = document.createElement('label');
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox'; checkbox.value = user.name;
    label.className = 'route-next-option';
    const name = document.createElement('span');
    name.textContent = user.name;
    label.append(checkbox, name);
    list.append(label);
  }
  $('#unified-node-title').textContent = 'Add node';
  $('#unified-node-fields').hidden = false;
  $('#unified-node-install').hidden = true;
  $('#unified-node-register').hidden = false;
  $('#unified-node-error').textContent = '';
  $('#unified-node-copy-status').textContent = '';
  syncNodeCapabilities();
  showNodeStep(0);
  unifiedNodeDialog.showModal();
  $('#unified-node-role').focus();
}
$('#add-node').addEventListener('click', () => {
  if (setupConfig?.nodeRegistration && setupConfig?.enrollment) openUnifiedNode();
  else addNodeDialog.showModal();
});
$('#unified-node-role').addEventListener('change', syncNodeCapabilities);
$('#unified-exit-ingress').addEventListener('change', syncNodeCapabilities);
$('#unified-node-fields').addEventListener('input', event => {
  if (nodeFieldIssue?.field === event.target || nodeFieldIssue?.field.contains(event.target) || event.target.id === 'unified-node-role') {
    clearNodeFieldIssue();
  }
});
$('#unified-exit-host').addEventListener('input', syncNodeCapabilities);
$('#unified-node-close').addEventListener('click', () => unifiedNodeDialog.close());
unifiedNodeDialog.addEventListener('close', () => { $('#unified-node-command').textContent = ''; });
unifiedNodeDialog.addEventListener('cancel', event => { if ($('#unified-node-register').disabled) event.preventDefault(); });
$('#unified-node-copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('#unified-node-command').textContent); $('#unified-node-copy-status').textContent = 'Copied.'; }
  catch { $('#unified-node-copy-status').textContent = 'Select and copy the command.'; }
});
$('#unified-node-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (nodeRegistrationSession?.id) return;
  const {id, payload, relay, exit} = readNodeForm();
  if (nodeRegistrationSession.step === 0 && exit) { advanceNodeStep(); return; }
  const button = $('#unified-node-register');
  const error = $('#unified-node-error');
  error.textContent = '';
  clearNodeFieldIssue();
  const issue = validateNodeForm(id, payload, relay, exit);
  if (issue) {
    nodeFormIssue(issue);
    return;
  }
  button.disabled = true;
  const session = nodeRegistrationSession;
  try {
    const result = await api.registerNode(id, payload);
    if (!unifiedNodeDialog.open || nodeRegistrationSession !== session) return;
    $('#unified-node-command').textContent = result.command;
    nodeRegistrationSession.id = id;
    nodeRegistrationSession.payload = payload;
    nodeRegistrationSession.registeredAt = Date.now();
    $('#unified-node-summary').innerHTML = `<dt>Node</dt><dd>${esc(id)}</dd><dt>Address</dt><dd><code>${esc(payload.address)}</code></dd><dt>Ingress</dt><dd>${payload.exitHost ? payload.ingress === 'traefik' ? 'Existing Traefik' : 'Dedicated OREM' : 'Relay'}</dd>`;
    showNodeStep(2);
    void refreshNodes();
  } catch (failure) {
    const field = ['id', 'address'].includes(failure.field) ? 'node-' + failure.field : failure.field;
    const input = field && document.getElementById('unified-' + field);
    if (input) { showNodeStep(field === 'exit-users' ? 1 : 0); showNodeFieldIssue(input, failure.message); }
    else error.textContent = failure.message;
  }
  finally { button.disabled = false; }
});
$('#add-exit').addEventListener('click', () => {
  addNodeDialog.close();
  const list = $('#exit-users');
  list.querySelectorAll('label').forEach(label => label.remove());
  for (const user of users) {
    const label = document.createElement('label');
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.value = user.name;
    label.className = 'route-next-option';
    const name = document.createElement('span');
    name.textContent = user.name;
    label.append(checkbox, name);
    list.append(label);
  }
  $('#exit-id').value = '';
  $('#exit-title').textContent = 'Register exit node';
  $('#exit-description').textContent = 'Choose which users can connect through this exit.';
  $('#exit-fields').hidden = false;
  $('#exit-error').textContent = '';
  clearExitCredentials();
  $('#exit-credentials').hidden = true;
  $('#exit-register').hidden = false;
  $('#exit-dialog').showModal();
});
$('#exit-close').addEventListener('click', () => $('#exit-dialog').close());
function clearExitCredentials() {
  $('#exit-bootstrap').textContent = '';
  $('#exit-settings').textContent = '';
  $('#exit-public-key').textContent = '';
  $('#exit-copy-status').textContent = '';
}
$('#exit-dialog').addEventListener('close', clearExitCredentials);
$('#exit-credentials').addEventListener('click', async event => {
  const button = event.target.closest('[data-copy-exit]');
  if (!button) return;
  const block = document.getElementById(button.dataset.copyExit);
  const status = $('#exit-copy-status');
  try {
    await navigator.clipboard.writeText(block.textContent);
    status.textContent = 'Copied.';
  } catch {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(block);
    selection.removeAllRanges();
    selection.addRange(range);
    status.textContent = 'Press Ctrl+C or Command+C to copy.';
  }
});
$('#exit-form').addEventListener('submit', async event => {
  event.preventDefault();
  const id = $('#exit-id').value.trim();
  const allowed = [...$('#exit-users').querySelectorAll('input:checked')].map(input => input.value);
  const error = $('#exit-error');
  if (!allowed.length) { error.textContent = 'Select at least one user.'; return; }
  const button = $('#exit-register');
  button.disabled = true;
  error.textContent = '';
  try {
    const exit = await api.registerExit(id, allowed);
    if (!$('#exit-dialog').open) return;
    $('#exit-settings').textContent = [
      `EXIT_NODE_ID=${exit.id}`,
      `EXIT_NODE_POLICY_URL=${exit.policyURL || 'https://MASTER_HOST/exit-policy/' + exit.id}`,
      `EXIT_NODE_TOKEN=${exit.token}`,
    ].join('\n');
    $('#exit-public-key').textContent = exit.publicKey;
    const policy = exit.policyURL || 'https://MASTER_HOST/exit-policy/' + exit.id;
    $('#exit-bootstrap').textContent = [
      "EXIT_TLS_DIR=./tls EXIT_BIND=0.0.0.0 sh deploy/exit/managed/bootstrap.sh <<'NAIVE_NODE'",
      exit.id, policy, exit.token, exit.publicKey, 'NAIVE_NODE',
    ].join('\n') + '\n';
    $('#exit-title').textContent = 'Exit registered';
    $('#exit-description').textContent = 'Install the exit using the command below. The token is shown once.';
    $('#exit-credentials').hidden = false;
    $('#exit-fields').hidden = true;
    button.hidden = true;
    $('#exit-credentials [data-copy-exit]').focus();
    void refreshNodes();
  } catch (failure) {
    error.textContent = failure.message;
  } finally {
    button.disabled = false;
  }
});

function automaticRouteName(config, route, routes = []) {
  const nodeName = (key, fallback) => {
    const node = config.nodes.find(node => node.id === key || (key.startsWith('relay:') && node.role === 'relay' && nodeCodeKey(node.id) === nodeCodeKey(key)));
    const name = node?.name;
    return config.nodeIDs?.[nodeCodeKey(key)] || config.nodeLabels?.[nodeCodeKey(key)] || config.nodeLabels?.[key] || (name && !['Relay', 'Stack exit', key.slice(5)].includes(name) ? name : fallback);
  };
  const parts = route.hops.map((hop, index) => {
    const host = hop.slice(0, hop.lastIndexOf(':'));
    const parallel = routes.some(other => other.id !== route.id && other.exitId === route.exitId && other.hops.length === route.hops.length && other.hops.every((value, i) => value.split(':')[0] === route.hops[i].split(':')[0]) && other.hops.findIndex((value, i) => value !== route.hops[i]) === index);
    return nodeName('relay:' + hop, host) + (parallel ? ':' + hop.split(':')[1] : '');
  });
  return [...(parts.length ? parts : ['Direct']), nodeName('exit:' + route.exitId, route.host || config.exit || route.exitId)].join(' › ');
}
const configuredRoutes = config => {
  const routes = [config.direct ?? {id: 'direct', hops: [], exitId: 'local', host: config.exit}, ...config.routes];
  return routes.map(route => {
    const caption = config.codedRoutes?.[route.id]?.caption || automaticRouteName(config, route, routes);
    return {...route, label: caption, caption, profileLabel: config.codedRoutes?.[route.id]?.profile, disabledProtocols: config.disabledProtocols ?? []};
  });
};

const nodeEditDialog = $('#node-edit-dialog');
function validRouteCode(value) {
  return value === value.trim() && [...value].length <= 12 && /^[\p{L}\p{Nd}\p{So}\p{Sk}\p{M}\u200d ]+$/u.test(value) && /[\p{L}\p{Nd}\p{So}]/u.test(value);
}
const nodeEditName = $('#node-edit-name');
const nodeEditCode = $('#node-edit-code');
const nodeEditError = $('#node-edit-error');
let editedNode;

function renameNode(key, name) {
  editedNode = key;
  $('#node-edit-registration').value = setupConfig?.nodes.find(node => node.id === key)?.policy?.id || 'Not registered';
  nodeEditName.value = name;
  nodeEditCode.value = setupConfig?.nodeIDs?.[nodeCodeKey(key)] ?? '';
  nodeEditName.removeAttribute('aria-invalid');
  nodeEditCode.removeAttribute('aria-invalid');
  nodeEditError.textContent = '';
  nodeEditDialog.showModal();
  nodeEditName.focus();
  nodeEditName.setSelectionRange(0, 0);
}

$('#node-edit-cancel').addEventListener('click', () => nodeEditDialog.close());
$('#node-edit-form').addEventListener('submit', async event => {
  event.preventDefault();
  const key = editedNode;
  const label = nodeEditName.value.trim();
  const code = nodeEditCode.value.trim().toUpperCase();
  const duplicate = code && Object.entries(setupConfig?.nodeIDs ?? {}).some(([id, value]) => id !== nodeCodeKey(key) && value === code);
  const error = !label ? 'Enter a node name.' : code && !validRouteCode(code)
    ? 'Use 1–12 letters, digits or emoji, with spaces between them.' : duplicate ? 'This route code is already in use.' : '';
  nodeEditName.removeAttribute('aria-invalid');
  nodeEditCode.removeAttribute('aria-invalid');
  nodeEditError.textContent = error;
  if (error) {
    const field = label ? nodeEditCode : nodeEditName;
    field.closest('label').append(nodeEditError);
    field.setAttribute('aria-invalid', 'true');
    field.focus();
    return;
  }
  const save = $('#node-edit-save');
  save.disabled = true;
  try {
    await api.renameNode(key, label, code);
    nodeEditDialog.close();
    await showView('setup');
    toast('Node updated');
  } catch (error) {
    if (nodeEditDialog.open) nodeEditError.textContent = error.message;
    else toast(error.message);
  } finally {
    save.disabled = false;
  }
});

function openExitRoute(id) {
  if (!setupConfig || !availableExits.length) return;
  openRouteEditor('direct', undefined, [], id);
}
$('#add-exit-route').addEventListener('click', () => openExitRoute());

function renderTopology(config) {
  const routes = configuredRoutes(config);
  $('[data-route-action=extend]').disabled = !routes.some(route => route.hops.length);
  topology.set(config, routes, relayExitChoices(routes).map(route => 'exit:' + route.exitId));
}

const relayNodeDialog = $('#relay-node-dialog');
let registeringRoute;
let relayDialogRevision = 0;

function openRelayRegistration(address, standalone = false) {
  const route = standalone ? null : configuredRoutes(setupConfig).find(candidate => candidate.hops[0] === address);
  if (!standalone && !route) return;
  registeringRoute = route?.id;
  relayDialogRevision++;
  $('#relay-node-route').textContent = standalone ? 'Choose the address and free TCP ports for this server.' : route.label + ' at ' + address;
  $('#relay-node-id').value = route ? route.id + '-entry' : '';
  const upstream = $('#relay-node-upstream');
  upstream.value = route?.hops[1] ?? '';
  upstream.disabled = standalone;
  upstream.closest('label').hidden = standalone;
  $('#managed-relay-fields').hidden = !standalone;
  $('#managed-relay-address').required = standalone;
  $('#managed-relay-address').value = '';
  $('#relay-node-fields').hidden = false;
  $('#relay-node-install').hidden = true;
  $('#relay-node-register').hidden = false;
  $('#relay-node-register').disabled = false;
  $('#relay-node-error').textContent = '';
  relayNodeDialog.showModal();
}

$('#add-managed-relay').addEventListener('click', () => {
  if (!setupConfig?.enrollment) return;
  addNodeDialog.close();
  openRelayRegistration('', true);
});

$('#relay-node-form').addEventListener('submit', async event => {
  event.preventDefault();
  const generation = relayDialogRevision;
  const button = $('#relay-node-register');
  const error = $('#relay-node-error');
  error.textContent = '';
  button.disabled = true;
  try {
    const id = $('#relay-node-id').value.trim();
    const standalone = !registeringRoute;
    const first = Number($('#managed-relay-first-port').value);
    const last = Number($('#managed-relay-last-port').value);
    if (standalone && (!Number.isInteger(first) || !Number.isInteger(last) ||
        first < 1024 || last > 65535 || last < first || last - first >= 32)) {
      error.textContent = 'Choose a range of up to 32 TCP ports between 1024 and 65535.';
      return;
    }
    const node = standalone
      ? await api.registerManagedRelay(id, $('#managed-relay-address').value.trim())
      : await api.registerRelay(id, registeringRoute, $('#relay-node-upstream').value.trim());
    if (generation !== relayDialogRevision || !relayNodeDialog.open) return;
    $('#relay-node-install-help').textContent = standalone
      ? 'Run the command as root on the relay server. The token is shown once.'
      : 'Save the public key in the entry’s key volume and pass these settings to its container. The token is shown once.';
    $('#relay-node-copy').textContent = standalone ? 'Copy install command' : 'Copy settings';
    $('#relay-node-settings').textContent = standalone
      ? managedRelayCommand(node, setupConfig.enrollment, first, last)
      : [
      `NODE_POLICY_ID=${node.id}`,
      `NODE_POLICY_URL=${node.policyURL}`,
      `NODE_POLICY_TOKEN=${node.token}`,
      'NODE_POLICY_KEY=/keys/node-policy.key',
      'NODE_POLICY_STATE=/keys/policy',
      '',
      'node-policy.key',
      node.publicKey,
      ].join('\n');
    $('#relay-node-fields').hidden = true;
    $('#relay-node-install').hidden = false;
    button.hidden = true;
    $('#relay-node-copy').focus();
    void refreshNodes();
  } catch (failure) {
    if (generation === relayDialogRevision) error.textContent = failure.message;
  } finally {
    if (generation === relayDialogRevision) button.disabled = false;
  }
});
$('#relay-node-copy').addEventListener('click', async () => {
  const settings = $('#relay-node-settings');
  try {
    await navigator.clipboard.writeText(settings.textContent);
    toast('Relay settings copied');
  } catch {
    const range = document.createRange();
    range.selectNodeContents(settings);
    window.getSelection().removeAllRanges();
    window.getSelection().addRange(range);
  }
});
$('#relay-node-close').addEventListener('click', () => relayNodeDialog.close());
relayNodeDialog.addEventListener('close', () => {
  relayDialogRevision++;
  $('#relay-node-settings').textContent = '';
});

async function changeRelayUpstream(id) {
  const node = setupConfig.nodes.find(node => node.policy?.id === id && node.policy?.relay);
  if (!node) return;
  const expected = node.policy.relay.upstream;
  const upstream = await ask({
    title: 'Change relay upstream', desc: 'The relay checks the new address before using it for new connections.',
    field: 'Upstream address', value: expected, ok: 'Publish', validate: value => value ? '' : 'Enter an upstream address.',
  });
  if (!upstream || upstream === expected) return;
  try {
    await api.setRelayUpstream(id, expected, upstream);
    await refreshNodes();
    toast('Relay configuration published');
  } catch (error) {
    toast(error.message);
  }
}

const reconnectDialog = $('#reconnect-dialog');
let reconnectHop;
let reconnectPlan;
let reconnectRequest = 0;
let reconnectApplying = false;

function resetReconnect() {
  reconnectRequest++;
  reconnectPlan = null;
  $('#reconnect-exit').disabled = false;
  $('#reconnect-fields').hidden = false;
  $('#reconnect-current').hidden = false;
  $('#reconnect-back').hidden = true;
  $('#reconnect-submit').disabled = !$('#reconnect-exit').options.length;
  $('#reconnect-review').replaceChildren();
  $('#reconnect-review').hidden = true;
  $('#reconnect-submit').textContent = 'Review';
  $('#reconnect-error').textContent = '';
}

function openReconnect(hop) {
  const routes = configuredRoutes(setupConfig);
  const current = new Set(routes.filter(route => route.hops.includes(hop)).map(route => route.exitId));
  const exits = relayExitChoices(routes).filter(route => route.host && !current.has(route.exitId));
  reconnectHop = hop;
  $('#reconnect-title').textContent = 'Reconnect ' + nodeLabel(setupConfig, 'relay:' + hop, hop);
  $('#reconnect-description').textContent = 'Choose the exit for routes that use this relay.';
  $('#reconnect-current-facts').innerHTML = `<dt>Exit</dt><dd>${[...current].map(id => esc(nodeLabel(setupConfig, 'exit:' + id, id))).join(', ')}</dd><dt>Affected routes</dt><dd>${routes.filter(route => route.hops.includes(hop)).map(route => esc(route.label)).join(', ')}</dd>`;
  $('#reconnect-exit').replaceChildren(...exits.map(exit =>
    new Option(nodeLabel(setupConfig, 'exit:' + exit.exitId, exit.exitId), exit.exitId)));
  $('#reconnect-port-field').hidden = !routes.some(route => route.hops.indexOf(hop) > 0);
  $('#reconnect-port').disabled = $('#reconnect-port-field').hidden;
  resetReconnect();
  $('#reconnect-submit').disabled = !exits.length;
  if (!exits.length) $('#reconnect-error').textContent = 'No other managed exit is ready for relay traffic.';
  reconnectDialog.showModal();
}

function reviewPath(nodes, label) {
  return `<div class="modal-path" aria-label="${esc(label)}">${nodes.map((node, index) => `<div class="modal-path-row">${icon(index === 0 ? 'device' : index === nodes.length - 1 ? 'server' : 'relay')}<div><strong>${esc(index === 0 ? 'Users' : node)}</strong></div></div>`).join('')}</div>`;
}

function renderReconnect(plan, draft) {
  const review = $('#reconnect-review');
  const cards = plan.routes.map(route => `
    <section>
      <h3>${esc(route.label || route.id)}</h3>
      ${reviewPath(['Users', ...route.after], 'Proposed connection')}
      <dl class="modal-review"><dt>Current exit</dt><dd>${esc(route.before.at(-1))}</dd><dt>New exit</dt><dd>${esc(route.after.at(-1))}</dd><dt>Preserved</dt><dd>Route IDs, users and subscription URLs</dd></dl>
      ${!plan.ready && setupConfig.nodes.some(node => node.policy?.online && node.policy?.relay?.route === route.id)
        ? `<button class="btn sm" type="button" data-prepare-identity="${esc(route.id)}">Prepare identity on relay</button>
           <p data-prepare-status role="status"></p>` : ''}
    </section>`).join('');
  review.innerHTML = `
    ${cards}
    <p>After applying, refresh the existing subscriptions to get the new profiles.</p>
    ${plan.ready ? '<p role="status">The new path is ready to apply.</p>' : `
      <section class="relay-commands"><h3>Prepare the new path</h3>
        <p>Keep the current path running while you prepare the relays below.</p>
        <details><summary>Deployment commands</summary><div data-reconnect-commands></div></details>
      </section>`}`;
  review.hidden = false;
  $('#reconnect-fields').hidden = true;
  $('#reconnect-current').hidden = true;
  $('#reconnect-back').hidden = false;
  $('#reconnect-title').textContent = 'Review reconnection';
  for (const button of review.querySelectorAll('[data-prepare-identity]')) {
    button.addEventListener('click', async () => {
      button.disabled = true;
      const status = button.nextElementSibling;
      try {
        await api.reconnect('prepare-identity', { ...draft, revision: plan.revision, route: button.dataset.prepareIdentity });
        status.textContent = 'Identity preparation queued. The current route is still active.';
      } catch (error) {
        status.textContent = error.message;
        button.disabled = false;
      }
    });
  }
  if (plan.ready) return;
  const commands = review.querySelector('[data-reconnect-commands]');
  const transport = new Set();
  plan.routes.forEach(route => {
    const enrollment = {
      ...setupConfig.enrollment, route: route.id, instanceSuffix: '-to-' + draft.exitId,
      url: 'https://' + plan.host + '/relay-enroll', gateway: plan.gateway, gatewayName: plan.host,
      invite: id => api.reconnect('invite', { ...draft, revision: plan.revision, route: id }),
      replace: id => api.reconnect('replace', { ...draft, revision: plan.revision, route: id }),
    };
    renderRelayCommands(commands, route.hops, plan.host, 'btn', enrollment, transport);
  });
}

$('#reconnect-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('#reconnect-submit');
  const exit = $('#reconnect-exit');
  const error = $('#reconnect-error');
  const port = $('#reconnect-port');
  const request = ++reconnectRequest;
  const draft = { hop: reconnectHop, exitId: exit.value, transitPort: port.disabled ? 0 : Number(port.value) };
  error.textContent = '';
  button.disabled = true;
  exit.disabled = true;
  try {
    if (!reconnectPlan) {
      const plan = await api.reconnect('preview', draft);
      if (!reconnectDialog.open || request !== reconnectRequest) return;
      renderReconnect(plan, draft);
      reconnectPlan = { ...draft, revision: plan.revision };
      button.textContent = 'Check and reconnect';
      return;
    }
    reconnectApplying = true;
    $('#reconnect-back').disabled = true;
    $('#reconnect-title').textContent = 'Checking the new destination';
    $('#reconnect-cancel').disabled = true;
    port.disabled = true;
    button.textContent = 'Waiting for exit…';
    await api.reconnect('apply', reconnectPlan);
    if (request !== reconnectRequest) return;
    reconnectDialog.close();
    await showView('setup');
    toast('Relay reconnected. The exit has acknowledged the new route policy.');
  } catch (failure) {
    if (reconnectDialog.open && request === reconnectRequest) error.textContent = failure.message;
  } finally {
    if (reconnectApplying) {
      reconnectApplying = false;
      $('#reconnect-back').disabled = false;
      $('#reconnect-cancel').disabled = false;
      port.disabled = $('#reconnect-port-field').hidden;
    }
    if (request === reconnectRequest) {
      if (reconnectPlan) button.textContent = 'Check and reconnect';
      button.disabled = false;
      exit.disabled = false;
    }
  }
});
$('#reconnect-exit').addEventListener('change', resetReconnect);
$('#reconnect-port').addEventListener('input', resetReconnect);
$('#reconnect-back').addEventListener('click', resetReconnect);
$('#reconnect-cancel').addEventListener('click', () => reconnectDialog.close());
reconnectDialog.addEventListener('cancel', event => {
  if (reconnectApplying) event.preventDefault();
});
reconnectDialog.addEventListener('close', resetReconnect);

const routeDialog = $('#route-dialog');
let routeEditor;
let routeDraft;

const editableRoute = route => !setupConfig.enrollment && route.hops.length > 0;

function relayExitChoices(routes) {
  const exits = routes.filter(route => route.id !== "direct" && route.host && !route.hops.length &&
    setupConfig.enrollment && registeredExits.some(exit => exit.id === route.exitId && exit.relayPort));
  return [routes[0], ...exits];
}

$('#compose-route').addEventListener('click', () => topology.startDraft());

function updateRoutePathPreview() {
  const compose = routeEditor?.mode === 'compose';
  $('#route-path-preview').hidden = !compose || $('#route-fields').hidden;
  $('#route-direct-hint').hidden = $('#route-hops').children.length > 0;
  if (!compose) return;
  const hops = [...$('#route-hops').querySelectorAll('select')].map(select => select.selectedOptions[0]?.textContent || 'Choose a relay');
  const exit = $('#route-exit').selectedOptions[0]?.textContent || 'Choose an exit';
  $('#route-path-preview').innerHTML = reviewPath(['Users', ...hops, exit], 'Connection path');
}
function addRouteHop(address = '') {
  const list = $('#route-hops');
  const row = document.createElement('div');
  row.className = 'route-hop';
  row.innerHTML = '<label><span>Relay</span><select></select></label>' +
    '<label><span>TCP port</span><input type="number" min="1" max="65535" inputmode="numeric"></label>' +
    `<button class="btn route-hop-remove" type="button" aria-label="Remove relay" title="Remove relay">${icon('trash')}</button>`;
  const select = row.querySelector('select');
  const port = row.querySelector('input');
  select.append(new Option('Choose a relay', ''));
  for (const node of setupConfig.nodes.filter(node => node.role === 'relay')) {
    select.append(new Option(node.name + ' (' + node.address + ')', node.address));
  }
  const syncPort = () => {
    const node = setupConfig.nodes.find(node => node.role === 'relay' && node.address.split(':')[0] === select.value.split(':')[0] && node.policy?.listenerPorts);
    const free = node?.policy?.listenerPorts?.split(',').find(value => !node.policy.reservedPorts?.includes(Number(value)));
    port.value = routeEditor?.replace && free ? free : select.value.split(':')[1] ?? '';
  };
  select.value = address;
  syncPort();
  select.addEventListener('change', syncPort);
  row.querySelector('button').addEventListener('click', () => {
    clearRouteFieldError();
    row.remove();
    updateRoutePathPreview();
    $('#route-add-hop').disabled = false;
    $('#route-add-hop').focus();
  });
  list.append(row);
  select.addEventListener('change', updateRoutePathPreview);
  updateRoutePathPreview();
  $('#route-add-hop').disabled = list.children.length >= 8;
  return select;
}

$('#route-add-hop').addEventListener('click', () => {
  clearRouteFieldError();
  addRouteHop().focus();
});

function openRouteEditor(mode, route, hops = [], exitId) {
  if (!setupConfig) return;
  const routes = configuredRoutes(setupConfig);
  routeEditor = { mode, route, replace: mode === 'compose' && Boolean(route?.hops.length) };
  routeDraft = null;
  const title = { direct: 'Add route', compose: 'Add route', add: 'Add entry', extend: 'Extend route', edit: 'Edit route' };
  const description = {
    direct: 'Choose an exit for a direct connection.',
    compose: 'Choose an exit and add relays in connection order.',
    add: 'Add a relay that forwards straight to the exit.',
    extend: 'Enter the new relay and choose the next node.',
    edit: 'Set the entry relay and choose where it sends traffic.',
  };
  $('#route-title').textContent = routeEditor.replace ? 'Reconfigure route' : title[mode];
  $('#route-description').textContent = routeEditor.replace ? 'Choose free ports for the replacement path. The current route stays active until verification succeeds.' : description[mode];
  $('#route-description').hidden = false;
  const scopedRoutes = routes.filter(item =>
    mode === 'edit' ? item.exitId === route.exitId : item.hops.length || item.exitId === 'local');
  if (mode === 'edit' && route.exitId !== 'local' && !scopedRoutes.some(item => !item.hops.length)) {
    scopedRoutes.unshift({ id: '@exit', label: '', hops: [], exitId: route.exitId, host: route.host });
  }
  const choices = scopedRoutes.filter(item => item.id !== route?.id && (item.hops.length || mode === 'edit'));
  const tail = route?.hops.slice(1) ?? [];
  const selected = choices.find(item => item.hops.join(' ') === tail.join(' '));
  if (mode === 'edit' && !selected && tail.length) choices.unshift({ id: '@current', label: '', hops: tail, exitId: route.exitId, host: route.host });
  const selectedId = selected?.id ?? choices[0]?.id;
  $('#route-base').replaceChildren(...choices.map(choice => nextNodeOption(choice, selectedId)));
  $('#route-base-field').hidden = mode !== 'extend' && mode !== 'edit';
  const exitChoices = (mode === 'direct' ? availableExits.map(exit => ({exitId: exit.id, host: exit.exitHost})) : relayExitChoices(routes)).filter(item => !routeEditor.replace || setupConfig.nodes.some(node => node.policy?.id === item.exitId && node.policy?.protocols && node.policy?.exitHost));
  $('#route-exit').replaceChildren(...exitChoices.map(item => new Option(
    nodeLabel(setupConfig, 'exit:' + item.exitId, item.host ? item.exitId : 'Stack exit'), item.exitId)));
  $('#route-exit-field').hidden = mode !== 'direct' && mode !== 'compose' && (mode !== 'add' || exitChoices.length < 2);
  $('#route-endpoint-field').hidden = mode === 'direct' || mode === 'compose';
  $('#route-hops-field').hidden = mode !== 'compose';
  $('#route-hops').replaceChildren();
  if (mode === 'compose') {
    if (exitId) $('#route-exit').value = exitId;
    for (const address of hops) addRouteHop(address);
  }
  if (mode === 'direct' && exitId) $('#route-exit').value = exitId;
  syncDirectRouteHost();
  $('#route-endpoint').value = route?.hops[0] ?? '';
  $('#route-fields').hidden = false;
  $('#route-review').hidden = true;
  $('#route-back').hidden = true;
  $('#route-back').disabled = false;
  $('#route-cancel').disabled = false;
  $('#route-cancel').hidden = false;
  clearRouteFieldError();
  $('#route-error').textContent = '';
  $('#route-submit').textContent = 'Review route';
  updateRoutePathPreview();
  routeDialog.showModal();
  (mode === 'extend' ? $('#route-base input:checked') : mode === 'direct' || mode === 'compose' ? $('#route-exit') : $('#route-endpoint'))?.focus();
}

function nextNodeOption(choice, selected) {
  const host = (choice.host ?? setupConfig.exit) + ':443';
  const exitName = nodeLabel(setupConfig, 'exit:' + choice.exitId, choice.host ? choice.exitId : 'Stack exit');
  const relay = choice.hops[0];
  const title = relay ? nodeLabel(setupConfig, 'relay:' + relay, 'Relay at ' + relay) : exitName;
  const row = document.createElement('label');
  row.className = 'route-next-option';
  const radio = document.createElement('input');
  radio.type = 'radio';
  radio.name = 'next-node';
  radio.value = choice.id;
  radio.checked = choice.id === selected;
  const text = document.createElement('span');
  const name = document.createElement('strong');
  name.textContent = title;
  const detail = document.createElement('small');
  detail.textContent = relay ? (choice.label ? 'Route ' + choice.label + ' ends at ' : 'Continues to ') + exitName : host;
  text.append(name, detail);
  row.append(radio, text);
  return row;
}

function normalizeEndpoint(value) {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})(?::([1-9]\d{0,4}))?$/.exec(value);
  if (!match || Number(match[2]) > 65535) return '';
  const parts = match[1].split('.');
  if (parts.some(part => Number(part) > 255 || (part.length > 1 && part.startsWith('0')))) return '';
  return match[1] + ':' + (match[2] || '443');
}

function routeID() {
  return 'route-' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
}

let routeFieldWithError;

function clearRouteFieldError() {
  if (!routeFieldWithError) return;
  const { field, message, description } = routeFieldWithError;
  field.removeAttribute('aria-invalid');
  if (field.matches('fieldset')) field.removeAttribute('tabindex');
  if (description) field.setAttribute('aria-describedby', description);
  else field.removeAttribute('aria-describedby');
  message.remove();
  routeFieldWithError = null;
}

function routeFieldError(field, text) {
  const message = document.createElement('span');
  message.className = 'route-field-error';
  message.id = 'route-field-error';
  message.setAttribute('role', 'alert');
  message.textContent = text;
  const description = field.getAttribute('aria-describedby');
  if (field.matches('fieldset')) field.tabIndex = -1;
  const container = field.closest('.route-hop') ?? field.closest('label, fieldset');
  container.append(message);
  field.setAttribute('aria-invalid', 'true');
  field.setAttribute('aria-describedby', [description, message.id].filter(Boolean).join(' '));
  routeFieldWithError = { field, message, description };
  field.focus();
  return '';
}

function routeConflict(draft, current) {
  const routes = configuredRoutes(setupConfig).filter(route => route.id !== current?.id);
  const downstream = new Map();
  for (const route of routes) {
    route.hops.forEach((hop, index) => {
      downstream.set(hop, route.hops[index + 1] ?? 'exit:' + route.exitId);
    });
  }
  const seen = new Set();
  for (const [index, hop] of draft.hops.entries()) {
    if (seen.has(hop)) return { index, text: 'This endpoint already appears in the route. Choose a different relay or port.' };
    seen.add(hop);
    if (index === 0 && routes.some(route => route.hops[0] === hop)) {
      return { index, text: 'This port already serves another route. Choose a free entry port.' };
    }
    const next = draft.hops[index + 1] ?? 'exit:' + draft.exitId;
    if (downstream.has(hop) && downstream.get(hop) !== next) {
      return { index, text: 'This port already forwards to another node. Choose a free port on this relay.' };
    }
  }
  return null;
}

function syncDirectRouteHost() {
  const direct = routeEditor?.mode === 'direct';
  const exit = availableExits.find(exit => exit.id === $('#route-exit').value);
  $('#route-public-host-field').hidden = !direct || Boolean(exit?.exitHost);
  $('#route-public-host').value = exit?.exitHost ?? '';
}
$('#route-exit').addEventListener('change', () => { syncDirectRouteHost(); updateRoutePathPreview(); });
function reviewDirectRoute() {
  const exitId = $('#route-exit').value;
  const exit = availableExits.find(exit => exit.id === exitId) || registeredExits.find(exit => exit.id === exitId);
  if (!exit || exitId === 'local') return routeFieldError($('#route-exit'), 'Choose a registered exit without an existing direct route.');
  const host = exit.exitHost || $('#route-public-host').value.trim();
  if (!host) return routeFieldError($('#route-public-host'), 'Enter the public hostname.');
  const label = automaticRouteName(setupConfig, {hops: [], exitId, host});
  routeDraft = { action: 'exit', id: routeID(), exitId, host };
  $('#route-review').innerHTML = reviewPath(['Users', nodeLabel(setupConfig, 'exit:' + exitId, host)], 'Connection path') +
    `<dl class="modal-review"><dt>Path</dt><dd>${esc(label)}</dd><dt>Public hostname</dt><dd>${esc(host)}</dd></dl>`;
  $('#route-fields').hidden = true;
  $('#route-path-preview').hidden = true;
  $('#route-review').hidden = false;
  $('#route-description').hidden = true;
  $('#route-title').textContent = 'Review route';
  $('#route-back').hidden = false;
  $('#route-cancel').hidden = true;
  $('#route-submit').textContent = 'Check and add route';
  return '';
}
function reviewRoute() {
  const { mode, route, replace } = routeEditor;
  const routes = configuredRoutes(setupConfig);
  if (mode === 'direct' || (mode === 'compose' && !$('#route-hops').children.length)) return reviewDirectRoute();
  let hops = route?.hops ?? [];
  let exitId = route?.exitId ?? 'local';
  let exitHost = route?.host ?? setupConfig.exit;
  const rows = [...$('#route-hops').children];
  if (mode === 'compose') {
    const exit = relayExitChoices(routes).find(item => item.exitId === $('#route-exit').value);
    if (!exit) return routeFieldError($('#route-exit'), 'Choose an exit.');
    exitId = exit.exitId;
    exitHost = exit.host ?? setupConfig.exit;
    if (!rows.length) return routeFieldError($('#route-add-hop'), 'Add at least one relay.');
    hops = [];
    const currentEntries = new Set(routes.filter(item => item.hops.length).map(item => item.hops[0]));
    const transit = new Set(routes.flatMap(item => item.hops.slice(1)));
    for (const [index, row] of rows.entries()) {
      const relay = row.querySelector('select');
      const port = row.querySelector('input');
      if (!relay.value) return routeFieldError(relay, 'Choose a relay for this hop.');
      const hop = normalizeEndpoint(relay.value.split(':')[0] + ':' + port.value);
      if (!port.value || !hop) return routeFieldError(port, 'Enter a port from 1 to 65535.');
      if (replace) {
        const node = setupConfig.nodes.find(node => node.role === 'relay' && node.address.split(':')[0] === relay.value.split(':')[0] && node.policy?.listenerPorts);
        const available = node?.policy.listenerPorts.split(',').map(Number).filter(value => !node.policy.reservedPorts?.includes(value)) ?? [];
        if (!available.includes(Number(port.value))) return routeFieldError(port, 'Choose a free managed port.');
        if (available.length < 3) return routeFieldError(port, 'This relay needs three free managed ports for the replacement.');
      }
      if (currentEntries.has(hop)) return routeFieldError(port, 'This port already serves a route. Choose a free port.');
      if (index === 0 && transit.has(hop)) {
        return routeFieldError(port, 'This port handles transit traffic. Choose a free entry port.');
      }
      hops.push(hop);
    }
  } else {
    const entry = normalizeEndpoint($('#route-endpoint').value.trim());
    if (!entry) return routeFieldError($('#route-endpoint'), 'Enter an IPv4 address and an optional port from 1 to 65535.');
    const baseId = $('#route-base input:checked')?.value;
    if (mode !== 'add' && !baseId) {
      const next = $('#route-base input') ?? $('#route-base-field');
      return routeFieldError(next, 'Choose the next node.');
    }
    const base = routes.find(item => item.id === baseId);
    if (mode === 'add') {
      const exit = relayExitChoices(routes).find(item => item.exitId === $('#route-exit').value);
      if (!exit) return routeFieldError($('#route-exit'), 'Choose an exit.');
      exitId = exit.exitId;
      exitHost = exit.host ?? setupConfig.exit;
    } else if (mode === 'extend' && base) {
      exitId = base.exitId;
      exitHost = base.host ?? setupConfig.exit;
    }
    const tail = mode === 'add' ? [] : baseId === '@current' ? route.hops.slice(1) : base?.hops ?? [];
    hops = [entry, ...tail];
    if (hops.length > 8) return routeFieldError($('#route-base input:checked'), 'Choose a shorter path. A route supports up to eight relays.');
  }
  const label = automaticRouteName(setupConfig, {hops, exitId, host: exitHost}, routes);
  const draft = { id: replace ? 'path-' + crypto.randomUUID().replace(/-/g,'').slice(0,20) : route?.id ?? routeID(), hops, exitId };
  if (replace) Object.assign(draft,{replace:route.id,revision:setupConfig.revision});
  const conflict = routeConflict(draft, route);
  if (conflict) {
    const field = rows[conflict.index]?.querySelector('input') ??
      (conflict.index > 0 ? $('#route-base input:checked') : null) ?? $('#route-endpoint');
    return routeFieldError(field, conflict.text);
  }

  const creating = mode === 'add' || mode === 'extend' || mode === 'compose';
  const managed = registeredExits.find(node => node.id === exitId && node.relayPort);
  if (creating && exitId !== 'local' && (!managed || !setupConfig.enrollment)) return routeFieldError($('#route-exit-field').hidden ? ($('#route-base input:checked') ?? $('#route-base-field')) : $('#route-exit'), 'Choose an exit with an active relay gateway.');
  const enrollment = creating && setupConfig.enrollment
    ? { ...setupConfig.enrollment, route: draft.id, invite: id => api.inviteRelay(id, exitId) }
    : null;
  if (enrollment && managed) {
    enrollment.url = 'https://' + exitHost + '/relay-enroll';
    enrollment.gateway = exitHost + ':' + managed.relayPort;
    enrollment.gatewayName = managed.gatewayName || exitHost;
  }
  const managedNodes = mode === 'compose' && setupConfig.enrollment
    ? hops.map(hop => {
        const [host, port] = hop.split(':');
        return setupConfig.nodes.find(node => node.role === 'relay' && node.policy?.online &&
          node.address.split(':')[0] === host && node.policy.listenerPorts?.split(',').includes(port));
      })
    : [];
  const managedEntry = managedNodes.length && managedNodes.every(Boolean) &&
    managedNodes.slice(1).every(node => node.policy.relay?.address) &&
    new Set(managedNodes.map(node => node.policy.id)).size === managedNodes.length
    ? managedNodes[0] : null;
  if (replace && (!managedEntry || !managedNodes.every(node => node.policy?.protocols) || !setupConfig.nodes.some(node => node.policy?.id === exitId && node.policy?.protocols && node.policy?.exitHost))) return 'The replacement requires protocol-capable managed nodes.';
  const exitName = nodeLabel(setupConfig, 'exit:' + exitId, exitHost);
  const path = ['Device', ...hops, exitName];
  $('#route-description').hidden = true;
  $('#route-title').textContent = 'Review route';
  $('#route-review').innerHTML = `<section class="review-route-path"><h3>${esc(label)}</h3>${replace ? `<p>Current path</p>${reviewPath(['Device', ...route.hops, nodeLabel(setupConfig, 'exit:' + route.exitId, route.host)], 'Current path')}<p>Replacement path</p>` : ''}${reviewPath(path, 'Full hop order')}</section>
       ${managedEntry
         ? `<p id="managed-listener-status" role="status">Prepare the port on the relay, then verify HTTPS and UDP before publishing.</p>
            ${setupConfig.nodes.some(node => node.policy?.id === exitId && node.policy?.protocols && node.policy?.exitHost) && managedNodes.every(node => node.policy?.protocols) ? `<label class="modal-choice"><input type="checkbox" id="all-protocols" checked ${replace ? 'disabled' : ''}><div><strong>Enable REALITY, Trojan and Hysteria 2</strong><small>Two additional ports per relay.</small></div></label>` : ''}
            <button type="button" class="btn sm" id="discard-managed-listener" hidden>Discard prepared entry</button>`
         : `<section class="relay-commands"><h3>Deploy relays</h3>
             <p>Run the commands in the order shown, then save the route.</p>
             <div data-route-commands></div>
           </section>`}`;
  if (!managedEntry) {
    const commands = $('#route-review [data-route-commands]');
    if (!creating && setupConfig.enrollment) {
      commands.insertAdjacentHTML('beforeend', '<p>Create a new route to enroll a replacement entry.</p>');
    } else {
      const reused = mode === 'compose' ? new Set(routes.flatMap(item => item.hops.slice(1))) : undefined;
      renderRelayCommands(commands, hops, exitHost, 'btn', enrollment, undefined, reused);
    }
  }
  const action = creating ? 'create' : mode;
  routeDraft = { action, ...draft, exitId, hops: draft.hops };
  $('#route-fields').hidden = true;
  $('#route-path-preview').hidden = true;
  $('#route-review').hidden = false;
  $('#route-back').hidden = false;
  $('#route-cancel').hidden = true;
  if (managedEntry) {
    const transits = managedNodes.slice(1).map((node, index) => ({ node: node.policy.id, hop: hops[index + 1] }));
    routeDraft.managed = { node: managedEntry.policy.id, transits, prepared: false, allProtocols: false };
    const toggle = $('#all-protocols');
    if (toggle) {
      routeDraft.managed.allProtocols = toggle.checked;
      toggle.addEventListener('change', () => { routeDraft.managed.allProtocols = toggle.checked; });
    }
    $('#discard-managed-listener').addEventListener('click', async event => {
      const button = event.currentTarget;
      const submit = $('#route-submit');
      const draft = routeDraft;
      button.disabled = submit.disabled = true;
      try {
        await api.managedListener(draft.managed.node, 'discard', listenerPayload(draft));
        routeDialog.close();
        toast('Prepared entry discarded');
      } catch (failure) {
        $('#route-error').textContent = failure.message;
      } finally {
        button.disabled = submit.disabled = false;
      }
    });
  }
  $('#route-submit').textContent = managedEntry ? 'Prepare on relay' : 'Save route';
  $('#route-submit').focus();
  return '';
}

function listenerPayload(draft) {
  const payload = { id: draft.id, exitId: draft.exitId, hop: draft.hops[0] };
  if (draft.managed.transits.length) payload.transits = draft.managed.transits;
  if (draft.managed.allProtocols) payload.allProtocols = true;
  if (draft.replace) Object.assign(payload, {replace:draft.replace,revision:draft.revision});
  return payload;
}

$('#route-form').addEventListener('submit', async event => {
  event.preventDefault();
  const error = $('#route-error');
  if (!routeDraft) {
    clearRouteFieldError();
    error.textContent = reviewRoute();
    return;
  }
  const button = $('#route-submit');
  const draft = routeDraft;
  error.textContent = '';
  button.disabled = true;
  const started = Date.now();
  const waiting = draft.managed && setInterval(() => {
    const status = $('#managed-listener-status');
    if (status) status.textContent = `${draft.managed.prepared ? 'Checking HTTPS and UDP through the selected path' : 'Waiting for the nodes to apply private links and listeners'}… ${Math.floor((Date.now() - started) / 1000)} s. The route has not been published yet.`;
  }, 1000);
  try {
    if (draft.managed) {
      const payload = listenerPayload(draft);
      if (!draft.managed.prepared) {
        $('#discard-managed-listener').hidden = false;
        $('#route-back').disabled = true;
        $('#route-cancel').disabled = true;
        $('#discard-managed-listener').disabled = true;
        if ($('#all-protocols')) $('#all-protocols').disabled = true;
        button.textContent = 'Preparing on relay…';
        $('#managed-listener-status').textContent = 'Waiting for the nodes to apply private links and listeners. This can take several minutes.';
        await api.managedListener(draft.managed.node, 'prepare', payload);
        draft.managed.prepared = true;
        button.textContent = 'Verify and publish';
        $('#managed-listener-status').textContent = draft.managed.transits.length
          ? 'Transit relays acknowledged. Verify once the entry relay is ready.'
          : 'Preparation queued. Verify once the relay has applied the port.';
        return;
      }
      $('#discard-managed-listener').disabled = true;
      button.textContent = 'Verifying route…';
      await api.managedListener(draft.managed.node, 'publish', payload);
    } else {
      await api.saveRoute(draft);
    }
  } catch (failure) {
    error.textContent = failure.message;
    if (draft.managed) $('#managed-listener-status').textContent = 'The operation did not complete successfully. Retry with the same settings or discard the prepared entry.';
    return;
  } finally {
    if (waiting) clearInterval(waiting);
    button.disabled = false;
    if (draft.managed && !draft.managed.prepared) button.textContent = 'Retry preparation';
    if (draft.managed && $('#discard-managed-listener')) $('#discard-managed-listener').disabled = false;
    if (draft.managed?.prepared) {
      button.textContent = 'Verify and publish';
      $('#discard-managed-listener').disabled = false;
    }
  }
  routeDialog.close();
  await showView('setup');
  topology.showRoute(draft.replace ?? draft.id);
  toast('Route saved');
});
$('#route-cancel').addEventListener('click', () => {
  $('#route-review').replaceChildren();
  routeDialog.close();
});
routeDialog.addEventListener('cancel', event => {
  if ($('#route-cancel').disabled) event.preventDefault();
});
routeDialog.addEventListener('close', () => {
  clearRouteFieldError();
  $('#route-review').replaceChildren();
});
$('#route-fields').addEventListener('input', clearRouteFieldError);
$('#route-back').addEventListener('click', () => {
  routeDraft = null;
  $('#route-title').textContent = routeEditor.replace ? 'Reconfigure route' : 'Add route';
  $('#route-review').replaceChildren();
  $('#route-fields').hidden = false;
  $('#route-description').hidden = false;
  $('#route-review').hidden = true;
  $('#route-back').hidden = true;
  $('#route-cancel').hidden = false;
  $('#route-error').textContent = '';
  $('#route-submit').textContent = 'Review route';
  updateRoutePathPreview();
  ($('#route-exit-field').hidden ? $('#route-endpoint') : $('#route-exit')).focus();
});
for (const button of document.querySelectorAll('[data-route-action]')) {
  button.addEventListener('click', () => {
    addNodeDialog.close();
    openRouteEditor(button.dataset.routeAction);
  });
}
$('#topology').addEventListener('click', async event => {
  if (!setupConfig) return;
  const compose = event.target.closest('[data-compose-hop]');
  if (compose) {
    topology.startDraft('relay:' + compose.dataset.composeHop);
    return;
  }
  const registration = event.target.closest('[data-register-relay]');
  if (registration) {
    openRelayRegistration(registration.dataset.registerRelay);
    return;
  }
  const upstream = event.target.closest('[data-relay-upstream]');
  if (upstream) {
    void changeRelayUpstream(upstream.dataset.relayUpstream);
    return;
  }
  const reconnect = event.target.closest('[data-reconnect-hop]');
  if (reconnect) {
    openReconnect(reconnect.dataset.reconnectHop);
    return;
  }
  const adoption = event.target.closest('[data-adopt-master]');
  if (adoption) {
    if (!await ask({ title: 'Verify master ingress?', desc: 'Check the native master before switching its public ingress. Route IDs, users and subscription URLs are preserved.', ok: 'Verify ingress' })) return;
    adoption.disabled = true;
    api.saveRoute({ action: 'adopt-master', exitId: adoption.dataset.adoptMaster })
      .then(() => refreshNodes())
      .catch(error => toast(error.message))
      .finally(() => { adoption.disabled = false; });
    return;
  }
  const attach = event.target.closest('[data-attach-exit]');
  if (attach) {
    openExitRoute(attach.dataset.attachExit);
    return;
  }
  const node = event.target.closest('[data-node-rename]');
  if (node) {
    void renameNode(node.dataset.nodeRename, node.dataset.nodeName);
    return;
  }
  const reconfigure = event.target.closest('[data-route-reconfigure]');
  if (reconfigure) {
    const route = configuredRoutes(setupConfig).find(route => route.id === reconfigure.dataset.routeReconfigure);
    if (route) openRouteEditor('compose', route, route.hops, route.exitId);
    return;
  }
  const protocols = event.target.closest('[data-route-protocols]');
  if (protocols) {
    protocols.disabled = true;
    api.saveRoute({ action: 'enable-protocols', id: protocols.dataset.routeProtocols })
      .then(() => refreshNodes())
      .catch(error => toast(error.message))
      .finally(() => { protocols.disabled = false; });
    return;
  }
  const remove = event.target.closest('[data-route-remove]');
  if (remove) {
    const route = configuredRoutes(setupConfig).find(item => item.id === remove.dataset.routeRemove);
    if (route && window.confirm(streamerMode ? 'Remove this route?' : 'Remove route “' + route.label + '”?')) {
      void api.saveRoute({ action: 'remove', id: route.id })
        .then(() => refreshNodes())
        .catch(error => toast(error.message));
    }
    return;
  }
  const button = event.target.closest('[data-route-edit]');
  if (!button) return;
  const route = configuredRoutes(setupConfig).find(item => item.id === button.dataset.routeEdit);
  if (route && editableRoute(route)) openRouteEditor('edit', route);
});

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

const shareDialog = $('#share-dialog');
const shareProtocols = { 'naive+https': 'NaiveProxy', vless: 'VLESS REALITY', trojan: 'Trojan', hysteria2: 'Hysteria 2' };

const shareProfileDropdown = createGroupedDropdown($('#share-selectors'), value => {
  if (!shareSession) return;
  shareSession.profileIndex = Number(value);
  renderShare(shareSession);
});
$('#share-close').innerHTML = icon('close');
$('#share-lock').innerHTML = icon('lock');
$('#share-copy').innerHTML = icon('copy') + 'Copy';
$('#share-download').innerHTML = icon('download') + 'Download PNG';

function clearShare() {
  shareSession = null;
  $('#share-link').textContent = '';
  $('#share-manual').value = '';
  $('#share-manual').hidden = true;
  shareProfileDropdown.setGroups([], '');
  $('#share-qr').width = $('#share-qr').height = 0;
  $('#share-content').hidden = true;
}

function activeShare(session) {
  return Boolean(session && shareSession === session && shareDialog.open && signedIn && !streamerMode);
}

function maskedShareLink(link, subscription) {
  try {
    const url = new URL(link);
    if (subscription) return `${url.host}/subscriptions/…`;
    return `${url.protocol}//••••••@${url.host}${url.search ? '?…' : ''}`;
  } catch {
    return 'Private connection link';
  }
}

function drawShareQR(canvas, link) {
  const qr = qrcode(0, 'M');
  qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
  qr.addData(link);
  qr.make();
  const modules = qr.getModuleCount();
  const quiet = 4, cell = 8;
  const size = (modules + quiet * 2) * cell;
  canvas.width = canvas.height = size;
  const context = canvas.getContext('2d');
  context.fillStyle = '#fff';
  context.fillRect(0, 0, size, size);
  context.fillStyle = '#000';
  for (let row = 0; row < modules; row++) {
    for (let column = 0; column < modules; column++) {
      if (qr.isDark(row, column)) context.fillRect((column + quiet) * cell, (row + quiet) * cell, cell, cell);
    }
  }
}

function renderShare(session) {
  const subscription = session.mode === 'subscription';
  for (const button of shareDialog.querySelectorAll('[data-share-mode]')) {
    button.setAttribute('aria-pressed', String(button.dataset.shareMode === session.mode));
  }
  const routes = new Map();
  for (const [index, profile] of session.profiles.entries()) {
    if (!routes.has(profile.route)) {
      routes.set(profile.route, { label: profile.label, options: [] });
    }
    routes.get(profile.route).options.push({
      value: index, label: shareProtocols[profile.protocol],
      display: `${shareProtocols[profile.protocol]} · ${profile.label}`,
    });
  }
  if (!session.profiles[session.profileIndex]) session.profileIndex = 0;
  shareProfileDropdown.setGroups([...routes.values()], session.profileIndex);
  $('#share-selectors').hidden = subscription || !session.profiles.length;

  const profile = session.profiles[session.profileIndex];
  const summary = $('#share-summary');
  summary.textContent = `${session.profiles.length} ${session.profiles.length === 1 ? 'profile' : 'profiles'} · ${routes.size} ${routes.size === 1 ? 'route' : 'routes'}`;
  summary.hidden = true;
  const link = session.profiles.length ? (subscription ? session.subscription : profile?.link) : '';
  session.link = link || '';
  $('#share-content').hidden = !link;
  $('#share-link').textContent = link ? maskedShareLink(link, subscription) : '';
  $('#share-manual').value = '';
  $('#share-manual').hidden = true;
  $('#share-copy').innerHTML = icon('copy') + 'Copy';
  $('#share-warning-title').textContent = subscription ? 'Contains a private access token' : 'Contains proxy credentials';
  const create = $('#share-create');
  create.hidden = !subscription || Boolean(link) || !session.profiles.length || session.loading;
  create.disabled = session.creating;
  create.textContent = session.creating ? 'Creating…' : 'Create subscription';
  const canvas = $('#share-qr');
  canvas.width = canvas.height = 0;
  const download = $('#share-download');
  download.disabled = true;
  canvas.parentElement.hidden = false;
  let status = session.error || (session.loading ? 'Reading available links…' : !session.profiles.length ? 'No profiles available.' :
    subscription && !link ? 'No active subscription. Create one to share all available profiles.' : '');
  if (link) {
    try {
      drawShareQR(canvas, link);
      download.disabled = false;
    } catch {
      canvas.parentElement.hidden = true;
      status = 'This link is too long for a QR code. You can still copy it.';
    }
  }
  $('#share-status').textContent = status;
  $('#share-status').hidden = !status;
}

async function openShare(user) {
  if (!signedIn || streamerMode || !user.enabled) return;
  clearShare();
  const session = { user, mode: 'subscription', profiles: [], subscription: '', loading: true, creating: false };
  shareSession = session;
  $('#share-avatar').textContent = user.name[0];
  $('#share-title').textContent = 'Share connection';
  $('#share-context').textContent = user.name + ' · Scan with a compatible client to import';
  renderShare(session);
  shareDialog.showModal();
  try {
    const [config, profiles, subscription] = await Promise.all([
      api.setup(), api.transportProfiles(user.name), api.subscription(user.name, 'view'),
    ]);
    if (!activeShare(session)) return;
    const routes = new Map(configuredRoutes(config).map(route => [route.id, route]));
    session.profiles = profiles.flatMap(profile => {
      const route = routes.get(profile.route);
      if (!route || !shareProtocols[profile.protocol]) return [];
      return [{ ...profile, label: route.profileLabel ?? route.label }];
    });
    session.subscription = subscription.link;
  } catch {
    if (activeShare(session)) session.error = 'Could not load sharing links.';
  } finally {
    if (activeShare(session)) {
      session.loading = false;
      renderShare(session);
    }
  }
}

shareDialog.addEventListener('click', event => {
  const button = event.target.closest('[data-share-mode]');
  if (button && shareSession) {
    shareSession.mode = button.dataset.shareMode;
    renderShare(shareSession);
  }
});
$('#share-create').addEventListener('click', async () => {
  const session = shareSession;
  if (!activeShare(session) || session.creating || session.subscription || !session.profiles.length) return;
  session.creating = true;
  session.error = '';
  renderShare(session);
  try {
    const result = await api.subscription(session.user.name, 'copy');
    if (activeShare(session)) session.subscription = result.link;
  } catch {
    if (activeShare(session)) session.error = 'Could not create the subscription.';
  } finally {
    if (activeShare(session)) {
      session.creating = false;
      renderShare(session);
    }
  }
});
$('#share-copy').addEventListener('click', async () => {
  const session = shareSession;
  const link = session?.link;
  if (!link || !activeShare(session)) return;
  try {
    await navigator.clipboard.writeText(link);
    if (activeShare(session) && session.link === link) $('#share-copy').innerHTML = icon('copy') + 'Copied';
  } catch {
    if (!activeShare(session) || session.link !== link) return;
    const field = $('#share-manual');
    field.hidden = false;
    field.value = link;
    field.focus();
    field.select();
  }
});
$('#share-download').addEventListener('click', () => {
  const session = shareSession;
  const link = session?.link;
  if (!link || !activeShare(session)) return;
  const profile = session.profiles[session.profileIndex];
  const label = session.mode === 'subscription' ? 'subscription' : `${profile.route}-${profile.protocol}`;
  $('#share-qr').toBlob(blob => {
    if (!blob || !activeShare(session) || session.link !== link) return;
    const download = document.createElement('a');
    download.href = URL.createObjectURL(blob);
    download.download = `${session.user.name}-${label.replace(/[^a-z0-9_-]/gi, '-')}.png`;
    download.click();
    setTimeout(() => URL.revokeObjectURL(download.href), 1000);
  }, 'image/png');
});
for (const id of ['#share-done', '#share-close']) $(id).addEventListener('click', () => shareDialog.close());
shareDialog.addEventListener('close', () => { if (!shareDialog.open) clearShare(); });

async function copyPrivateLink(pending, message) {
  try {
    if (!navigator.clipboard || !window.ClipboardItem) throw new Error();
    const text = pending.then(({ link }) => {
      if (!signedIn) throw new Error('Panel session ended.');
      return new Blob([link], { type: 'text/plain' });
    });
    text.catch(() => {});
    await navigator.clipboard.write([new ClipboardItem({ 'text/plain': text })]);
    toast(message);
  } catch {
    try {
      const { link } = await pending;
      if (!signedIn) return;
      $('#link-value').value = link;
      $('#link-dialog').showModal();
      $('#link-value').select();
    } catch (error) {
      toast(error.message);
    }
  }
}

async function rotateSubscription(u) {
  const yes = await ask({ title: 'Replace subscription URL?', desc: 'The old subscription URL will stop working. Downloaded profiles keep their credentials.', ok: 'Replace' });
  if (yes) await copyPrivateLink(api.subscription(u.name, 'rotate'), 'Copied replacement subscription URL');
}

async function revokeSubscription(u) {
  const yes = await ask({ title: 'Revoke subscription URL?', desc: 'The URL will stop working. Downloaded profiles keep their credentials.', ok: 'Revoke', danger: true });
  if (yes) run(() => api.subscription(u.name, 'revoke'), 'Subscription URL revoked');
}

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
const streamerButton = $('#streamer');
streamerButton.innerHTML = icon('privacy');
function applyStreamerMode() {
  document.documentElement.toggleAttribute('data-streamer', streamerMode);
  streamerButton.setAttribute('aria-pressed', String(streamerMode));
  $('#q').value = streamerMode ? '' : query;
  $('#q').disabled = streamerMode;
  if (streamerMode) {
    closeMenu();
    clearShare();
    for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  }
  render();
  topology.refreshDisplay();
}
function toggleStreamerMode() {
  streamerMode = !streamerMode;
  try { sessionStorage.setItem('np-streamer', streamerMode ? 'on' : 'off'); } catch {}
  applyStreamerMode();
}
streamerButton.addEventListener('click', toggleStreamerMode);
applyStreamerMode();

$('#theme').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

$('#add').innerHTML = icon('plus') + 'Add user';
$('#logout').innerHTML = icon('logout') + '<span class="header-label">Log out</span>';
$('#logout').addEventListener('click', async () => {
  try { await api.logout(); showSession(false); $('#sign-in').focus(); } catch (error) { toast(error.message); }
});
document.querySelector('.search .i-slot').outerHTML = icon('search');
let theme;
try { theme = localStorage.getItem('np-theme'); } catch {}
setTheme(theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
$('#link-dialog').addEventListener('close', () => { $('#link-value').value = ''; });
$('#sign-in').addEventListener('click', async () => {
  const button = $('#sign-in');
  button.disabled = true;
  try {
    await api.signIn();
    await loadPanel();
    if (!$('#workspace').hidden) $('#q').focus();
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
  }
});
async function loadPanel(view = 'users') {
  try {
    const { signedIn: active } = await api.session();
    showSession(active);
    if (!active) return;
    await reload();
    if (signedIn && view === 'setup') await showView(view);
  } catch (error) {
    if (error.status !== 401) showUnavailable(view);
  }
}

$('#retry-panel').addEventListener('click', () => loadPanel(retryView));

const upgradeDialog = $('#upgrade-dialog');
const upgradeNodes = $('#upgrade-nodes');
const updateUpgradeFade = () => updateScrollFade(upgradeNodes);
upgradeNodes.addEventListener('scroll', updateUpgradeFade, { passive: true });
new ResizeObserver(updateUpgradeFade).observe(upgradeNodes);
let upgradeBusy = false;
let upgradeActive = false;
let releaseLoading = false;
let releaseRequest = 0;
let upgradeSelecting = false;
let upgradeQueueSnapshot;

function updateUpgradeControls() {
  const active = upgradeActive || upgradeBusy;
  $('#upgrade-submit').disabled = active || releaseLoading || !$('#upgrade-version').value || !$('#upgrade-digest').value;
  $('#upgrade-version').disabled = active || releaseLoading;
  for (const field of $('#upgrade-nodes').querySelectorAll('input')) field.disabled = active || field.dataset.unavailable === 'true';
}

async function selectRelease() {
  const version = $('#upgrade-version').value;
  const request = ++releaseRequest;
  $('#upgrade-digest').value = '';
  releaseLoading = Boolean(version);
  updateUpgradeControls();
  if (!version) return;
  try {
    const result = await api.releaseDigest(version);
    if (request === releaseRequest && !upgradeActive) $('#upgrade-digest').value = result.digest;
  } catch (error) {
    if (request === releaseRequest) $('#upgrade-error').textContent = error.message;
  } finally {
    if (request === releaseRequest) { releaseLoading = false; updateUpgradeControls(); }
  }
}

async function loadPublishedReleases() {
  const select = $('#upgrade-version');
  const previous = select.value;
  releaseLoading = true;
  updateUpgradeControls();
  try {
    const versions = await api.releases();
    const selected = select.value || previous;
    select.replaceChildren(new Option(versions.length ? 'Select release' : 'No published releases', ''),
      ...versions.map(version => { const option = new Option(version.slice(0, 12), version); option.title = version; return option; }));
    if (selected && !versions.includes(selected)) select.add(new Option(selected.slice(0, 12), selected));
    select.value = selected;
  } catch (error) {
    $('#upgrade-error').textContent = error.message;
  } finally {
    releaseLoading = false;
    updateUpgradeControls();
  }
}
$('#upgrade-version').addEventListener('change', () => { $('#upgrade-error').textContent = ''; void selectRelease(); });

function renderUpgradeExecution(queue) {
  const total = queue.nodes?.length ?? 0;
  const execution = total > 0 && !upgradeSelecting;
  $('#upgrade-selection').hidden = execution;
  $('#upgrade-execution').hidden = !execution;
  $('#upgrade-submit').hidden = execution;
  $('#upgrade-background').hidden = !execution || !upgradeActive;
  $('#upgrade-retry').hidden = !execution || upgradeActive;
  $('#upgrade-retry').textContent = queue.failed ? 'Review retry' : 'New update';
  $('#upgrade-title').textContent = !execution ? 'Update nodes' : queue.failed ? 'Update stopped' : upgradeActive ? 'Updating nodes' : 'All selected nodes are up to date';
  $('#upgrade-description').textContent = !execution ? 'Choose a published release and the servers to update.' : `${queue.completed} of ${total} updated · Release ${queue.target.version.slice(0, 12)}`;
  $('#upgrade-progress').hidden = true;
  if (!execution) return;
  $('#upgrade-meter').max = total;
  $('#upgrade-meter').value = queue.completed;
  const resultRows = queue.nodes.map((id, index) => {
    const input = [...$('#upgrade-nodes').querySelectorAll('input')].find(input => input.value === id);
    const done = index < queue.completed;
    const failed = queue.failed && index === queue.completed;
    const current = !queue.failed && index === queue.completed;
    const label = done ? 'Updated' : failed ? 'Failed — check node status' : current ? 'Updating' : queue.failed ? 'Skipped' : 'Queued';
    const version = done ? queue.target.version : input?.dataset.version;
    return `<div class="modal-update-row ${failed ? 'failed' : current ? 'pending' : done ? '' : 'queued'}">${icon(done ? 'check' : failed ? 'alert' : 'refresh')}<div><strong>${esc(input?.dataset.name || id)}</strong><small>${label}</small></div><code title="${esc(version || '')}">${esc(version?.slice(0, 12) || 'Unknown')}</code></div>`;
  });
  $('#upgrade-results').innerHTML = resultRows.join('');
  $('#upgrade-running-note').textContent = queue.failed
    ? 'The queue stopped after an unsuccessful update. Check the affected node before retrying; the installer attempts to restore its previous release.'
    : upgradeActive ? 'Updates run on the server. Closing this dialog or the browser does not interrupt them.' : 'Each updated node acknowledged the new version and applied its policy.';
  $('#upgrade-summary').innerHTML = `<dt>Release</dt><dd><code>${esc(queue.target.version.slice(0, 12))}</code></dd><dt>Image digest</dt><dd><code>${esc(queue.target.digest)}</code></dd>`;
}
$('#upgrade-retry').addEventListener('click', () => {
  upgradeSelecting = true;
  renderUpgradeExecution(upgradeQueueSnapshot);
  void loadPublishedReleases();
});
async function refreshUpgradeQueue() {
  const queue = await api.upgrades();
  upgradeQueueSnapshot = queue;
  const active = !queue.failed && queue.completed < (queue.nodes?.length ?? 0);
  const progress = $('#upgrade-progress');
  const total = queue.nodes?.length ?? 0;
  progress.textContent = total ? (queue.failed ? `Stopped at ${queue.nodes[queue.completed]} after an unsuccessful update.` :
    active ? `${queue.waiting ? "Waiting for" : "Updating"} ${queue.nodes[queue.completed]} (${queue.completed}/${total} complete)` : `Completed ${total}/${total} updates`) : '';
  const wasActive = upgradeActive;
  upgradeActive = active;
  $('#manage-upgrades').textContent = active ? `Updates (${queue.completed}/${total})` : 'Updates';
  if (active) {
    const select = $('#upgrade-version');
    if (![...select.options].some(option => option.value === queue.target.version)) select.add(new Option(queue.target.version.slice(0, 12), queue.target.version));
    select.value = queue.target.version;
    $('#upgrade-digest').value = queue.target.digest;
    for (const field of $('#upgrade-nodes').querySelectorAll('input')) field.checked = queue.nodes.includes(field.value);
  }
  updateUpgradeControls();
  if (wasActive && !active && !upgradeDialog.open && setupConfig) void refreshNodes();
  for (const input of $('#upgrade-nodes').querySelectorAll('input')) {
    const index = queue.nodes?.indexOf(input.value) ?? -1;
    if (index < 0) continue;
    const version = index < queue.completed ? queue.target.version : input.dataset.version;
    const state = index < queue.completed ? 'Updated' : index === queue.completed ? (queue.failed ? 'Failed' : 'Updating') : (queue.failed ? 'Skipped' : 'Queued');
    const text = input.nextElementSibling;
    const versionLabel = text.querySelector('.mono');
    versionLabel.textContent = version?.slice(0, 12) || 'Unknown';
    versionLabel.title = version || '';
    const status = text.querySelector('small');
    status.textContent = state;
    status.hidden = false;
  }
  renderUpgradeExecution(queue);
  updateUpgradeFade();
  return active;
}

$('#manage-upgrades').addEventListener('click', async () => {
  if (!setupConfig) return;
  upgradeSelecting = false;
  const options = $('#upgrade-nodes');
  options.replaceChildren();
  const seen = new Set();
  for (const node of setupConfig.nodes) {
    const policy = node.policy;
    if (!policy || seen.has(policy.id)) continue;
    seen.add(policy.id);
    const label = document.createElement('label');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.name = 'upgrade-node';
    input.value = policy.id;
    input.dataset.unavailable = String(!policy.upgradeCapable || !policy.online || policy.pending);
    input.disabled = input.dataset.unavailable === 'true';
    input.checked = !input.disabled;
    input.dataset.name = node.name;
    input.dataset.version = policy.softwareVersion || '';
    label.className = 'route-next-option';
    const text = document.createElement('span');
    const name = document.createElement('strong');
    name.textContent = node.name;
    const version = document.createElement('span');
    version.className = 'mono';
    version.textContent = policy.softwareVersion?.slice(0, 12) || 'Unknown';
    version.title = policy.softwareVersion || '';
    const status = document.createElement('small');
    status.textContent = 'Unavailable';
    status.hidden = !input.disabled;
    text.append(name, version, status);
    label.append(input, text);
    options.append(label);
  }
  $('#upgrade-error').textContent = '';
  $('#upgrade-submit').disabled = true;
  upgradeDialog.showModal();
  upgradeNodes.scrollTop = 0;
  updateUpgradeFade();
  try { await refreshUpgradeQueue(); await loadPublishedReleases(); if (!upgradeActive && $('#upgrade-version').value) await selectRelease(); } catch (error) { $('#upgrade-error').textContent = error.message; }
});
$('#upgrade-close').addEventListener('click', () => upgradeDialog.close());
$('#upgrade-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (upgradeBusy || upgradeActive || releaseLoading || !$('#upgrade-version').value || !$('#upgrade-digest').value) return;
  const nodes = [...$('#upgrade-nodes').querySelectorAll('input:checked:not(:disabled)')].map(input => input.value);
  if (!nodes.length) { $('#upgrade-error').textContent = 'Select at least one node.'; return; }
  upgradeBusy = true;
  $('#upgrade-submit').disabled = true;
  $('#upgrade-error').textContent = '';
  try {
    upgradeSelecting = false;
    await api.startUpgrades({ version: $('#upgrade-version').value.trim(), digest: $('#upgrade-digest').value.trim(), nodes });
  } catch (error) { $('#upgrade-error').textContent = error.message; }
  finally {
    upgradeBusy = false;
    try { await refreshUpgradeQueue(); } catch (error) { $('#upgrade-error').textContent = error.message; }
  }
});
setInterval(async () => {
  if (!signedIn || (!upgradeDialog.open && !upgradeActive && !setupConfig) || upgradeBusy) return;
  try { await refreshUpgradeQueue(); } catch (error) { if (upgradeDialog.open) $('#upgrade-error').textContent = error.message; }
}, 5000);
upgradeDialog.addEventListener('close', () => { if (signedIn && setupConfig) void refreshNodes(); });

loadPanel();

function subscriptionChips(user) {
 return [['naive+https','Naive'],['vless','VLESS'],['trojan','Trojan'],['hysteria2','Hysteria 2']].map(([protocol,label]) => `<button type="button" class="protocol-chip" data-protocol="${protocol}" aria-label="${label} in subscription for ${esc(user.name)}" aria-pressed="${!(user.disabledSubscriptionProtocols ?? []).includes(protocol)}" ${busy ? 'disabled' : ''}>${label}</button>`).join('');
}
$('#rows').addEventListener('click',async event => {
 const button=event.target.closest('[data-protocol]');
 if (!button) return;
 const user=users.find(user=>user.name===button.closest('tr').dataset.name);
 button.disabled=true;
 try {
 user.disabledSubscriptionProtocols=await request('users/'+encodeURIComponent(user.name)+'/subscription-protocol',{protocol:button.dataset.protocol,enabled:button.getAttribute('aria-pressed')!=='true'});
 render();
 } catch(error) { toast(error.message); button.disabled=false; }
});
