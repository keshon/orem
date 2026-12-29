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
