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
  return value === value.trim() && [...value].length <= 12 && /^[\p{L}\p{Nd}\p{So}\p{Sk}\p{M}\u200d .-]+$/u.test(value) && /[\p{L}\p{Nd}\p{So}]/u.test(value);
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
  const code = nodeEditCode.value.trim();
  const duplicate = code && Object.entries(setupConfig?.nodeIDs ?? {}).some(([id, value]) => id !== nodeCodeKey(key) && value === code);
  const error = !label ? 'Enter a node name.' : code && !validRouteCode(code)
    ? 'Use 1–12 letters, digits or emoji. Spaces, dots and hyphens are allowed.' : duplicate ? 'This route code is already in use.' : '';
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
