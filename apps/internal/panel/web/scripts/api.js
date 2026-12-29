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
    if (response.status === 401) document.dispatchEvent(new Event('orem:session-expired'));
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
