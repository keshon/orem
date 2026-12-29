'use strict';

(() => {
  const params = new URLSearchParams(location.search);
  let signedIn = params.get('state') !== 'signed-out';
  let appearance = { title: 'OREM', format: '{protocol}--{path}', separator: '-', reverse: false };
  const state = params.get('state');
  const host = 'exit.example.com';
  const relay = '192.0.2.10:443';
  const routes = [
    { id: 'relay', hops: [relay], exitId: 'local' },
    { id: 'west', hops: ['192.0.2.20:443'], exitId: 'local' },
    { id: 'long-chain', hops: ['192.0.2.30:443', '192.0.2.40:443', '192.0.2.50:443'], exitId: 'local' },
    { id: 'remote', hops: [], exitId: 'remote', host },
  ];
  routes.push(
    { id: 'east-to-remote', hops: ['192.0.2.10:28443'], exitId: 'remote', host, protocols: { hysteriaPort: 28444 } },
    { id: 'east-through-west', hops: ['198.51.100.10:29451', '192.0.2.20:443'], exitId: 'local' },
  );
  const topology = {
    exit: 'proxy.example.com', routes, revision: 'preview-v1',
    disabledProtocols: [],
    labels: { 'east-to-remote': 'East to remote', 'east-through-west': 'East through West', west: 'Via West', 'long-chain': 'Via North', remote: 'Remote direct' },
    nodeLabels: { ['relay:' + relay]: 'East', 'exit:remote': 'Remote exit' },
    enrollment: { url: 'https://proxy.example.com/relay-enroll', gateway: 'proxy.example.com:17442',
      gatewayName: 'proxy.example.com', image: 'registry.example.com/route-relay:preview' },
  };
  const naming = params.get('naming');
  const parallel = params.get('layout') === 'parallel';
  let saved = '';
  if (naming) {
    try { saved = sessionStorage.getItem('orem-route-preview-codes') ?? ''; } catch {}
  }
  const codes = naming ? namingDemo.readCodes(new URLSearchParams(saved || params)) : {};
  const names = {};
  function applyNaming() {
    const sample = namingDemo.fixture(naming, codes, names);
    routes.splice(0, routes.length, ...sample.routes);
    Object.assign(topology, { labels: sample.labels, nodeLabels: sample.nodeLabels, nodeIDs: sample.nodeIDs, codedRoutes: sample.codedRoutes, exit: namingDemo.nodes.local.host });
  }
  if (naming) applyNaming();
  const users = [
    { name: 'alice', enabled: true, created: '2026-01-12', trafficBytes: 1882343210 },
    { name: 'travel', enabled: true, trafficBytes: 14680064, routes: ['east-to-remote', 'remote'] },
    { name: 'demo-user', enabled: false, created: '2026-01-15' },
  ];
  const revokedSubscriptions = new Set(params.get('subscription') === 'revoked' ? ['alice'] : []);
  if (parallel) {
    routes.splice(0, routes.length, { id: 'remote', hops: [], exitId: 'remote', host });
    topology.labels = { remote: 'Direct › ARC' };
    topology.nodeLabels = { 'exit:local': 'Master exit', 'exit:remote': 'Archive exit' };
    topology.nodeIDs = { 'exit:local': 'MST', 'exit:remote': 'ARC' };
    users[1].routes = ['nth-local', 'est-remote'];
    for (const [index, name, code] of [[10, 'North', 'NTH'], [20, 'East', 'EST'], [30, 'West', 'WST']]) {
      const address = '192.0.2.' + index;
      topology.nodeIDs['relay:' + address] = code;
      for (const [port, exitId, exitCode] of [[31028, 'local', 'MST'], [31031, 'remote', 'ARC']]) {
        const endpoint = address + ':' + port;
        const id = code.toLowerCase() + '-' + exitId;
        routes.push({ id, hops: [endpoint], exitId, ...(exitId === 'remote' ? { host } : {}) });
        topology.labels[id] = code + ' › ' + exitCode;
        topology.nodeLabels['relay:' + endpoint] = name;
      }
    }
    users.push({ name: 'work', enabled: true }, { name: 'family', enabled: true });
  }
  const exits = [{ id: params.has('naming') ? 'archive' : 'remote', relayPort: 17442, applied: 7, published: 7, online: true, protocols: true, exitHost: host, privateAddress: '10.247.1.3' }];
  const relays = params.has('managed') ? [{
    id: 'east-entry', relay: { route: 'relay', upstream: 'proxy.example.com:17442' },
    activeUpstream: 'proxy.example.com:17442', online: true, applied: 7, published: 7,
    listenerPorts: '18443,18444,18445,18446,18447,18448', protocols: true, privateAddress: '10.247.1.2', reservedPorts: [18443,18444,18445],
  }] : [];
  const previewVersion = "a".repeat(40);
  const previewVersions = new Map();
  let upgradeQueue = {nodes: [], completed: 0, failed: false};
  if (parallel && params.get('updates') === 'completed') {
    upgradeQueue = {target: {version: 'b'.repeat(40), digest: 'sha256:' + 'c'.repeat(64)},
      nodes: ['master', 'remote'], completed: 2, failed: false};
    for (const id of upgradeQueue.nodes) previewVersions.set(id, upgradeQueue.target.version);
  }
  const reconnectPlans = new Map();
  const listenerPlans = new Map();
  const registrationTimes = new Map();
  function setup() {
    if (params.get('node-state') === 'ready') {
      for (const [id, started] of registrationTimes) {
        if (Date.now() - started < 4500) continue;
        for (const record of [...exits, ...relays].filter(record => record.id === id)) Object.assign(record, {pending: false, online: true, applied: 1, published: 1});
      }
    }
    const nodes = new Map([
      ['device', { id: 'device', name: 'Device', role: 'client' }],
      ['exit:local', { id: 'exit:local', name: 'Stack exit', role: 'exit', address: topology.exit + ':443' }],
    ]);
    for (const policy of exits) {
      const id = 'exit:' + policy.id;
      const address = routes.find(route => route.exitId === policy.id)?.host;
      nodes.set(id, { id, role: 'exit', name: policy.id, address: (address ?? (params.has('naming') ? namingDemo.nodes.archive.host : undefined))?.concat(':443'), policy });
    }
    for (const route of routes) {
      for (const address of route.hops) {
        const id = 'relay:' + address;
        nodes.set(id, { id, role: 'relay', name: 'Relay', address });
      }
    }
    const east = nodes.get('relay:' + relay);
    const eastAlternate = nodes.get('relay:198.51.100.10:29451');
    if (east && eastAlternate) {
      const policy = { id: 'east-server', online: true, applied: 7, published: 7 };
      east.policy = eastAlternate.policy = policy;
    }
    for (const policy of relays) {
      const route = routes.find(route => route.id === policy.relay.route);
      const node = nodes.get('relay:' + route?.hops[0]);
      if (!node && registrationTimes.has(policy.id)) {
        const address = policy.relay.address + ':29443';
        nodes.set('relay:' + address, {id: 'relay:' + address, role: 'relay', name: policy.id, address, policy});
      }
      if (node) {
        node.policy = policy;
        if (node === east && eastAlternate) eastAlternate.policy = policy;
      }
    }
    for (const node of nodes.values()) {
      node.name = topology.nodeLabels[node.id] ?? node.name;
      if (parallel && node.id === 'exit:local') node.policy = { id: 'master', online: true, applied: 7, published: 7 };
      if (parallel && node.role === 'relay') {
        node.policy = { id: node.name.toLowerCase(), online: true, applied: 7, published: 7 };
      }
      if (node.policy) Object.assign(node.policy, {upgradeCapable: true, softwareVersion: previewVersions.get(node.policy.id) || previewVersion});
    }
    const config = { ...topology, nodeRegistration: true, nodes: [...nodes.values()] };
    const paths = [config.direct ?? {id: 'direct', hops: [], exitId: 'local', host: config.exit}, ...routes];
    config.labels = Object.fromEntries(paths.map(route => [route.id, config.codedRoutes?.[route.id]?.caption || automaticRouteName(config, route, paths)]));
    return config;
  }
  function appearanceExample(route, protocol) {
    const exitKey = 'exit:' + (route.exitId || 'local');
    const exit = topology.nodeIDs?.[exitKey] || topology.nodeLabels?.[exitKey] || route.host || topology.exit;
    const codes = route.hops.map(hop => {
      const address = hop.replace(/:\d+$/, '');
      return topology.nodeIDs?.['relay:' + address] || topology.nodeLabels?.['relay:' + address] || topology.nodeLabels?.['relay:' + hop] || address;
    });
    return { protocol: { 'naive+https': 'Naive', hysteria2: 'Hysteria2' }[protocol], nodes: [...codes, exit] };
  }
  const reply = (value, status = 200) => Response.json(value, { status });
  const empty = () => new Response(null, { status: 204 });
  const profile = id => {
    const name = topology.codedRoutes?.[id]?.profile ?? id;
    const route = routes.find(route => route.id === id);
    const exitHost = route?.host ?? topology.exit;
    const endpoint = route?.hops[0] ?? exitHost + ':443';
    const query = route?.hops.length ? '?sni=' + encodeURIComponent(exitHost) : '';
    return { link: 'naive+https://preview:example@' + endpoint + query + '#' + encodeURIComponent(name) };
  };

  window.fetch = async (input, options = {}) => {
    const path = String(input).replace(/^\.\//, '');
    const post = options.method === 'POST';
    const inputData = options.body ? JSON.parse(options.body) : {};
    if (path === 'session') {
      if (state === '404') return new Promise(() => {});
      if (post) { signedIn = true; return empty(); }
      return reply({ signedIn });
    }
    if (path === 'logout') { signedIn = false; return empty(); }
    if (path.startsWith('setup/user-routes/')) {
      const user = users.find(user => user.name === decodeURIComponent(path.split('/').at(-1)));
      return reply(user?.enabled ? user.routes ?? ['direct', ...routes.map(route => route.id)] : []);
    }
    if (post && path.endsWith('/subscription-protocol')) {
      const user = users.find(user => user.name === decodeURIComponent(path.split('/')[1]));
      if (!user) return new Response('Unknown user', {status: 404});
      const before = user.disabledSubscriptionProtocols ?? [];
      const next = before.filter(protocol => protocol !== inputData.protocol);
      if (!inputData.enabled) next.push(inputData.protocol);
      const accessible = [{id: 'direct'}, ...routes].filter(route => !user.routes || user.routes.includes(route.id));
      const visible = hidden => accessible.some(route => !hidden.includes('naive+https') ||
        (route.protocols && !topology.disabledProtocols.includes('hysteria2') && !hidden.includes('hysteria2')));
      if (user.enabled && !revokedSubscriptions.has(user.name) && visible(before) && !visible(next)) {
        return new Response('Keep at least one available protocol in this subscription.', {status: 409});
      }
      user.disabledSubscriptionProtocols = next;
      return reply(next);
    }
    if (path === 'details') return state === '503' ? new Response('Preview unavailable', { status: 503 }) : reply({ users, routeAccess: true });
    if (path === 'setup') return reply(setup());
    if (path === 'setup/subscription-appearance') {
      if (post) { appearance = inputData; return empty(); }
      const examples = [{ id: 'direct', hops: [], host: topology.exit }, ...routes].flatMap(route =>
        ['naive+https', ...(route.protocols ? ['hysteria2'].filter(protocol => !topology.disabledProtocols.includes(protocol)) : [])].map(protocol => appearanceExample(route, protocol)));
      return reply({ settings: appearance, examples });
    }
    if (path === 'setup/health') return reply({});
    if (path === 'setup/releases') return reply(['b'.repeat(40), 'a'.repeat(40)]);
    if (path.startsWith('setup/releases/')) return reply({digest: 'sha256:' + 'c'.repeat(64)});
    if (path === 'setup/upgrades') {
      if (post) {
        upgradeQueue = {target: {version: inputData.version, digest: inputData.digest}, nodes: inputData.nodes, completed: 0, failed: false};
        return empty();
      }
      if (upgradeQueue.completed < upgradeQueue.nodes.length) {
        const id = upgradeQueue.nodes[upgradeQueue.completed++];
        previewVersions.set(id, upgradeQueue.target.version);
      }
      return reply(upgradeQueue);
    }
    if (post && path === 'setup/protocols') {
      topology.disabledProtocols = inputData.disabled;
      return empty();
    }
    if (post && path === 'setup/routes' && inputData.action === 'exit') {
      if (routes.some(route => route.id === inputData.id)) return new Response('Route already exists.', {status: 409});
      routes.push({id: inputData.id, exitId: inputData.exitId, host: inputData.host, hops: []});
      return empty();
    }
    if (post && path === 'setup/routes' && inputData.action === 'create') {
      const { id, hops, exitId } = inputData;
      if (routes.some(route => route.id === id)) return new Response('Route already exists.', { status: 409 });
      const exit = routes.find(route => route.exitId === exitId && !route.hops.length);
      routes.push({ id, hops, exitId, host: exit?.host });
      return empty();
    }
    if (post && path === 'setup/routes' && inputData.action === 'enable-protocols') {
      const route = routes.find(route => route.id === inputData.id);
      if (!route) return new Response('Unknown route.', { status: 404 });
      route.protocols = { hysteriaPort: 30000 };
      return empty();
    }
    if (post && /^setup\/relays\/[^/]+\/listener\/(prepare|publish|discard)$/.test(path)) {
      const [, , node, , action] = path.split('/');
      const { id, hop, exitId, transit } = inputData;
      if (action === 'prepare') {
        if (params.has('prepare-delay')) await new Promise(resolve => setTimeout(resolve, 2000));
        if (params.has('prepare-failure')) return new Response('node remote has not applied its private links', { status: 409 });
        listenerPlans.set(node, JSON.stringify(inputData));
        return new Response(null, { status: 202 });
      }
      if (listenerPlans.get(node) !== JSON.stringify(inputData)) return new Response('Prepare the relay first.', { status: 409 });
      if (action === 'discard') { listenerPlans.delete(node); return empty(); }
      if (params.has('probe-failure')) return new Response('UoT did not return a DNS response through the new route.', { status: 409 });
      const exit = routes.find(route => route.exitId === exitId && !route.hops.length);
      const hops = [hop, ...(inputData.transits ?? (transit ? [transit] : [])).map(item => item.hop)];
      const protocols = inputData.allProtocols ? { hysteriaPort: 30000 } : undefined;
      const replacement = routes.find(route => route.id === inputData.replace);
      if (replacement) Object.assign(replacement, { hops, exitId, host: exit?.host, generation: id, protocols });
      else routes.push({ id, hops, exitId, host: exit?.host, protocols });
      listenerPlans.delete(node);
      return empty();
    }
    if (post && path.startsWith('setup/nodes/')) {
      const id = path.split('/').at(-1);
      if (relays.some(node => node.id === id) || exits.some(node => node.id === id)) return new Response('Node already registered.', { status: 409 });
      registrationTimes.set(id, Date.now());
      if (inputData.firstPort) relays.push({ id, relay: { route: id, address: inputData.address }, online: false, pending: true, published: 1, applied: 0 });
      if (inputData.gatewayPort) exits.push({ id, exitHost: inputData.exitHost, pending: true, online: false, applied: 0, published: 1 });
      return reply({ id, command: 'orem-node install < registration.json' }, 201);
    }
    if (post && path.startsWith('setup/relays/')) {
      const [, , id, action] = path.split('/');
      const record = relays.find(node => node.id === id);
      if (action === 'upstream') {
        if (!record || record.relay.upstream !== inputData.expected) return new Response('Refresh Setup and retry.', { status: 409 });
        record.relay.upstream = inputData.upstream;
        record.pending = true;
        return empty();
      }
      if (record) return new Response('Node already registered.', { status: 409 });
      relays.push({ id, relay: inputData, online: false, pending: true, published: 1, applied: 0 });
      return reply({ id, policyURL: 'https://proxy.example.com/exit-policy/' + id,
        token: '0'.repeat(64), publicKey: '1'.repeat(64) }, 201);
    }
    if (post && path.startsWith('setup/exits/')) {
      const id = path.split('/').at(-1);
      if (exits.some(exit => exit.id === id)) return new Response('Exit already registered.', { status: 409 });
      exits.push({ id, exitHost: inputData.exitHost, pending: true, online: false, applied: 0, published: 1 });
      return reply({ id, policyURL: 'https://proxy.example.com/exit-policy/' + id,
        token: '0'.repeat(64), publicKey: '1'.repeat(64) }, 201);
    }
    if (path.startsWith('setup/reconnect/')) {
      const affected = routes.filter(route => route.hops.includes(inputData.hop));
      const paths = affected.map(route => {
        const hops = route.hops.slice(0, route.hops.indexOf(inputData.hop) + 1);
        for (let i = 1; inputData.transitPort && i < hops.length; i++) {
          hops[i] = hops[i].replace(/:\d+$/, ':' + inputData.transitPort);
        }
        return { id: route.id, label: setup().labels[route.id], hops,
          before: [...route.hops, (route.host ?? topology.exit) + ':443'], after: [...hops, host + ':443'] };
      });
      const signature = JSON.stringify([inputData.hop, inputData.exitId, inputData.transitPort, routes]);
      if (path.endsWith('/preview')) {
        const revision = crypto.randomUUID();
        reconnectPlans.set(revision, signature);
        return reply({ revision, ready: !params.has('prepare'), host, gateway: host + ':17442', routes: paths });
      }
      if (reconnectPlans.get(inputData.revision) !== signature) return new Response('Review the path again.', { status: 409 });
      if (path.endsWith('/prepare-identity')) {
        const node = relays.find(node => node.relay.route === inputData.route);
        if (!node?.online) return new Response('The managed entry is offline.', { status: 409 });
        node.preparingFor = host;
        return empty();
      }
      if (path.endsWith('/invite') || path.endsWith('/replace')) return reply({ token: '0'.repeat(64) });
      if (path.endsWith('/apply')) {
        if (params.has('prepare')) return new Response('Prepare the entry before applying the route.', { status: 409 });
        reconnectPlans.delete(inputData.revision);
        affected.forEach((route, index) => Object.assign(route, { hops: paths[index].hops, host, exitId: 'remote' }));
        return empty();
      }
    }
    if (path.endsWith('/transport-profiles')) {
      const user = users.find(user => user.name === decodeURIComponent(path.split('/')[1]));
      return reply([{ id: 'direct', hops: [], host: topology.exit }, ...routes]
        .filter(route => user?.enabled && (!user.routes || user.routes.includes(route.id)))
        .flatMap(route => {
          const endpoint = route.hops[0] ?? (route.host ?? topology.exit) + ':443';
          const profiles = [{ route: route.id, protocol: 'naive+https', endpoint, link: profile(route.id).link }];
          if (route.protocols) for (const [protocol, port] of [['hysteria2', route.protocols.hysteriaPort]]) {
            const address = endpoint.replace(/:\d+$/, ':' + port);
            profiles.push({ route: route.id, protocol, endpoint: address, link: protocol + '://preview@' + address + '#' + route.id });
          }
          return profiles.map(profile => ({ ...profile, link: profile.link.split('#')[0] + '#' + encodeURIComponent(subscriptionAppearance.name(appearance, appearanceExample(route, profile.protocol))) }));
        }));
    }
    if (/^users\/[^/]+\/link\//.test(path)) return reply(profile(path.split('/').at(-1)));
    if (/^users\/[^/]+\/subscription\//.test(path)) {
      const [, name, , action] = path.split('/');
      const user = decodeURIComponent(name);
      if (action === 'revoke') { revokedSubscriptions.add(user); return empty(); }
      if (action === 'copy' || action === 'rotate') revokedSubscriptions.delete(user);
      return reply({ link: revokedSubscriptions.has(user) ? '' : 'https://proxy.example.com/subscriptions/' + 'a'.repeat(64) });
    }
    if (/^setup\/routes\/[^/]+\/latency$/.test(path)) {
      const id = path.split('/')[2];
      const index = id === 'direct' ? 0 : routes.findIndex(route => route.id === id) + 1;
      await new Promise(resolve => setTimeout(resolve, 350));
      return reply({ milliseconds: 42 + index * 17 });
    }
    if (path === 'setup/node-label') {
      if (!naming) {
        const key = inputData.id.startsWith('relay:') ? inputData.id.slice(0, inputData.id.lastIndexOf(':')) : inputData.id;
        const code = inputData.code?.trim() ?? '';
        topology.nodeIDs ??= {};
        if (code && (!namingDemo.validCode(code) || Object.entries(topology.nodeIDs).some(([id, value]) => id !== key && value === code))) {
          return new Response('Use a unique route code of 1–12 characters, including emoji.', { status: 400 });
        }
        topology.nodeLabels[key] = inputData.label;
        topology.nodeIDs[key] = code;
        return empty();
      }
      const node = namingDemo.nodeID(inputData.id);
      if (!node) return new Response('Unknown node.', { status: 400 });
      const code = inputData.code?.trim() ?? codes[node];
      if (code && (!namingDemo.validCode(code) || Object.entries(codes).some(([id, value]) => id !== node && value === code))) {
        return new Response('Use a unique route code of 1–12 characters, including emoji.', { status: 400 });
      }
      names[node] = inputData.label;
      codes[node] = code;
      try { sessionStorage.setItem('orem-route-preview-codes', new URLSearchParams(codes).toString()); } catch {}
      applyNaming();
      return empty();
    }
    return new Response('This action is unavailable in the preview.', { status: 409 });
  };

  document.addEventListener('DOMContentLoaded', () => {
    window.addEventListener('message', event => {
      if (event.source !== parent || event.data?.type !== 'bm-route-theme') return;
      if (['light', 'dark'].includes(event.data.theme)) document.documentElement.dataset.theme = event.data.theme;
    });
    if (state === '404') {
      document.body.replaceChildren(document.querySelector('#preview-not-found').content.cloneNode(true));
    } else if (params.get('view') === 'setup') {
      const workspace = document.querySelector('#workspace');
      const showSetup = () => {
        if (workspace.hidden) return;
        observer.disconnect();
        document.querySelector('[data-view="setup"]').click();
      };
      const observer = new MutationObserver(showSetup);
      observer.observe(workspace, { attributes: true, attributeFilter: ['hidden'] });
      showSetup();
    }
  });
})();
