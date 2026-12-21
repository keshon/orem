'use strict';

const nodeCodeKey = key => key.startsWith('relay:') ? key.slice(0, key.lastIndexOf(':')) : key;

function nodeEndpoints(node) {
  return node.endpoints ?? (node.address ? [node.address] : ['']);
}

function topologyModel(config, routes) {
  const roleLabels = { client: 'Client', relay: 'Relay', exit: 'Exit' };
  const attached = new Set(routes.map(route => 'exit:' + route.exitId));
  const nodes = new Map(config.nodes.map(node => [node.id, {
    ...node, code: config.nodeIDs?.[nodeCodeKey(node.id)], type: roleLabels[node.role], column: node.role === 'relay' ? 1 : 0, status: node.policy,
    unattached: node.role === 'exit' && !attached.has(node.id),
  }]));
  const aliases = new Map();
  const groups = new Map();
  const serverGroups = new Map();
  const relays = [...nodes.values()].filter(node => node.type === 'Relay').sort((a, b) =>
    Number(b.address.endsWith(':443')) - Number(a.address.endsWith(':443')) ||
    Number(Boolean(a.status?.relay?.address)) - Number(Boolean(b.status?.relay?.address)));
  for (const node of relays) {
    const host = node.address.slice(0, node.address.lastIndexOf(':'));
    const peers = groups.get(host) ?? [];
    const sameServer = serverGroups.get(node.status?.id) ?? [];
    const candidates = [...new Set([...peers, ...sameServer])];
    const primary = candidates.find(card => !routes.some(route =>
      route.hops.includes(node.address) && nodeEndpoints(card).some(address => route.hops.includes(address))));
    if (!primary) {
      groups.set(host, [...peers, node]);
      if (node.status?.id) serverGroups.set(node.status.id, [...sameServer, node]);
      continue;
    }
    if (!peers.includes(primary)) groups.set(host, [...peers, primary]);
    if (node.status?.id && !sameServer.includes(primary)) serverGroups.set(node.status.id, [...sameServer, primary]);
    aliases.set(node.id, primary.id);
    primary.endpoints = [...nodeEndpoints(primary), node.address];
    if (node.status?.relay?.address) primary.managedEndpoint = node;
    nodes.delete(node.id);
  }
  // A registered server may act as a relay and an exit. Keep one card,
  // with separate endpoint rows and a stable alias for its exit role.
  for (const node of [...nodes.values()]) {
    if (node.type !== 'Exit' || !node.status?.relay) continue;
    const primary = serverGroups.get(node.status.id)?.[0];
    if (!primary) continue;
    primary.exitKey = node.id;
    primary.exitAddress = node.address;
    primary.unattached = node.unattached;
    primary.status = node.status;
    if (node.address) primary.endpoints = [...new Set([...nodeEndpoints(primary), node.address])];
    aliases.set(node.id, primary.id);
    nodes.delete(node.id);
  }
  for (const node of nodes.values()) {
    node.endpoints?.sort((a, b) => Number(a.slice(a.lastIndexOf(':') + 1)) - Number(b.slice(b.lastIndexOf(':') + 1)));
  }
  const links = new Map();
  const paths = routes.map(route => {
    const exitKey = 'exit:' + route.exitId;
    const id = aliases.get(exitKey) ?? exitKey;
    if (id !== exitKey) nodes.get(id).column = Math.max(nodes.get(id).column, route.hops.length + 1);
    const relays = route.hops.map((hop, index) => {
      const endpoint = 'relay:' + hop;
      const key = aliases.get(endpoint) ?? endpoint;
      const node = nodes.get(key);
      node.column = Math.max(node.column, index + 1);
      return key;
    });
    const ordered = ['device', ...relays, id];
    const endpoints = ['', ...route.hops, nodes.get(id)?.exitAddress ?? nodes.get(id)?.address ?? ''];
    const edges = ordered.slice(1).map((to, i) => {
      const link = [ordered[i], to, endpoints[i], endpoints[i + 1]];
      const key = JSON.stringify(link);
      links.set(key, link);
      return key;
    });
    return { ...route, ordered, endpoints, edges };
  });

  const lastColumn = Math.max(0, ...Array.from(nodes.values(), node => node.column)) + 1;
  for (const node of nodes.values()) {
    if (node.type === 'Exit') node.column = lastColumn;
  }
  const edgeUse = new Map();
  for (const { edges } of paths) {
    for (const key of edges) edgeUse.set(key, (edgeUse.get(key) ?? 0) + 1);
  }
  const captions = new Map();
  for (const path of paths) {
    const key = path.edges.find(edge => edgeUse.get(edge) === 1) ?? path.edges[0];
    if (!captions.has(key)) captions.set(key, []);
    captions.get(key).push(path);
  }
  return { nodes, aliases, links: [...links.values()], paths, captions };
}

function createPanelTopology(root, { escape, icon, configure, loadUserRoutes, onUserRouteError, display }) {
  const $ = selector => root.querySelector(selector);
  const surface = $('#graph-surface');
  const drawer = $('#graph-drawer');
  const drawerBody = drawer.querySelector('.drawer-body');
  function updateDrawerFade() {
    drawerBody.toggleAttribute('data-fade-top', drawerBody.scrollTop > 1);
    drawerBody.toggleAttribute('data-fade-bottom',
      drawerBody.scrollHeight - drawerBody.clientHeight - drawerBody.scrollTop > 1);
  }
  drawerBody.addEventListener('scroll', updateDrawerFade, { passive: true });
  new ResizeObserver(updateDrawerFade).observe(drawerBody);
  const fullScreenDrawer = matchMedia('(max-width: 680px)');
  const canvas = $('#graph-nodes');
  const wires = $('#wires');
  const draftBar = document.querySelector('#graph-draft');
  const draftList = draftBar.querySelector('#graph-draft-hops');
  const draftStatus = draftBar.querySelector('#graph-draft-status');
  const undoDraft = draftBar.querySelector('#graph-draft-undo');
  const reviewDraft = draftBar.querySelector('#graph-draft-review');
  const camera = createTopologyCamera(root);
  const captionMetrics = document.createElement('canvas').getContext('2d');
  const glyphs = { Client: 'device', Relay: 'relay', Exit: 'server' };
  const elements = new Map();
  const lanes = new Map();
  let graph;
  let selected = null;
  let draft = null;
  let draftRoleNode = null;
  let graphUsers = [];
  let activeUser = null;
  let userRoutes = null;
  let userRequest = 0;
  let routeTagPreview = null;
  const tagMenu = $('#graph-tag-menu');
  let portRoutes = [];
  let pinned = false;
  const timings = new Map();
  let expandedRoute = null;

  function routesAtPort(row) {
    const { portNode, endpoint } = row.dataset;
    return availablePaths().filter(route => route.ordered.some((id, i) => id === portNode && route.endpoints[i] === endpoint));
  }

  function availablePaths() {
    return userRoutes ? graph.paths.filter(route => userRoutes.has(route.id)) : graph.paths;
  }

  function clearUser() {
    userRequest++;
    activeUser = null;
    userRoutes = null;
    elements.get('device')?.querySelector('[data-graph-user][aria-pressed="true"]')?.setAttribute('aria-pressed', 'false');
  }

  async function selectUser(button) {
    const name = button.dataset.graphUser;
    const wasActive = activeUser === name;
    clearUser();
    highlightRoutes([]);
    if (wasActive) return;
    activeUser = name;
    button.setAttribute('aria-pressed', 'true');
    const request = ++userRequest;
    button.setAttribute('aria-busy', 'true');
    try {
      const ids = await loadUserRoutes(name);
      if (request !== userRequest) return;
      userRoutes = new Set(ids);
      drawWires();
    } catch (error) {
      if (request === userRequest) {
        clearUser();
        drawWires();
        onUserRouteError(error);
      }
    } finally {
      button.removeAttribute('aria-busy');
    }
  }

  function closeTagMenu() {
    tagMenu.hidden = true;
    routeTagPreview = null;
  }

  function activateTag(tag) {
    const ids = JSON.parse(tag.dataset.routeTag);
    const routes = availablePaths().filter(route => ids.includes(route.id));
    if (routes.length === 1) {
      closeTagMenu();
      highlightRoutes(routes, true);
      return;
    }
    const { x, y } = tag.dataset;
    tagMenu.style.left = x + 'px';
    tagMenu.style.top = y + 'px';
    tagMenu.replaceChildren(...routes.map(route => {
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.tagRoute = route.id;
      button.textContent = display.route(route);
      return button;
    }));
    tagMenu.hidden = !routes.length;
    tagMenu.firstElementChild?.focus({ preventScroll: true });
  }

  wires.addEventListener('click', event => {
    const tag = event.target.closest('[data-route-tag]');
    if (tag) activateTag(tag);
  });
  wires.addEventListener('keydown', event => {
    const tag = event.target.closest('[data-route-tag]');
    if (tag && ['Enter', ' '].includes(event.key)) {
      event.preventDefault();
      activateTag(tag);
    }
  });
  function previewTagRoute(event) {
    const button = event.target.closest('[data-tag-route]');
    if (!button) return;
    routeTagPreview = graph.paths.find(route => route.id === button.dataset.tagRoute);
    drawWires();
  }
  tagMenu.addEventListener('pointerover', previewTagRoute);
  tagMenu.addEventListener('focusin', previewTagRoute);
  tagMenu.addEventListener('click', event => {
    const button = event.target.closest('[data-tag-route]');
    if (!button) return;
    const route = graph.paths.find(route => route.id === button.dataset.tagRoute);
    closeTagMenu();
    highlightRoutes([route], true);
    surface.focus({ preventScroll: true });
  });

  function timingText(id) {
    const result = timings.get(id);
    if (result?.milliseconds === undefined) return result?.status ?? '';
    const status = result.status ? ' (' + result.status + ')' : '';
    return result.milliseconds + ' ms' + status;
  }

  function updateTimingChips() {
    const labelByPort = new Map();
    for (const route of graph?.paths ?? []) {
      if (!timings.has(route.id)) continue;
      const key = JSON.stringify([route.ordered[1], route.endpoints[1]]);
      if (!labelByPort.has(key)) labelByPort.set(key, []);
      labelByPort.get(key).push(route);
    }
    for (const row of canvas.querySelectorAll('[data-port-node]')) {
      const chip = row.querySelector('.node-latency');
      const routes = labelByPort.get(JSON.stringify([row.dataset.portNode, row.dataset.endpoint])) ?? [];
      const times = routes.flatMap(route => {
        const value = timings.get(route.id).milliseconds;
        return value === undefined ? [] : [value];
      });
      const min = Math.min(...times);
      const max = Math.max(...times);
      chip.hidden = routes.length === 0;
      chip.textContent = !routes.length ? '' : times.length
        ? (min === max ? min : min + '–' + max) + ' ms'
        : routes.some(route => timingText(route.id) === 'Testing…') ? '…' : '—';
      chip.title = routes.map(route => {
        const result = timings.get(route.id);
        const protocols = Object.entries(result.protocols ?? {}).map(([protocol, status]) => protocol + ': ' + status);
        return display.route(route) + ': ' + timingText(route.id) + (result.vantage ? ' from ' + result.vantage : '') + (result.checkedAt ? ' · ' + new Date(result.checkedAt).toLocaleTimeString() : '') + (protocols.length ? '\n' + protocols.join('\n') : '');
      }).join('\n');
      chip.setAttribute('aria-label', chip.title);
    }
  }

  function highlightRoutes(routes, lock = false) {
    portRoutes = routes;
    pinned = lock && Boolean(routes.length);
    drawWires();
  }

  for (const [id, glyph] of [['zoom-in', 'plus'], ['zoom-out', 'minus'], ['fit-graph', 'fit'], ['close-graph-node', 'close']]) {
    $(`#${id}`).innerHTML = icon(glyph);
  }

  function port(id, side, address = graph.nodes.get(id).address ?? '') {
    const index = nodeEndpoints(graph.nodes.get(id)).indexOf(address);
    return elements.get(id).querySelector(`.${side}[data-port-row="${index}"]`);
  }

  function drawWires() {
    if (root.hidden || !graph || !surface.offsetWidth) return;
    const narrowed = portRoutes;
    const activeRoutes = routeTagPreview ? [routeTagPreview] : narrowed.length ? narrowed : userRoutes ? availablePaths() : [];
    const filtering = Boolean(routeTagPreview || narrowed.length || userRoutes);
    canvas.toggleAttribute('data-route-filtered', filtering);
    const activeEdges = new Set(activeRoutes.flatMap(route => route.edges));
    const activePorts = new Set();
    const connections = graph.links.map(link => {
      const [from, to, source, destination] = link;
      const key = JSON.stringify(link);
      const lane = lanes.get(link);
      const entry = port(from, 'out', source);
      const next = port(to, 'in', destination);
      if (activeEdges.has(key)) {
        activePorts.add(entry);
        activePorts.add(next);
      }
      return {
        from: entry,
        to: next,
        kind: filtering ? (activeEdges.has(key) ? 'highlighted' : 'muted') : 'current',
        labels: graph.captions.get(key)?.filter(route => !filtering || activeRoutes.includes(route))
          .map(route => ({ id: route.id, label: display.route(route) })),
        lane: lane === undefined ? undefined : lane > 0 ? lane : canvas.offsetHeight + lane,
      };
    });
    for (const dot of canvas.querySelectorAll('.port[data-port-row]')) {
      dot.toggleAttribute('data-on-route', activePorts.has(dot));
    }
    const userRows = elements.get('device').querySelectorAll('[data-graph-user]:not(:disabled)');
    for (const row of userRows) {
      connections.push({
        from: row.querySelector('.port'),
        to: port('device', 'out'),
        kind: row.dataset.graphUser === activeUser ? 'highlighted' : 'muted',
      });
    }
    if (draft) {
      const path = draftPath();
      path.slice(1).forEach((to, i) => {
        connections.push({
          from: port(path[i], 'out'),
          to: port(to, 'in', to === draft.exit ? graph.nodes.get(to).exitAddress ?? graph.nodes.get(to).address : graph.nodes.get(to).address),
          kind: 'draft',
        });
      });
    }
    drawTopologyWires(wires, connections, camera.scale);
  }

  function describe(id) {
    const node = graph.nodes.get(id);
    if (id === 'device') return 'Users';
    return display.private() ? display.node(id, node.name, node.type)
      : node.type === 'Relay' && node.name === 'Relay' ? node.address : node.name;
  }

  function draftPath() {
    return ['device', ...draft.hops, ...(draft.exit ? [draft.exit] : [])];
  }

  function renderDraft(message) {
    draftBar.hidden = !draft;
    document.querySelector('#graph-draft-role').hidden = !draftRoleNode || !draft;
    root.toggleAttribute('data-drafting', Boolean(draft));
    const path = draft ? draftPath() : [];
    const included = new Set(path);
    for (const [id, card] of elements) {
      const node = graph.nodes.get(id);
      const button = card.querySelector('button');
      card.toggleAttribute('data-draft-node', included.has(id));
      if (draft) {
        const available = node.type === 'Relay' || graph.draftExits.has(id);
        button.setAttribute('aria-disabled', String(!available));
        button.setAttribute('aria-pressed', String(included.has(id)));
      } else {
        button.removeAttribute('aria-disabled');
        button.removeAttribute('aria-pressed');
      }
    }
    draftList.innerHTML = path.map(id => `<li><span>${escape(describe(id))}</span></li>`).join('');
    draftStatus.textContent = draft ? message ?? (draft.exit
      ? 'Configure ports before saving.'
      : draft.hops.length ? 'Select another relay or an exit.' : 'Select the first relay.') : '';
    undoDraft.disabled = path.length < 2;
    reviewDraft.disabled = !draft?.exit || !draft.hops.length;
    drawWires();
  }

  function pickDraftNode(id, capability) {
    const node = graph.nodes.get(id);
    if (!capability && node.exitKey && graph.draftExits.has(id) && draft.hops.length && !draft.hops.includes(id)) {
      draftRoleNode = id;
      renderDraft('Use this node as a relay or exit?');
      return;
    }
    draftRoleNode = null;
    if (node.type === 'Relay' && capability !== 'exit') {
      if (draft.hops.includes(id)) {
        renderDraft('This relay is already in the draft.');
        return;
      }
      if (draft.hops.length === 8) {
        renderDraft('A route supports up to eight relays.');
        return;
      }
      draft.hops.push(id);
    } else if (graph.draftExits.has(id)) {
      if (!draft.hops.length) {
        renderDraft('Select at least one relay first.');
        return;
      }
      if (draft.hops.includes(id)) { renderDraft('This node is already on the path.'); return; }
      draft.exit = id;
    } else {
      return;
    }
    renderDraft();
  }

  function stopDraft() {
    draftRoleNode = null;
    draft = null;
    renderDraft();
    document.querySelector('#add-menu summary').focus({ preventScroll: true });
  }

  draftBar.querySelector('#graph-draft-cancel').onclick = stopDraft;
  document.querySelector('#graph-draft-as-relay').onclick = () => pickDraftNode(draftRoleNode, 'relay');
  document.querySelector('#graph-draft-as-exit').onclick = () => pickDraftNode(draftRoleNode, 'exit');
  undoDraft.onclick = () => {
    draftRoleNode = null;
    if (draft.exit) draft.exit = '';
    else draft.hops.pop();
    renderDraft();
    if (undoDraft.disabled) canvas.querySelector('[data-graph-node^="relay:"]')?.focus();
  };
  reviewDraft.onclick = () => {
    const hops = draft.hops.map(id => graph.nodes.get(id).address);
    const exitId = (graph.nodes.get(draft.exit).exitKey ?? draft.exit).slice('exit:'.length);
    stopDraft();
    configure(hops, exitId);
  };

  function policyStatus(status) {
    if (!status) return '';
    if (!status.online) return status.published ? 'Node has not checked in recently' : 'Waiting for the node to connect';
    if (status.pending) return 'Waiting for the relay to apply the requested upstream';
    if (status.applied === status.published) return `Applied policy ${status.applied}`;
    return `Applied ${status.applied || 'none'}, published ${status.published}`;
  }

  function nodeCard(node, row) {
    const name = display.node(node.id, node.name, node.type);
    const element = document.createElement('div');
    element.className = 'graph-node';
    element.style.gridArea = `${row} / ${node.column + 1} / span 2`;
    element.innerHTML = `
      <button class="node-open" type="button" aria-controls="graph-drawer" aria-expanded="false">
        <span class="node-head">
          <span class="node-icon">${icon(glyphs[node.type])}</span>
          <span class="graph-node-heading"><strong title="${escape(name)}">${escape(name)}</strong></span>
          ${node.code && !display.private() ? `<span class="node-id-chip" title="Node ID: ${escape(node.code)}">${escape(node.code)}</span>` : ''}
        </span>
      </button>
        ${node.id === 'device' && graphUsers.length ? graphUsers.map(user => `<button type="button" class="node-endpoint-row graph-user-row"
          data-graph-user="${escape(user.name)}" aria-pressed="false"${user.enabled ? '' : ' disabled'}>
          <span class="node-endpoint-address">${escape(display.user(user.name))}</span><span class="port out" aria-hidden="true"></span>
        </button>`).join('') + '<span class="port out graph-user-junction" data-port-row="0" data-connected="true" aria-hidden="true"></span>' : nodeEndpoints(node).map((address, index) => {
          const incoming = graph.links.some(([, to, , destination]) => to === node.id && destination === address);
          const outgoing = graph.links.some(([from, , source]) => from === node.id && source === address);
          const dot = (side, connected) => `<span class="port ${side}" data-port-row="${index}" data-connected="${connected}" aria-hidden="true"></span>`;
          const connected = incoming || outgoing;
          const tag = connected ? 'button' : 'span';
          return `<${tag} class="node-endpoint-row"${connected ? ` type="button" data-port-node="${escape(node.id)}" data-endpoint="${escape(address)}" aria-label="Routes at ${escape(address || node.name)}"` : ''}>
            ${node.type !== 'Client' ? dot('in', incoming) : ''}
            ${address || node.unattached ? `<span class="node-endpoint-address" title="${escape(display.endpoint(address))}">${escape(display.endpoint(address) || 'No route')}</span>` : ''}
            ${connected ? '<span class="node-latency" hidden></span>' : ''}
            ${node.type !== 'Exit' && (!node.exitKey || address !== node.exitAddress || outgoing) ? dot('out', outgoing) : ''}
          </${tag}>`;
        }).join('')}`;
    element.querySelector('button').dataset.graphNode = node.id;
    return element;
  }

  function buildNodes() {
    const columns = new Map();
    for (const node of graph.nodes.values()) {
      if (!columns.has(node.column)) columns.set(node.column, []);
      columns.get(node.column).push(node);
    }
    const columnsCount = Math.max(...columns.keys()) + 1;
    const rows = Math.max(...Array.from(columns.values(), nodes => nodes.length));
    canvas.style.setProperty('--graph-columns', columnsCount);
    canvas.style.setProperty('--graph-rows', rows * 2);

    const graphGap = parseFloat(getComputedStyle(canvas).getPropertyValue('--graph-gap'));
    captionMetrics.font = getComputedStyle(wires).getPropertyValue('--wire-caption-font');
    const entryLabels = graph.links.filter(([from, to]) => from === 'device' && graph.nodes.get(to).column === 1);
    const labelWidth = Math.max(0, ...entryLabels.flatMap(link => (graph.captions.get(JSON.stringify(link)) ?? []).map(route => captionMetrics.measureText(route.label).width)));
    // Reserve room beside Device without widening every gap in a long chain.
    const extraSpace = Math.max(0, Math.ceil(labelWidth + 26 - graphGap));
    canvas.style.setProperty('--graph-label-space', extraSpace + 'px');
    const onwardLabels = graph.links.filter(([from, to]) => from !== 'device' &&
      graph.nodes.get(to).column === graph.nodes.get(from).column + 1);
    const onwardWidth = Math.max(0, ...onwardLabels.flatMap(link => (graph.captions.get(JSON.stringify(link)) ?? []).map(route => captionMetrics.measureText(route.label).width)));
    canvas.style.setProperty('--graph-port-gap', Math.max(graphGap, Math.ceil(onwardWidth + 26)) + 'px');

    elements.clear();
    for (const nodes of columns.values()) {
      nodes.forEach((node, index) => {
        const row = rows - nodes.length + index * 2 + 1;
        elements.set(node.id, nodeCard(node, row));
      });
    }
    // Long edges use the top and bottom gutters so they never pass behind a relay.
    lanes.clear();
    const bypasses = graph.links.filter(([from, to]) => graph.nodes.get(to).column - graph.nodes.get(from).column > 1);
    const topCount = Math.ceil(bypasses.length / 2);
    const bottomCount = bypasses.length - topCount;
    for (const [index, link] of bypasses.entries()) {
      const offset = 12 * (index < topCount ? index + 1 : -(index - topCount + 1));
      lanes.set(link, offset);
    }
    canvas.style.setProperty('--graph-top', 18 + topCount * 12 + 'px');
    canvas.style.setProperty('--graph-bottom', 18 + bottomCount * 12 + 'px');
    canvas.replaceChildren(...elements.values());
  }

  function routeItem(route) {
    const action = route.hops.length && !graph.enrolled ? 'Edit route' : 'Rename route';
    const hops = route.ordered.map((id, index) => {
      const node = graph.nodes.get(id);
      const endpoint = route.endpoints[index];
      const name = display.node(id, node.name, node.type);
      return `<li><button type="button" class="route-step" data-route-node="${escape(id)}"${id === selected ? ' aria-current="step"' : ''}>
        <span>${escape(name)}</span>
        ${endpoint ? `<small>${escape(display.endpoint(endpoint))}</small>` : ''}
      </button></li>`;
    });
    const destination = describe(route.ordered.at(-1));
    const canEnableProtocols = !route.hops.length && !route.protocols && graph.nodes.get(route.ordered.at(-1))?.status?.protocols && route.exitId !== 'local';
    const entryAddress = route.hops[0] ?? route.host + ':443';
    const activeProtocols = route.protocols ? [
      ['vless', 'REALITY', route.protocols.realityPort],
      ['trojan', 'Trojan', route.protocols.trojanPort],
      ['hysteria2', 'Hysteria 2', route.protocols.hysteriaPort],
    ].filter(([protocol]) => !route.disabledProtocols?.includes(protocol)) : [];
    const count = route.hops.length;
    const summary = count ? count + (count === 1 ? ' relay' : ' relays') : 'Direct';
    return `<li>
      <div class="route-heading">
        <strong>${escape(display.route(route))}</strong>
        <details class="node-actions-menu route-actions">
          <summary class="icon-btn graph-icon-ghost" aria-label="Actions for ${escape(route.label)}" title="Route actions">${icon('more')}</summary>
          <div class="node-actions-list">
            <button type="button" data-route-edit="${escape(route.id)}">${icon('edit')}${action}</button>
            ${route.hops.length ? `<button type="button" data-route-reconfigure="${escape(route.id)}">Reconfigure path</button>` : ''}
            ${canEnableProtocols ? `<button type="button" data-route-protocols="${escape(route.id)}">Enable all protocols</button>` : ''}
            ${route.hops.length && route.id !== 'relay' ? `<button type="button" data-route-remove="${escape(route.id)}">${icon('trash')}Remove route</button>` : ''}
          </div>
        </details>
      </div>
      <details class="route-chain" name="graph-route-chains" data-path-route="${escape(route.id)}"${expandedRoute === route.id ? ' open' : ''}>
        <summary><span>${summary}</span><span class="route-chain-exit">${escape(destination)}</span>${route.protocols ? `<span>${activeProtocols.length + 1} protocols</span>` : ''}</summary>
        <ol aria-label="Full hop order">${hops.join('')}</ol>
          ${route.protocols ? `<div class="route-protocols"><span>NaiveProxy</span>${activeProtocols.map(([, label, port]) => `<span>${label} · ${escape(display.endpoint(entryAddress.replace(/:\d+$/, ':' + port)))}</span>`).join('')}</div>` : ''}
      </details>
    </li>`;
  }

  function renderDrawer() {
    for (const [id, card] of elements) {
      card.querySelector('button').setAttribute('aria-expanded', String(id === selected));
    }
    drawer.hidden = !selected;
    surface.inert = Boolean(selected && fullScreenDrawer.matches);
    if (!selected) return;

    const node = graph.nodes.get(selected);
    const title = $('#graph-node-title');
    title.textContent = display.node(node.id, node.name, node.type);
    title.title = title.textContent;
    const code = $('#graph-node-code');
    code.hidden = !node.code || display.private();
    code.textContent = code.hidden ? '' : node.code;
    code.title = code.hidden ? '' : 'Node ID: ' + node.code;
    $('#graph-node-type').textContent = node.exitKey ? 'Relay / Exit' : node.name === node.type ? '' : node.type;
    $('#graph-node-icon').innerHTML = icon(glyphs[node.type]);
    const status = policyStatus(node.status);
    const facts = [
      ['Managed port', node.managedEndpoint && policyStatus(node.managedEndpoint.status)],
      ['Policy', status],
      ['Software version', node.status ? (node.status.softwareVersion?.slice(0, 7) || 'Unknown') : ''],
      ['Private address', !display.private() && node.status?.privateAddress],
      ['Active upstream', display.endpoint(node.status?.activeUpstream)],
      ['Desired upstream', node.status?.pending && display.endpoint(node.status.relay?.upstream)],
      ['Preparing identity for', !display.private() && node.status?.preparingFor],
      ['Prepared identity for', !display.private() && node.status?.preparedFor],
    ].filter(([, value]) => value);
    const addresses = nodeEndpoints(node).filter(Boolean).map(display.endpoint);
    const endpointRow = addresses.length ? `<div><dt>${addresses.length > 1 ? 'Endpoints' : 'Endpoint'}</dt>
      <dd><ul class="endpoint-list">${addresses.map(address => {
        const parts = /^(.*):(\d+)$/.exec(address);
        const chip = parts ? `<span>${escape(parts[1])}</span><span class="endpoint-port">:${escape(parts[2])}</span>` : escape(address);
        return `<li><span class="endpoint-chip">${chip}</span></li>`;
      }).join('')}</ul></dd></div>` : '';
    $('#graph-node-connections').innerHTML = endpointRow +
      facts.map(([key, value]) => `<div><dt>${key}</dt><dd>${escape(value)}</dd></div>`).join('');
    const paths = graph.paths.filter(route => route.ordered.includes(selected));
    $('#graph-route-count').textContent = `(${paths.length})`;
    $('#graph-routes-empty').hidden = paths.length !== 0;
    $('#graph-routes').innerHTML = paths.map(routeItem).join('');
    updateDrawerFade();
    const actions = $('#graph-node-actions');
    actions.hidden = selected === 'device';
    if (actions.hidden) {
      actions.replaceChildren();
      return;
    }
    const rename = `<button type="button" data-node-rename="${escape(selected)}" data-node-name="${escape(node.name)}">Edit node</button>`;
    let primary = '';
    let secondary = rename;
    if (node.type === 'Relay') {
      if (node.exitKey && node.unattached) secondary += `<button type="button" data-attach-exit="${escape(node.status.id)}">Add direct route</button>`;
      primary = `<button class="btn primary" type="button" data-compose-hop="${escape(node.address)}" aria-label="Add route from ${escape(node.name)}">Add route</button>`;
      if (graph.reconnect && paths.every(route => !route.protocols)) {
        secondary = `<button type="button" data-reconnect-hop="${escape(node.address)}">Reconnect</button>` + secondary;
      }
      if (node.status?.relay?.upstream) {
        secondary += `<button type="button" data-relay-upstream="${escape(node.status.id)}">Change upstream</button>`;
      } else if (graph.registration && paths.some(route => route.hops[0] === node.address)) {
        secondary += `<button type="button" data-register-relay="${escape(node.address)}">Register relay</button>`;
      }
    } else if (node.unattached && node.masterCandidate) {
      primary = `<button class="btn primary" type="button" data-adopt-master="${escape(node.status.id)}">Adopt master exit</button>`;
    } else if (node.unattached) {
      primary = `<button class="btn primary" type="button" data-attach-exit="${escape(node.status.id)}">Add direct route</button>`;
    }
    actions.innerHTML = primary
      ? `<details class="node-actions-menu">
          <summary class="icon-btn graph-icon-ghost" aria-label="More server actions" title="More server actions">${icon('more')}</summary>
          <div class="node-actions-list">${secondary}</div>
        </details>${primary}`
      : rename;
    if (!primary) actions.firstElementChild.className = 'btn';
  }

  function select(id, focus = true) {
    if (!graph?.nodes.has(id)) return;
    selected = id;
    renderDrawer();
    if (focus) {
      drawer.querySelector('.drawer-body').scrollTop = 0;
      $('#graph-node-title').focus({ preventScroll: true });
      camera.reveal(elements.get(id).querySelector('button'));
    }
  }

  function close() {
    const button = elements.get(selected)?.querySelector('button');
    camera.stop();
    selected = null;
    renderDrawer();
    button?.focus({ preventScroll: true });
  }

  $('#close-graph-node').onclick = close;
  drawer.addEventListener('click', event => {
    const path = event.target.closest('.route-chain > summary')?.parentElement;
    if (path) expandedRoute = path.open ? null : path.dataset.pathRoute;
    const crumb = event.target.closest('[data-route-node]');
    if (crumb) {
      select(crumb.dataset.routeNode);
      return;
    }
    const menu = event.target.closest('.node-actions-list')?.parentElement;
    if (menu && event.target.closest('button')) {
      menu.open = false;
      menu.querySelector('summary').focus();
    }
  });
  drawer.addEventListener('focusout', event => {
    const menu = event.target.closest('.node-actions-menu');
    if (menu && !menu.contains(event.relatedTarget)) menu.open = false;
  });
  fullScreenDrawer.addEventListener('change', () => {
    surface.inert = Boolean(selected && fullScreenDrawer.matches);
  });
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || root.hidden || document.querySelector('dialog[open]')) return;
    if (draft) {
      stopDraft();
      return;
    }
    if (!tagMenu.hidden) {
      closeTagMenu();
      drawWires();
      surface.focus({ preventScroll: true });
      return;
    }
    if (!selected) return;
    const menu = drawer.querySelector('.node-actions-menu[open]');
    if (menu) {
      menu.open = false;
      menu.querySelector('summary').focus();
      return;
    }
    close();
  });
  canvas.addEventListener('pointerover', event => {
    const row = event.target.closest('[data-port-node]');
    if (row && !row.contains(event.relatedTarget) && !draft && !pinned && event.pointerType !== 'touch') {
      highlightRoutes(routesAtPort(row));
    }
  });
  canvas.addEventListener('pointerout', event => {
    const row = event.target.closest('[data-port-node]');
    if (row && !row.contains(event.relatedTarget) && !pinned) highlightRoutes([]);
  });
  canvas.addEventListener('click', event => {
    const user = event.target.closest('[data-graph-user]');
    if (user && !draft) {
      closeTagMenu();
      void selectUser(user);
      return;
    }
    const row = event.target.closest('[data-port-node]');
    if (row) {
      if (draft) pickDraftNode(row.dataset.portNode);
      else highlightRoutes(routesAtPort(row), true);
      return;
    }
    const button = event.target.closest('[data-graph-node]');
    if (!button) return;
    if (draft) {
      pickDraftNode(button.dataset.graphNode);
      return;
    }
    if (selected === button.dataset.graphNode) close();
    else select(button.dataset.graphNode);
  });
  surface.addEventListener('click', event => {
    if (draft || event.target.closest('.graph-node, [data-route-tag], #graph-tag-menu')) return;
    closeTagMenu();
    clearUser();
    highlightRoutes([]);
    if (selected) {
      camera.stop();
      selected = null;
      renderDrawer();
      surface.focus({ preventScroll: true });
    }
  });
  new ResizeObserver(() => {
    if (root.hidden || !surface.offsetWidth) return;
    camera.resize();
    drawWires();
  }).observe(surface);

  return {
    startDraft(firstHop) {
      if (!graph) return;
      selected = null;
      renderDrawer();
      camera.stop();
      highlightRoutes([]);
      draftRoleNode = null;
      draft = { hops: firstHop ? [firstHop] : [], exit: '' };
      renderDraft();
      const firstRelay = graph.nodes.get(firstHop) ?? [...graph.nodes.values()].find(node => node.type === 'Relay');
      if (firstRelay) elements.get(firstRelay.id).querySelector('button').focus({ preventScroll: true });
    },
    set(config, routes, draftExits) {
      const opening = root.hidden;
      clearUser();
      closeTagMenu();
      graphUsers = config.graphUsers ?? [];
      expandedRoute = null;
      graph = topologyModel(config, routes);
      portRoutes = [];
      pinned = false;
      timings.clear();
      for (const [id, timing] of Object.entries(config.health ?? {})) timings.set(id, timing);
      graph.enrolled = Boolean(config.enrollment);
      graph.draftExits = new Set(draftExits.map(id => graph.aliases.get(id) ?? id));
      draftRoleNode = null;
      if (draft) {
        draft.hops = draft.hops.filter(id => graph.nodes.has(id));
        if (!graph.draftExits.has(draft.exit)) draft.exit = '';
      }
      graph.registration = config.nodeRegistration && !config.nodeStatusUnavailable;
      graph.reconnect = Boolean(config.enrollment && config.nodes.some(node =>
        node.policy?.relayPort && routes.some(route => route.exitId === node.policy.id && !route.hops.length)));
      if (!graph.nodes.has(selected)) selected = null;
      root.hidden = false;
      buildNodes();
      updateTimingChips();
      renderDrawer();
      camera.resize({ fit: opening });
      highlightRoutes([]);
      renderDraft();
    },
    clear() {
      root.hidden = true;
      selected = null;
      clearUser();
      closeTagMenu();
      graph = null;
      draft = null;
      portRoutes = [];
      pinned = false;
      draftBar.hidden = true;
      root.removeAttribute('data-drafting');
      elements.clear();
      canvas.replaceChildren();
      wires.replaceChildren();
      drawer.hidden = true;
      surface.inert = false;
      $('#graph-node-connections').replaceChildren();
      $('#graph-routes').replaceChildren();
      $('#graph-node-actions').replaceChildren();
      camera.reset();
    },
    refreshDisplay() {
      if (!graph) return;
      clearUser();
      closeTagMenu();
      buildNodes();
      renderDrawer();
      camera.resize();
      updateTimingChips();
      renderDraft();
    },
    setTiming(id, result) {
      timings.set(id, result);
      updateTimingChips();
    },
    showRoute(id) {
      const route = graph?.paths.find(path => path.id === id);
      if (!route) return;
      select(route.ordered[0]);
      const edit = $('#graph-routes').querySelector(`[data-route-edit="${CSS.escape(id)}"]`);
      edit?.closest('details').querySelector('summary').focus();
    },
  };
}
