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
            ${setupConfig.nodes.some(node => node.policy?.id === exitId && node.policy?.protocols && node.policy?.exitHost) && managedNodes.every(node => node.policy?.protocols) ? `<label class="modal-choice"><input type="checkbox" id="all-protocols" checked ${replace ? 'disabled' : ''}><div><strong>Enable Hysteria 2</strong><small>One additional UDP port per relay.</small></div></label>` : ''}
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
