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
