(() => {
  'use strict';
  const $ = selector => document.querySelector(selector);
  const esc = BM.esc;
  const icon = BM.icon;
  const studies = {
    node: { title: 'Add node', icon: 'server', description: 'One registration flow for relay, exit and combined nodes.', states: ['Server', 'Access', 'Install', 'Connecting', 'Ready', 'Needs attention', 'Field error'] },
    route: { title: 'Route editor', icon: 'branch', description: 'Direct routes and relay chains share one editor and a compact review.', states: ['Direct', 'Relay chain', 'Review', 'Rename', 'Field error'] },
    reconnect: { title: 'Reconnect relay', icon: 'swap', description: 'Choose a destination, then compare the current and proposed connection.', states: ['Destination', 'Review', 'Checking', 'Failed'] },
    updates: { title: 'Update nodes', icon: 'refresh', description: 'Release selection gives way to progress once an update starts.', states: ['Select release', 'Updating', 'Completed', 'Rolled back'] },
    access: { title: 'Allowed routes', icon: 'lock', description: 'The same selectable rows as updates, with a clear inherited-access state.', states: ['All routes', 'Selected routes'] },
    edit: { title: 'Edit node', icon: 'edit', description: 'A small form stays small; errors belong to their fields.', states: ['Default', 'Field error'] },
    share: { title: 'Share connection', icon: 'qr', description: 'The existing QR composition, inside the shared header and footer.', states: ['Subscription', 'Profile', 'Manual copy'] },
    confirm: { title: 'Simple actions', icon: 'info', description: 'One small pattern for input and confirmation, including the former browser prompts.', states: ['Add user', 'Remove route', 'Replace password', 'Revoke subscription', 'Verify master', 'Rename user', 'Revoke user', 'Replace subscription', 'Change upstream'] },
  };
  const state = { page: 'node', variant: 0, closed: false, role: 'exit', ingress: 'traefik', name: 'netcup-exit', address: '192.0.2.60', host: 'site.example.com', origin: 'http://127.0.0.1:3097', notice: '', release: '9bc64be95240', selectedNodes: ['master', 'netcup', 'archive'], routeName: 'HCH to Netcup', chain: ['Humancheck'], allRoutes: true };
  const nodes = [['master', 'Master exit', '75e10c565339'], ['netcup', 'Netcup exit', '75e10c565339'], ['archive', 'Archive exit', '81b6a15d78c1'], ['hck', 'Humancheck', '75e10c565339'], ['b2b', 'Back2bed', '75e10c565339']];
  const routeNames = ['Direct to Finland', 'Direct to Netcup', 'HCH to Finland', 'HCH to Netcup', 'B2B to Germany', 'HCH through B2B'];
  const button = (label, action, kind = '', disabled = false) => `<button type="button" class="bm-btn ${kind}" data-action="${action}" ${disabled ? 'disabled' : ''}>${label}</button>`;
  const field = (label, id, value, hint = '', error = '', type = 'text') => `<div class="modal-field"><label for="${id}">${label}</label><input class="bm-input" id="${id}" name="${id}" type="${type}" value="${esc(value)}" ${id === 'registration-id' ? 'readonly' : ''} ${error ? 'aria-invalid="true"' : ''} ${hint || error ? `aria-describedby="${id}-hint"` : ''}><span class="bm-hint ${error ? 'field-error' : ''}" id="${id}-hint">${esc(error || hint)}</span></div>`;
  const select = (label, id, values, selected, hint = '') => `<div class="modal-field"><label for="${id}">${label}</label><select class="bm-select" id="${id}" name="${id}">${values.map(([value, name]) => `<option value="${value}" ${value === selected ? 'selected' : ''}>${name}</option>`).join('')}</select>${hint ? `<span class="bm-hint">${hint}</span>` : ''}</div>`;
  const callout = (title, text, kind = '', glyph = 'info') => `<div class="modal-callout ${kind}">${icon(glyph)}<div>${title ? `<strong>${title}</strong>` : ''}${text}</div></div>`;
  const review = rows => `<dl class="modal-review">${rows.map(([key, value]) => `<dt>${key}</dt><dd>${value}</dd>`).join('')}</dl>`;
  const choice = (name, subtitle, input, trailing = '') => `<label class="modal-choice">${input}<div><strong>${name}</strong>${subtitle ? `<small>${subtitle}</small>` : ''}</div>${trailing}</label>`;
  const section = (title, content) => `<section class="modal-section"><h3>${title}</h3>${content}</section>`;
  const path = (hops, exit = 'Netcup exit') => `<div class="modal-path">${[['laptop', 'Users', ''], ...hops.map(hop => ['swap', hop, 'Relay']), ['server', exit, 'site.example.com:443']].map(([glyph, label, sub]) => `<div class="modal-path-row">${icon(glyph)}<div><strong>${esc(label)}</strong>${sub ? `<small>${sub}</small>` : ''}</div></div>`).join('')}</div>`;
  const protocols = () => '<div class="modal-protocols"><span>Naive</span><span>VLESS</span><span>Trojan</span><span>Hysteria 2</span></div>';
  function shell(title, description, body, actions, options = {}) {
    const steps = options.steps ? `<ol class="modal-steps">${options.steps.map((name, i) => `<li ${i === options.step ? 'aria-current="step"' : ''} class="${i < options.step ? 'complete' : ''}"><span>${i < options.step ? 'вњ“' : i + 1}</span>${name}</li>`).join('')}</ol>` : '';
    $('#modal-dialog').className = 'modal-dialog' + (options.small ? ' small' : '');
    $('#modal-dialog').innerHTML = `<header class="modal-head"><div class="modal-heading"><div><h2 id="dialog-title">${title}</h2><p>${description}</p></div><button class="bm-icon-btn" type="button" aria-label="Close preview" data-action="close">${icon('x')}</button></div>${steps}</header><div class="modal-body bm-scroll" id="modal-body">${body}${state.notice ? `<p class="modal-notice" role="status">${esc(state.notice)}</p>` : ''}</div><footer class="modal-foot">${options.left ? `<span class="foot-left">${options.left}</span>` : ''}<div class="foot-actions">${actions}</div></footer>`;
  }
  function users() {
    return `<div class="modal-choice-group">${['alice', 'travel', 'work', 'family'].map((name, i) => choice(name, '', `<input type="checkbox" name="node-user" value="${name}" ${i < 2 ? 'checked' : ''}>`)).join('')}</div>`;
  }
  function node() {
    const v = state.variant;
    const steps = ['Server', 'Access', 'Install', 'Connect'];
    const opts = { steps, step: v === 6 ? 0 : Math.min(v, 3) };
    if (v === 0 || v === 6) {
      const website = state.role !== 'relay' ? section('Website and ingress', `<div class="modal-fields">${field('Public hostname', 'node-host', state.host, 'The same domain can serve the website and proxy.')}${select('Who currently serves HTTPS?', 'node-ingress', [['traefik', 'Existing Traefik'], ['dedicated', 'OREM on a dedicated server']], state.ingress)}${field('Website origin', 'node-origin', state.origin, 'The private HTTP address of the existing website.')}</div>`) : '';
      shell('Add node', 'Connect a server to OREM. Its role determines the settings below.', section('Server', `<div class="modal-fields">${select('Role', 'node-role', [['relay', 'Relay'], ['exit', 'Exit'], ['both', 'Relay and exit']], state.role)}<div class="modal-pair">${field('Node ID', 'node-name', v === 6 ? 'Netcup Exit' : state.name, 'Lowercase letters, digits and hyphens.', v === 6 ? 'Start with a lowercase letter. Spaces are not allowed.' : '')}${field('Public IPv4 address', 'node-address', state.address, 'The address of this server.')}</div></div>`) + website + `<details class="modal-details"><summary>Network ports</summary><div class="modal-pair">${field('Private link UDP port', 'node-link', '29546', '', '', 'number')}${field(state.role === 'relay' ? 'First relay TCP port' : 'Private gateway TCP port', 'node-gateway', state.role === 'relay' ? '29443' : '17442', '', '', 'number')}</div></details>`, button('Cancel', 'close') + button('Continue', 'node-next', 'bm-primary'), opts);
    } else if (v === 1) {
      shell('Who can use this exit?', 'Select the users whose access policies will be sent to this server.', section('Allowed users', users()) + callout('', 'Adding this server does not create a route. You will choose the connection path after installation.'), button('Back', 'node-back') + button('Register node', 'node-next', 'bm-primary'), opts);
    } else if (v === 2) {
      shell('Install the agent', 'Registration is ready. Run the install command as root on the server.', review([['Node', `<strong>${esc(state.name)}</strong>`], ['Address', `<code>${esc(state.address)}</code>`], ['Ingress', state.role === 'relay' ? 'Relay' : state.ingress === 'traefik' ? 'Existing Traefik' : 'Dedicated OREM'], ['Release', '<code>9bc64be95240</code>']]) + `<div class="modal-command"><div><span>Install command</span><span>Shown after registration</span></div><pre><span class="comment"># A private install command appears here.
# This mockup does not generate credentials.</span>
<span class="command">orem-node install</span> &lt; registration.json</pre></div>` + callout('Waiting for this server', 'Keep this dialog open to see the connection status, or return to Setup later.', '', 'server'), button('Close', 'close') + button(icon('copy') + ' Copy command', 'copy-command', 'bm-primary'), { ...opts, left: '<span class="bm-badge bm-warn bm-dot">Not connected</span>' });
    } else {
      const ready = v === 4, failed = v === 5;
      const checks = [['Registration accepted', 'Identity saved'], ['Policy received', 'Version 7'], ['HTTPS certificate', ready ? 'Valid' : failed ? 'Needs attention' : 'Checking'], ['Public entry', ready ? 'Reachable' : 'Waiting']];
      shell(ready ? 'Netcup exit is connected' : failed ? 'Connection needs attention' : 'Connecting Netcup exit', ready ? 'The server is ready. Add a route to make it available to users.' : 'The agent is checking the connection and applying its first policy.', `<ul class="modal-checks">${checks.map(([name, sub], i) => `<li class="${!ready && i > 1 ? failed && i === 2 ? 'failed' : 'pending' : ''}">${icon(!ready && i > 1 ? failed && i === 2 ? 'alert' : 'refresh' : 'check')}<span>${name}</span><small>${sub}</small></li>`).join('')}</ul>` + (failed ? callout('Certificate could not be issued', 'Check that the hostname points directly to this server and TCP 443 reaches OREM. The registration is saved; reinstalling is not required.', 'bm-danger', 'alert') : ready ? callout('', 'Registration, keys and policy are stored on the node.', 'bm-ok', 'check') : callout('', 'You can close this dialog. The server continues connecting in the background.')), button('Close', 'close') + button(ready ? 'Add route' : failed ? 'Check again' : 'Checking…', ready ? 'node-route' : 'node-check', 'bm-primary', !ready && !failed), opts);
    }
  }
  function route() {
    const v = state.variant;
    if (v === 3) {
      shell('Rename route', 'The connection path and existing subscription URLs stay the same.', field('Route name', 'route-name', state.routeName), button('Cancel', 'close') + button('Save name', 'saved', 'bm-primary'), { small: true });
      return;
    }
    if (v === 2) {
      shell('Review route', 'Check the connection path before publishing it.', path(state.chain) + review([['Route name', esc(state.routeName)], ['Subscription name', `<code>Naive--${state.chain.length ? 'HCH-' : ''}NETCUP</code>`], ['Available to', 'alice, travel'], ['Checks', 'HTTPS entry and traffic through the selected path']]) + section('Protocols', protocols()) + callout('', 'The route is published after its connection checks pass.'), button('Back', 'route-back') + button('Check and add route', 'saved', 'bm-primary'));
      return;
    }
    const hops = v === 0 ? [] : state.chain;
    shell('Add route', 'Choose an exit. Add relays only when the connection needs them.', `<div class="modal-fields">${field('Route name', 'route-name', v === 4 ? '' : state.routeName, '', v === 4 ? 'Enter a route name.' : '')}${select('Exit node', 'route-exit', [['netcup', 'Netcup exit · site.example.com'], ['finland', 'Finland exit · proxy.example.com'], ['germany', 'Germany exit · archive.example.com']], 'netcup')}</div>` + `<section class="modal-section" style="margin-top:20px"><div class="modal-split-heading"><h3>Relays</h3>${button(icon('plus') + ' Add relay', 'add-hop', 'bm-sm bm-ghost')}</div>${hops.length ? `<div class="modal-fields">${hops.map((hop, i) => `<div class="modal-field"><label for="hop-${i}">Relay ${i + 1}</label><div class="modal-split-heading"><select class="bm-select" id="hop-${i}" data-hop="${i}">${['Humancheck', 'Back2bed', 'Absalyamov'].map(name => `<option ${name === hop ? 'selected' : ''}>${name}</option>`).join('')}</select><button class="bm-icon-btn" aria-label="Remove relay ${i + 1}" data-remove-hop="${i}">${icon('x')}</button></div></div>`).join('')}</div>` : '<p class="modal-muted">Direct connection. No relays in this path.</p>'}</section>` + `<div style="margin-top:16px">${path(hops)}</div><details class="modal-details"><summary>Protocols</summary><div>${protocols()}<p class="modal-muted" style="margin-top:8px">Uses the global protocol settings.</p></div></details>`, button('Cancel', 'close') + button('Review route', 'route-review', 'bm-primary'));
  }
  function reconnect() {
    const v = state.variant;
    if (v === 0) {
      shell('Reconnect Humancheck', 'Choose the exit for routes that use this relay.', section('Current destination', review([['Exit', 'Finland exit'], ['Affected routes', 'HCH to Finland, HCH through B2B']])) + section('New destination', select('Exit node', 'reconnect-exit', [['netcup', 'Netcup exit'], ['germany', 'Germany exit']], 'netcup')) + `<details class="modal-details"><summary>Advanced network settings</summary><div>${field('Transit TCP port', 'transit-port', '24443', 'Used only by intermediate relay hosts.', '', 'number')}</div></details>`, button('Cancel', 'close') + button('Review change', 'reconnect-review', 'bm-primary'));
    } else {
      shell(v === 3 ? 'The current route is still active' : v === 2 ? 'Checking the new destination' : 'Review reconnection', 'Humancheck → Netcup exit', path(['Humancheck']) + review([['Current exit', 'Finland exit'], ['New exit', 'Netcup exit'], ['Affected routes', '2 routes'], ['Preserved', 'Route IDs, users and subscription URLs']]) + (v === 3 ? callout('Netcup did not pass the traffic check', 'The change was not applied. The existing connection to Finland remains active.', 'bm-danger', 'alert') : callout('', 'The existing destination remains active until the new path passes its traffic checks.', '', 'lock')), button(v === 2 ? 'Close' : 'Back', v === 2 ? 'close' : 'reconnect-back') + button(v === 2 ? 'Checking…' : v === 3 ? 'Try again' : 'Check and reconnect', 'reconnect-start', 'bm-primary', v === 2));
    }
  }
  function updates() {
    const v = state.variant;
    if (v === 0) {
      shell('Update nodes', 'Choose a published release and the servers to update.', select('Release', 'update-release', [['9bc64be95240', '9bc64be95240 — 25 Dec, 16:36'], ['75e10c565339', '75e10c565339 — 24 Dec, 18:20']], state.release, 'The image digest is resolved from the registry.') + `<details class="modal-details"><summary>Release details</summary><div>${review([['Repository', '<code>ghcr.io/keshon/orem-node</code>'], ['Image digest', '<code>sha256:b067dc01555a…cd90eb7</code>'], ['Published', '25 Dec 2026, 16:36 UTC']])}</div></details><div class="modal-split-heading modal-list-heading"><span>Nodes</span><span>Updated one at a time</span></div><div class="modal-choice-group">${nodes.map(([id, name, version]) => choice(name, '', `<input type="checkbox" name="update-node" value="${id}" ${state.selectedNodes.includes(id) ? 'checked' : ''}>`, `<code>${version}</code>`)).join('')}</div>` + callout('', 'Registration, keys and routes are preserved. A failed activation restores the previous release.', '', 'lock'), button('Cancel', 'close') + button(`Update ${state.selectedNodes.length} nodes`, 'updates-start', 'bm-primary', !state.selectedNodes.length));
    } else {
      const done = v === 2, fail = v === 3;
      const selected = nodes.filter(([id]) => state.selectedNodes.includes(id));
      const complete = done ? selected.length : Math.max(0, selected.length - 1);
      const rows = selected.map(([id, name], i) => {
        const status = done || i < complete ? 'Updated' : fail ? 'Rolled back' : 'Updating';
        return `<div class="modal-update-row ${status === 'Updating' ? 'pending' : status === 'Rolled back' ? 'failed' : ''}">${icon(status === 'Updating' ? 'refresh' : status === 'Rolled back' ? 'alert' : 'check')}<div><strong>${name}</strong><small>${status}${status === 'Rolled back' ? ' · Previous release restored' : ''}</small></div><code>${status === 'Updated' ? state.release : '75e10c565339'}</code></div>`;
      }).join('');
      shell(done ? 'All selected nodes are up to date' : fail ? 'Update stopped safely' : 'Updating nodes', `${complete} of ${selected.length} updated${done ? '' : ' · Release ' + state.release}`, `<progress class="modal-progress" value="${complete}" max="${Math.max(1, selected.length)}" aria-label="Nodes updated"></progress>${rows}` + (fail ? callout('The new release did not become ready', 'The affected node is running its previous release. Registration and routes are unchanged.', 'bm-danger', 'alert') : callout('', done ? 'Each node acknowledged the new version and applied its policy.' : 'Updates run on the server. Closing this dialog or the browser does not interrupt them.', done ? 'bm-ok' : '', done ? 'check' : 'info')) + `<details class="modal-details"><summary>Update details</summary><div>${review([['Release', `<code>${state.release}</code>`], ['Started', '25 Dec, 16:40 UTC'], ['State', done ? 'Completed' : fail ? 'Stopped after rollback' : 'In progress']])}</div></details>`, button('Close', 'close') + (fail ? button('Review retry', 'updates-reset', 'bm-primary') : done ? button('Done', 'close', 'bm-primary') : ''), { left: !done && !fail ? '<span class="bm-badge bm-info bm-dot">Background task</span>' : '' });
    }
  }
  function access() {
    const all = state.variant === 0;
    shell('Allowed routes for alice', 'Applies to new connections and the next subscription refresh.', choice('All routes', 'Includes routes added in the future.', `<input type="checkbox" id="all-routes" ${all ? 'checked' : ''}>`) + `<div class="modal-list-heading">${all ? 'Individual selection is disabled while all routes are allowed.' : 'Selected routes'}</div><div class="modal-choice-group">${routeNames.map((name, i) => choice(name, '', `<input type="checkbox" name="allowed-route" ${i < 3 && !all ? 'checked' : ''} ${all ? 'disabled' : ''}>`)).join('')}</div>`, button('Cancel', 'close') + button('Save routes', 'saved', 'bm-primary'));
  }
  function edit() {
    shell('Edit node', 'Names and codes appear in the graph and subscription labels.', `<div class="modal-fields">${field('Display name', 'display-name', 'Netcup exit')}<div class="modal-pair">${field('Route code', 'display-code', state.variant ? 'NETCUP EXIT' : 'NETCUP', '2–12 letters or digits.', state.variant ? 'Use letters and digits only.' : '')}${field('Node ID', 'registration-id', 'netcup-exit', 'Fixed at registration. Used by the agent and its service.')}</div></div>`, button('Cancel', 'close') + button('Save changes', 'saved', 'bm-primary'), { small: true });
    $('#registration-id').readOnly = true;
  }
  let profileRoot, profileDropdown;
  let selectedProfile = 'Naive / HCH to Netcup';
  const profileGroups = ['Direct to Netcup', 'HCH to Netcup', 'HCH through B2B'].map(label => ({
    label, options: ['Naive', 'VLESS REALITY', 'Trojan', 'Hysteria 2'].map(protocol => ({
      value: protocol + ' / ' + label, label: protocol, display: protocol + ' · ' + label,
    })),
  }));
  function share() {
    const profile = state.variant === 1;
    shell('Share connection', 'alice · Scan with a compatible client to import.', `<div class="modal-share-mode"><div class="bm-seg" aria-label="Link type"><button data-share-mode="0" aria-pressed="${!profile}">Subscription</button><button data-share-mode="1" aria-pressed="${profile}">Profile</button></div></div><div class="modal-qr"><canvas id="modal-qr" role="img" aria-label="QR code for a sample example.com link"></canvas></div>${profile ? '<div id="mock-profile-host"></div>' : ''}<div class="modal-codebox"><code>${profile ? 'naive+https://••••••@site.example.com:443' : 'https://proxy.example.com/subscriptions/••••••'}</code>${button(icon('copy') + ' Copy', 'copy-link', 'bm-sm')}</div>${state.variant === 2 ? '<div class="modal-field" style="margin-top:10px"><label for="manual-link">Copy this sample link</label><textarea class="bm-input" rows="2" id="manual-link" readonly>https://proxy.example.com/subscriptions/demo-only</textarea><span class="bm-hint">Automatic copying is unavailable in this example.</span></div>' : ''}` + callout('Private link', 'Share this QR code and link privately.', '', 'lock'), button(icon('download') + ' Download PNG', 'download') + button('Done', 'close', 'bm-primary'), { small: true });
    if (profile) {
      if (!profileRoot) {
        profileRoot = document.createElement('div'); profileRoot.className = 'grouped-dropdown';
        profileRoot.innerHTML = '<button type="button" class="bm-btn grouped-dropdown-trigger" aria-haspopup="listbox" aria-controls="mock-profile-options" aria-expanded="false"><span class="grouped-dropdown-value"></span><svg class="i dropdown-chevron" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg></button><div class="grouped-dropdown-popover" hidden><div class="grouped-dropdown-options bm-scroll" role="listbox" id="mock-profile-options" tabindex="-1" aria-label="Connection profile"></div></div>';
        profileDropdown = createGroupedDropdown(profileRoot, value => { selectedProfile = value; render(); });
        const fitProfileMenu = () => {
          if (profileRoot.querySelector('.grouped-dropdown-popover').hidden) return;
          const trigger = profileRoot.querySelector('.grouped-dropdown-trigger').getBoundingClientRect();
          const body = $('#modal-body').getBoundingClientRect();
          const space = profileRoot.hasAttribute('data-open-up') ? trigger.top - body.top : body.bottom - trigger.bottom;
          profileRoot.querySelector('[role="listbox"]').style.maxHeight = Math.max(50, Math.min(300, space - 18)) + 'px';
        };
        profileRoot.addEventListener('click', fitProfileMenu);
        profileRoot.addEventListener('keydown', fitProfileMenu);
      }
      $('#mock-profile-host').append(profileRoot);
      profileDropdown.setGroups(profileGroups, selectedProfile);
    }
    const qr = qrcode(0, 'M');
    qr.addData(profile ? 'https://example.com/orem-demo/profile?name=' + encodeURIComponent(selectedProfile) : 'https://example.com/orem-demo/subscription');
    qr.make();
    const canvas = $('#modal-qr'), ctx = canvas.getContext('2d');
    const count = qr.getModuleCount(), cell = 6;
    canvas.width = canvas.height = (count + 8) * cell;
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, canvas.width, canvas.height); ctx.fillStyle = '#000';
    for (let y = 0; y < count; y++) for (let x = 0; x < count; x++) if (qr.isDark(y, x)) ctx.fillRect((x + 4) * cell, (y + 4) * cell, cell, cell);
  }
  function confirm() {
    const v = state.variant;
    const content = [
      ['Add user', 'Creates credentials and share links for this user.', field('Username', 'new-user', 'alice', 'Lowercase letters, digits, underscores or hyphens.'), 'Add user', false],
      ['Remove this route?', 'HCH to Netcup', review([['Affected users', 'alice, travel'], ['Result', 'The route disappears from future subscription refreshes.']]) + callout('', 'The servers remain registered. Other routes are unchanged.'), 'Remove route', true],
      ['Replace password for alice?', 'Existing profiles will no longer open new tunnels.', callout('', 'Refresh the existing subscription or share the new profiles after replacing the password.', '', 'key'), 'Replace password', true],
      ['Revoke subscription URL?', 'The subscription URL for alice will stop working.', callout('', 'Profiles already downloaded keep their current proxy credentials.', '', 'unlink'), 'Revoke URL', true],
      ['Verify master ingress?', 'Check the native master before switching its public ingress.', review([['Preserved', 'Route IDs, users and subscription URLs'], ['Check', 'Website, proxy entry and existing relay paths']]), 'Verify ingress', false],
      ['Rename user', 'Existing links keep working. New exports use the new name.', field('New username', 'rename-user', 'alice'), 'Save name', false],
      ['Revoke alice?', 'This account and its subscription links will be removed.', callout('', 'Existing connections may reconnect. Other accounts are unchanged.', '', 'userRemove'), 'Revoke user', true],
      ['Replace subscription URL?', 'The old subscription URL will stop working.', callout('', 'Downloaded profiles keep their credentials. Share the new URL with alice.', '', 'refresh'), 'Replace URL', false],
      ['Change relay upstream', 'Humancheck checks the new destination before using it for new connections.', field('Upstream address', 'new-upstream', 'exit.example.com:17442'), 'Check and publish', false],
    ][v];
    shell(content[0], content[1], content[2], button('Cancel', 'close') + button(content[3], 'saved', content[4] ? 'bm-danger' : 'bm-primary'), { small: true });
  }
  const renderers = { node, route, reconnect, updates, access, edit, share, confirm };
  function render() {
    const study = studies[state.page];
    $('#study-title').textContent = study.title;
    $('#study-description').textContent = study.description;
    $('#study-nav').innerHTML = '<h2>OREM dialogs</h2>' + Object.entries(studies).map(([id, item]) => `<a href="#/${id}" ${state.page === id ? 'aria-current="page"' : ''}>${icon(item.icon)}${item.title}</a>`).join('') + '<p>Shared header, scroll area and footer.<br><br>No requests are sent to OREM or to any server.</p>';
    $('#study-states').innerHTML = study.states.map((label, index) => `<button data-variant="${index}" aria-pressed="${state.variant === index}">${label}</button>`).join('');
    if (state.closed) {
      shell('Preview closed', state.page === 'updates' && state.variant === 1 ? 'The background update would continue after closing this dialog.' : 'Reopen this example to continue reviewing it.', '<div class="modal-empty">' + button('Reopen dialog', 'reopen', 'bm-primary') + '</div>', '', { small: true });
    } else renderers[state.page]();
  }
  function setVariant(index) {
    state.variant = index; state.closed = false; state.notice = ''; render();
  }
  function navigate() {
    const id = location.hash.replace(/^#\/?/, '');
    state.page = Object.hasOwn(studies, id) ? id : 'node';
    setVariant(0);
  }
  document.addEventListener('click', event => {
    const variant = event.target.closest('[data-variant]');
    if (variant) { setVariant(Number(variant.dataset.variant)); return; }
    const width = event.target.closest('[data-width]');
    if (width) {
      document.querySelectorAll('[data-width]').forEach(button => button.setAttribute('aria-pressed', String(button === width)));
      $('#study-stage').toggleAttribute('data-mobile', width.dataset.width === 'mobile');
      return;
    }
    const mode = event.target.closest('[data-share-mode]');
    if (mode) { setVariant(Number(mode.dataset.shareMode)); return; }
    const remove = event.target.closest('[data-remove-hop]');
    if (remove) { state.chain.splice(Number(remove.dataset.removeHop), 1); render(); return; }
    const action = event.target.closest('[data-action]')?.dataset.action;
    if (!action) return;
    if (action === 'close') { state.closed = true; render(); }
    else if (action === 'reopen') { state.closed = false; render(); }
    else if (action === 'node-next') {
      if (state.variant === 0 || state.variant === 6) {
        if (!/^[a-z][a-z0-9-]{0,31}$/.test(state.name)) { setVariant(6); return; }
        setVariant(state.role === 'relay' ? 2 : 1);
      } else setVariant(2);
    } else if (action === 'node-back') setVariant(0);
    else if (action === 'node-check') setVariant(3);
    else if (action === 'node-route') { state.chain = []; location.hash = '/route'; }
    else if (action === 'copy-command') { state.notice = 'Preview only: no private installation command was copied.'; render(); }
    else if (action === 'add-hop') { if (state.chain.length < 4) state.chain.push(state.chain.length ? 'Back2bed' : 'Humancheck'); setVariant(1); }
    else if (action === 'route-review') { state.chain = state.variant === 0 ? [] : state.chain; setVariant(state.routeName.trim() ? 2 : 4); }
    else if (action === 'route-back') setVariant(state.chain.length ? 1 : 0);
    else if (action === 'reconnect-review') setVariant(1);
    else if (action === 'reconnect-back') setVariant(0);
    else if (action === 'reconnect-start') setVariant(2);
    else if (action === 'updates-start') setVariant(1);
    else if (action === 'updates-reset') setVariant(0);
    else if (action === 'copy-link') { state.notice = 'Sample link selected. This preview contains no real credentials.'; render(); }
    else if (action === 'download') {
      const link = document.createElement('a'); link.download = 'orem-sample-qr.png'; link.href = $('#modal-qr').toDataURL(); link.click();
    } else if (action === 'saved') { state.notice = 'Preview saved. No server settings were changed.'; render(); }
  });
  document.addEventListener('input', event => {
    const keys = { 'node-name': 'name', 'node-address': 'address', 'node-host': 'host', 'node-origin': 'origin', 'route-name': 'routeName' };
    if (keys[event.target.id]) state[keys[event.target.id]] = event.target.value;
  });
  document.addEventListener('change', event => {
    const target = event.target;
    if (target.id === 'node-role') { state.role = target.value; render(); }
    else if (target.id === 'node-ingress') { state.ingress = target.value; render(); }
    else if (target.name === 'update-node') { state.selectedNodes = [...document.querySelectorAll('[name="update-node"]:checked')].map(input => input.value); render(); }
    else if (target.id === 'update-release') state.release = target.value;
    else if (target.id === 'all-routes') setVariant(target.checked ? 0 : 1);
    else if (target.hasAttribute('data-hop')) state.chain[Number(target.dataset.hop)] = target.value;
  });
  document.addEventListener('submit', event => event.preventDefault());
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') { state.closed = true; render(); }
  });
  window.addEventListener('hashchange', navigate);
  window.addEventListener('message', event => {
    if (event.origin !== location.origin) return;
    if (event.data?.type === 'bm-route-theme') BM.theme.set(event.data.theme);
  });
  navigate();
})();
