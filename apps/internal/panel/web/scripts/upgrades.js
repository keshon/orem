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
