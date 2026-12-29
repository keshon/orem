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

document.addEventListener('orem:session-expired', () => showSession(false));
loadPanel();
