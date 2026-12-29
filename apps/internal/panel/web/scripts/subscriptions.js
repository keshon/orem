const shareDialog = $('#share-dialog');
const shareProtocols = { 'naive+https': 'NaiveProxy', hysteria2: 'Hysteria 2' };

const shareProfileDropdown = createGroupedDropdown($('#share-selectors'), value => {
  if (!shareSession) return;
  shareSession.profileIndex = Number(value);
  renderShare(shareSession);
});
$('#share-close').innerHTML = icon('close');
$('#share-lock').innerHTML = icon('lock');
$('#share-copy').innerHTML = icon('copy') + 'Copy';
$('#share-download').innerHTML = icon('download') + 'Download PNG';

function clearShare() {
  shareSession = null;
  $('#share-link').textContent = '';
  $('#share-manual').value = '';
  $('#share-manual').hidden = true;
  shareProfileDropdown.setGroups([], '');
  $('#share-qr').width = $('#share-qr').height = 0;
  $('#share-content').hidden = true;
}

function activeShare(session) {
  return Boolean(session && shareSession === session && shareDialog.open && signedIn && !streamerMode);
}

function maskedShareLink(link, subscription) {
  try {
    const url = new URL(link);
    if (subscription) return `${url.host}/subscriptions/…`;
    return `${url.protocol}//••••••@${url.host}${url.search ? '?…' : ''}`;
  } catch {
    return 'Private connection link';
  }
}

function drawShareQR(canvas, link) {
  const qr = qrcode(0, 'M');
  qrcode.stringToBytes = qrcode.stringToBytesFuncs['UTF-8'];
  qr.addData(link);
  qr.make();
  const modules = qr.getModuleCount();
  const quiet = 4, cell = 8;
  const size = (modules + quiet * 2) * cell;
  canvas.width = canvas.height = size;
  const context = canvas.getContext('2d');
  context.fillStyle = '#fff';
  context.fillRect(0, 0, size, size);
  context.fillStyle = '#000';
  for (let row = 0; row < modules; row++) {
    for (let column = 0; column < modules; column++) {
      if (qr.isDark(row, column)) context.fillRect((column + quiet) * cell, (row + quiet) * cell, cell, cell);
    }
  }
}

function renderShare(session) {
  const subscription = session.mode === 'subscription';
  for (const button of shareDialog.querySelectorAll('[data-share-mode]')) {
    button.setAttribute('aria-pressed', String(button.dataset.shareMode === session.mode));
  }
  const routes = new Map();
  for (const [index, profile] of session.profiles.entries()) {
    if (!routes.has(profile.route)) {
      routes.set(profile.route, { label: profile.label, options: [] });
    }
    routes.get(profile.route).options.push({
      value: index, label: shareProtocols[profile.protocol],
      display: `${shareProtocols[profile.protocol]} · ${profile.label}`,
    });
  }
  if (!session.profiles[session.profileIndex]) session.profileIndex = 0;
  shareProfileDropdown.setGroups([...routes.values()], session.profileIndex);
  $('#share-selectors').hidden = subscription || !session.profiles.length;

  const profile = session.profiles[session.profileIndex];
  const summary = $('#share-summary');
  summary.textContent = `${session.profiles.length} ${session.profiles.length === 1 ? 'profile' : 'profiles'} · ${routes.size} ${routes.size === 1 ? 'route' : 'routes'}`;
  summary.hidden = true;
  const link = session.profiles.length ? (subscription ? session.subscription : profile?.link) : '';
  session.link = link || '';
  $('#share-content').hidden = !link;
  $('#share-link').textContent = link ? maskedShareLink(link, subscription) : '';
  $('#share-manual').value = '';
  $('#share-manual').hidden = true;
  $('#share-copy').innerHTML = icon('copy') + 'Copy';
  $('#share-warning-title').textContent = subscription ? 'Contains a private access token' : 'Contains proxy credentials';
  const create = $('#share-create');
  create.hidden = !subscription || Boolean(link) || !session.profiles.length || session.loading;
  create.disabled = session.creating;
  create.textContent = session.creating ? 'Creating…' : 'Create subscription';
  const canvas = $('#share-qr');
  canvas.width = canvas.height = 0;
  const download = $('#share-download');
  download.disabled = true;
  canvas.parentElement.hidden = false;
  let status = session.error || (session.loading ? 'Reading available links…' : !session.profiles.length ? 'No profiles available.' :
    subscription && !link ? 'No active subscription. Create one to share all available profiles.' : '');
  if (link) {
    try {
      drawShareQR(canvas, link);
      download.disabled = false;
    } catch {
      canvas.parentElement.hidden = true;
      status = 'This link is too long for a QR code. You can still copy it.';
    }
  }
  $('#share-status').textContent = status;
  $('#share-status').hidden = !status;
}

async function openShare(user) {
  if (!signedIn || streamerMode || !user.enabled) return;
  clearShare();
  const session = { user, mode: 'subscription', profiles: [], subscription: '', loading: true, creating: false };
  shareSession = session;
  $('#share-avatar').textContent = user.name[0];
  $('#share-title').textContent = 'Share connection';
  $('#share-context').textContent = user.name + ' · Scan with a compatible client to import';
  renderShare(session);
  shareDialog.showModal();
  try {
    const [config, profiles, subscription] = await Promise.all([
      api.setup(), api.transportProfiles(user.name), api.subscription(user.name, 'view'),
    ]);
    if (!activeShare(session)) return;
    const routes = new Map(configuredRoutes(config).map(route => [route.id, route]));
    session.profiles = profiles.flatMap(profile => {
      const route = routes.get(profile.route);
      if (!route || !shareProtocols[profile.protocol]) return [];
      return [{ ...profile, label: route.profileLabel ?? route.label }];
    });
    session.subscription = subscription.link;
  } catch {
    if (activeShare(session)) session.error = 'Could not load sharing links.';
  } finally {
    if (activeShare(session)) {
      session.loading = false;
      renderShare(session);
    }
  }
}

shareDialog.addEventListener('click', event => {
  const button = event.target.closest('[data-share-mode]');
  if (button && shareSession) {
    shareSession.mode = button.dataset.shareMode;
    renderShare(shareSession);
  }
});
$('#share-create').addEventListener('click', async () => {
  const session = shareSession;
  if (!activeShare(session) || session.creating || session.subscription || !session.profiles.length) return;
  session.creating = true;
  session.error = '';
  renderShare(session);
  try {
    const result = await api.subscription(session.user.name, 'copy');
    if (activeShare(session)) session.subscription = result.link;
  } catch {
    if (activeShare(session)) session.error = 'Could not create the subscription.';
  } finally {
    if (activeShare(session)) {
      session.creating = false;
      renderShare(session);
    }
  }
});
$('#share-copy').addEventListener('click', async () => {
  const session = shareSession;
  const link = session?.link;
  if (!link || !activeShare(session)) return;
  try {
    await navigator.clipboard.writeText(link);
    if (activeShare(session) && session.link === link) $('#share-copy').innerHTML = icon('copy') + 'Copied';
  } catch {
    if (!activeShare(session) || session.link !== link) return;
    const field = $('#share-manual');
    field.hidden = false;
    field.value = link;
    field.focus();
    field.select();
  }
});
$('#share-download').addEventListener('click', () => {
  const session = shareSession;
  const link = session?.link;
  if (!link || !activeShare(session)) return;
  const profile = session.profiles[session.profileIndex];
  const label = session.mode === 'subscription' ? 'subscription' : `${profile.route}-${profile.protocol}`;
  $('#share-qr').toBlob(blob => {
    if (!blob || !activeShare(session) || session.link !== link) return;
    const download = document.createElement('a');
    download.href = URL.createObjectURL(blob);
    download.download = `${session.user.name}-${label.replace(/[^a-z0-9_-]/gi, '-')}.png`;
    download.click();
    setTimeout(() => URL.revokeObjectURL(download.href), 1000);
  }, 'image/png');
});
for (const id of ['#share-done', '#share-close']) $(id).addEventListener('click', () => shareDialog.close());
shareDialog.addEventListener('close', () => { if (!shareDialog.open) clearShare(); });

async function copyPrivateLink(pending, message) {
  try {
    if (!navigator.clipboard || !window.ClipboardItem) throw new Error();
    const text = pending.then(({ link }) => {
      if (!signedIn) throw new Error('Panel session ended.');
      return new Blob([link], { type: 'text/plain' });
    });
    text.catch(() => {});
    await navigator.clipboard.write([new ClipboardItem({ 'text/plain': text })]);
    toast(message);
  } catch {
    try {
      const { link } = await pending;
      if (!signedIn) return;
      $('#link-value').value = link;
      $('#link-dialog').showModal();
      $('#link-value').select();
    } catch (error) {
      toast(error.message);
    }
  }
}

async function rotateSubscription(u) {
  const yes = await ask({ title: 'Replace subscription URL?', desc: 'The old subscription URL will stop working. Downloaded profiles keep their credentials.', ok: 'Replace' });
  if (yes) await copyPrivateLink(api.subscription(u.name, 'rotate'), 'Copied replacement subscription URL');
}

async function revokeSubscription(u) {
  const yes = await ask({ title: 'Revoke subscription URL?', desc: 'The URL will stop working. Downloaded profiles keep their credentials.', ok: 'Revoke', danger: true });
  if (yes) run(() => api.subscription(u.name, 'revoke'), 'Subscription URL revoked');
}
