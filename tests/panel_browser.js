(() => {
  const result = document.documentElement.dataset;
  window.addEventListener('error', e => { result.error = e.message; });
  window.addEventListener('unhandledrejection', e => { result.error = String(e.reason); });
  const find = selector => document.querySelector(selector);
  async function waitFor(label, ready) {
    for (let i = 0; i < 80; i++) {
      if (ready()) return;
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    throw new Error(label);
  }

  async function checkProtocolChips() {
    const original = window.fetch;
    const chips = name => [...document.querySelectorAll('#rows tr[data-name="' + name + '"] [data-protocol]')];
    let release, requests = 0;
    window.fetch = (url, options) => {
      if (!url.endsWith('/subscription-protocol')) return original(url, options);
      requests++;
      return new Promise(resolve => { release = () => resolve(original(url, options)); });
    };
    chips('alice')[0].click();
    render();
    chips('alice')[1].click();
    if (requests !== 1 || !chips('alice').every(chip => chip.disabled) || chips('travel')[0].disabled) {
      throw new Error('Expected only the saving row to be locked');
    }
    window.fetch = original;
    release();
    await waitFor('Protocol saved', () => !chips('alice')[0].disabled && chips('alice')[0].getAttribute('aria-pressed') === 'false');
    chips('alice')[1].click();
    await waitFor('Last profile retained', () => !chips('alice')[1].disabled && chips('alice')[1].getAttribute('aria-pressed') === 'true');
    chips('alice')[0].click();
    await waitFor('Naive restored', () => chips('alice')[0].getAttribute('aria-pressed') === 'true');
  }

  async function checkRegistration() {
    const dialog = find('#unified-node-dialog');
    const next = find('#unified-node-next');
    const close = find('#unified-node-close');
    const form = find('#unified-node-form');
    let calls = 0, finish;
    api.registerNode = () => {
      calls++;
      return new Promise((resolve, reject) => { finish = {resolve, reject}; });
    };
    find('#add-node').click();
    await waitFor('Add node', () => dialog.open);
    const role = find('#unified-node-role');
    role.value = 'relay';
    role.dispatchEvent(new Event('change'));
    find('#unified-node-id').value = 'relay-test';
    find('#unified-node-address').value = '192.0.2.99';
    next.click();
    next.click();
    form.requestSubmit();
    close.click();
    dialog.querySelector('[data-dialog-close]').click();
    const cancelled = !dialog.dispatchEvent(new Event('cancel', {cancelable: true}));
    if (calls !== 1 || !dialog.open || !cancelled || !next.disabled || !close.disabled ||
        !find('#unified-node-back').disabled || !find('#unified-node-register').disabled) {
      throw new Error('Pending registration guard, calls=' + calls);
    }
    finish.reject(new Error('Retry registration'));
    await waitFor('Registration unlocked', () => !next.disabled && !close.disabled);
    next.click();
    if (calls !== 2) throw new Error('Registration retry');
    finish.resolve({command: 'sample-command'});
    await waitFor('Install command', () => find('#unified-node-command').textContent === 'sample-command');
    close.click();
    if (dialog.open || find('#add-managed-relay') || find('#managed-relay-fields')) {
      throw new Error('Unexpected standalone registration UI');
    }

    const route = configuredRoutes(setupConfig).find(item => item.hops.length);
    openRelayRegistration(route.hops[0]);
    if (!find('#relay-node-dialog').open || find('#relay-node-id').value !== route.id + '-entry') {
      throw new Error('Existing route registration');
    }
    find('#relay-node-upstream').value = 'exit.example.test:17442';
    api.registerRelay = async (id, routeID, upstream) => {
      if (routeID !== route.id || upstream !== 'exit.example.test:17442') throw new Error('Wrong route');
      return {id, token: 'sample-token', publicKey: 'sample-key', policyURL: 'https://example.test'};
    };
    find('#relay-node-register').click();
    await waitFor('Route settings', () => find('#relay-node-settings').textContent.includes('NODE_POLICY_TOKEN=sample-token'));
    find('#relay-node-close').click();
  }

  window.addEventListener('load', async () => {
    if (location.search.includes('setup')) {
      await waitFor('Setup', () => !find('#topology').hidden && find('#add-node'));
      await checkRegistration();
      find('#manage-upgrades').click();
      await waitFor('Updates', () => find('#upgrade-dialog').open);
      find('#upgrade-dialog').close();
      find('#compose-route').click();
      await waitFor('Route draft', () => find('#topology[data-drafting]'));
    } else {
      await waitFor('Users', () => !find('#workspace').hidden && find('#rows [data-name=alice]'));
      await checkProtocolChips();
      find('#add').click();
      await waitFor('Add user', () => find('#dlg').open);
      find('#dlgCancel').click();
      find('[data-act=share]').click();
      const dialog = find('#share-dialog');
      const qr = find('#share-qr');
      const link = find('#share-link');
      await waitFor('Share loaded', () => dialog.open && shareSession && link.textContent && qr.width);
      window.fetch = async () => new Response('expired', {status: 401});
      try {
        await request('users');
        throw new Error('Expected request to reject');
      } catch (error) {
        if (error.status !== 401) throw error;
      }
      await waitFor('Session cleanup', () => !dialog.open && !shareSession &&
        !link.textContent && !qr.width && find('#workspace').hidden);
    }
    result.pass = 'true';
  });
})();
