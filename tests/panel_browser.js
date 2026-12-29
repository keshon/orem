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

  window.addEventListener('load', async () => {
    if (location.search.includes('setup')) {
      await waitFor('Setup', () => !find('#topology').hidden && find('#add-node'));
      for (const [trigger, dialog] of [['#add-node', '#unified-node-dialog'], ['#manage-upgrades', '#upgrade-dialog']]) {
        find(trigger).click();
        await waitFor(dialog, () => find(dialog).open);
        find(dialog).close();
      }
      find('#compose-route').click();
      await waitFor('Route draft', () => find('#topology[data-drafting]'));
    } else {
      await waitFor('Users', () => !find('#workspace').hidden && find('#rows [data-name=alice]'));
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
