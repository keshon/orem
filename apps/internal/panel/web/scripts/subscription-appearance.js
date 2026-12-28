'use strict';

const subscriptionAppearance = {
  defaults: { title: 'OREM', format: '{protocol}--{path}', separator: '-' },
  validate(settings) {
    const errors = {};
    const plain = (value, limit) => value.trim() && [...value].length <= limit && !/\p{Cc}/u.test(value);
    if (!plain(settings.title, 64)) errors.title = 'Use 1–64 characters without control characters.';
    const rest = settings.format.replace(/\{protocol\}|\{path\}/g, '');
    if (!plain(settings.format, 128) || /[{}]/.test(rest)) errors.format = 'Use 1–128 characters and only {protocol} and {path}.';
    if ([...settings.separator].length > 16 || /\p{Cc}/u.test(settings.separator)) errors.separator = 'Use up to 16 characters without control characters.';
    return errors;
  },
  name(settings, example) {
    const path = example.nodes.join(settings.separator);
    return settings.format.replace(/\{(protocol|path)\}/g, (_, key) => key === 'path' ? path : example.protocol);
  }
};
if (typeof module !== 'undefined') module.exports = subscriptionAppearance;

if (typeof document !== 'undefined') (() => {
  const dialog = document.querySelector('#appearance-dialog');
  const form = document.querySelector('#appearance-form');
  const title = document.querySelector('#appearance-name');
  const format = document.querySelector('#appearance-format');
  const separator = document.querySelector('#appearance-separator');
  const save = document.querySelector('#appearance-save');
  const failure = document.querySelector('#appearance-error');
  let examples = [];
  let saved;
  let loading = false;
  let busy = false;
  let opening = 0;
  let serverErrors = {};
  const settings = () => ({ title: title.value, format: format.value, separator: separator.value });
  function render() {
    const draft = settings();
    const errors = { ...serverErrors, ...subscriptionAppearance.validate(draft) };
    for (const [key, input] of [['title', title], ['format', format], ['separator', separator]]) {
      input.setAttribute('aria-invalid', String(Boolean(errors[key])));
      const error = document.querySelector('#appearance-' + key + '-error');
      error.textContent = errors[key] || '';
      error.hidden = !errors[key];
      input.disabled = busy || loading;
    }
    document.querySelector('#appearance-reset').disabled = busy || loading;
    const dirty = saved && (draft.title !== saved.title || draft.format !== saved.format || draft.separator !== saved.separator);
    save.disabled = busy || loading || !dirty || Object.keys(errors).length > 0;
    save.textContent = busy ? 'Saving…' : 'Save changes';
    document.querySelector('#appearance-preview-title').textContent = draft.title;
    const names = errors.format || errors.separator ? [] : examples.map(example => subscriptionAppearance.name(draft, example));
    const firstByPath = new Map();
    const firstByProtocol = new Map();
    examples.forEach((example, i) => {
      const path = JSON.stringify(example.nodes);
      if (!firstByPath.has(path)) firstByPath.set(path, i);
      if (!firstByProtocol.has(example.protocol)) firstByProtocol.set(example.protocol, i);
    });
    const longest = examples.reduce((index, example, i) => example.nodes.length > examples[index].nodes.length ? i : index, 0);
    const pathPreview = document.querySelector('#appearance-path-preview');
    pathPreview.hidden = !examples.length || Boolean(errors.separator);
    pathPreview.textContent = examples.length ? 'Path preview: ' + examples[longest].nodes.join(draft.separator) : '';
    const selected = [...new Set([...Array.from(firstByPath.values()).slice(0, 2), longest, ...firstByProtocol.values()])].slice(0, 6);
    document.querySelector('#appearance-examples').replaceChildren(...selected.filter(i => i < names.length).map(i => {
      const row = document.createElement('li');
      row.textContent = names[i];
      return row;
    }));
    document.querySelector('#appearance-duplicates').hidden = new Set(names).size === names.length;
    document.querySelector('#appearance-empty').hidden = loading || examples.length > 0;
  }
  document.querySelector('#subscription-appearance').addEventListener('click', async () => {
    closeSetupMenus();
    const attempt = ++opening;
    loading = true;
    saved = null;
    examples = [];
    serverErrors = {};
    title.value = subscriptionAppearance.defaults.title;
    format.value = subscriptionAppearance.defaults.format;
    separator.value = subscriptionAppearance.defaults.separator;
    failure.hidden = true;
    dialog.showModal();
    render();
    try {
      const result = await request('setup/subscription-appearance');
      if (attempt !== opening || !dialog.open) return;
      saved = result.settings;
      examples = result.examples || [];
      title.value = saved.title;
      format.value = saved.format;
      separator.value = saved.separator;
    } catch (error) {
      if (attempt !== opening || !dialog.open) return;
      failure.textContent = error.message;
      failure.hidden = false;
    } finally {
      if (attempt === opening) { loading = false; render(); }
    }
  });
  form.addEventListener('input', () => { serverErrors = {}; failure.hidden = true; render(); });
  document.querySelector('#appearance-reset').addEventListener('click', () => {
    title.value = subscriptionAppearance.defaults.title;
    format.value = subscriptionAppearance.defaults.format;
    separator.value = subscriptionAppearance.defaults.separator;
    failure.hidden = true;
    serverErrors = {};
    render();
  });
  document.querySelector('#appearance-cancel').addEventListener('click', () => dialog.close());
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (save.disabled) return;
    const draft = settings();
    busy = true;
    document.querySelector('#subscription-appearance').disabled = true;
    render();
    try {
      await request('setup/subscription-appearance', draft);
      dialog.close();
      toast('Subscription appearance saved');
    } catch (error) {
      if (['title', 'format', 'separator'].includes(error.field)) {
        serverErrors[error.field] = error.message;
      } else {
        failure.textContent = error.message;
        failure.hidden = false;
      }
    } finally {
      busy = false;
      document.querySelector('#subscription-appearance').disabled = false;
      render();
    }
  });
})();
