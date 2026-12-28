'use strict';

const subscriptionAppearance = {
  defaults: { title: 'OREM', format: '{protocol}--{path}', separator: '-', reverse: false },
  validate(settings) {
    const errors = {};
    const plain = (value, limit) => value.trim() && [...value].length <= limit && !/\p{Cc}/u.test(value);
    if (!plain(settings.title, 64)) errors.title = 'Use 1–64 characters without control characters.';
    const rest = settings.format.replace(/\{protocol\}|\{path\}/g, '');
    if (!plain(settings.format, 128) || /[{}]/.test(rest)) errors.format = 'Use 1–128 characters and only {protocol} and {path}.';
    if ([...settings.separator].length > 16 || /\p{Cc}/u.test(settings.separator)) errors.separator = 'Use up to 16 characters without control characters.';
    return errors;
  },
  path(settings, example) {
    const nodes = settings.reverse ? [...example.nodes].reverse() : example.nodes;
    return nodes.join(settings.separator);
  },
  name(settings, example) {
    const path = this.path(settings, example);
    return settings.format.replace(/\{(protocol|path)\}/g, (_, key) => key === 'path' ? path : example.protocol);
  },
  previewExamples(examples) {
    const direct = examples.find(example => example.nodes.length === 1);
    const one = examples.find(example => example.nodes.length === 2 && example.protocol !== 'Naive') || examples.find(example => example.nodes.length === 2);
    const longest = examples.reduce((chain, example) => example.nodes.length > (chain?.nodes.length ?? 2) ? example : chain, undefined);
    const chain = longest && (examples.find(example => example.nodes.length === longest.nodes.length && example.protocol !== 'Naive') || longest);
    return [['Direct', direct], ['One relay', one], ['Chain', chain]].filter(([, example]) => example).map(([label, example]) => ({ label, example }));
  }
};
if (typeof module !== 'undefined') module.exports = subscriptionAppearance;

if (typeof document !== 'undefined') (() => {
  const dialog = document.querySelector('#appearance-dialog');
  const form = document.querySelector('#appearance-form');
  const title = document.querySelector('#appearance-name');
  const format = document.querySelector('#appearance-format');
  const separator = document.querySelector('#appearance-separator');
  const order = document.querySelector('#appearance-order');
  const save = document.querySelector('#appearance-save');
  const failure = document.querySelector('#appearance-error');
  let examples = [];
  let saved;
  let loading = false;
  let busy = false;
  let opening = 0;
  let serverErrors = {};
  const settings = () => ({ title: title.value, format: format.value, separator: separator.value, reverse: order.value === 'reverse' });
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
    order.disabled = busy || loading;
    const dirty = saved && (draft.title !== saved.title || draft.format !== saved.format || draft.separator !== saved.separator || draft.reverse !== Boolean(saved.reverse));
    save.disabled = busy || loading || !dirty || Object.keys(errors).length > 0;
    save.textContent = busy ? 'Saving…' : 'Save changes';
    document.querySelector('#appearance-preview-title').textContent = draft.title;
    const names = errors.format || errors.separator ? [] : examples.map(example => subscriptionAppearance.name(draft, example));
    const longest = examples.reduce((index, example, i) => example.nodes.length > examples[index].nodes.length ? i : index, 0);
    const pathPreview = document.querySelector('#appearance-path-preview');
    pathPreview.hidden = !examples.length || Boolean(errors.separator);
    pathPreview.textContent = examples.length ? subscriptionAppearance.path(draft, examples[longest]) : '';
    const selected = errors.format || errors.separator ? [] : subscriptionAppearance.previewExamples(examples);
    document.querySelector('#appearance-examples').replaceChildren(...selected.map(({ label, example }) => {
      const row = document.createElement('li');
      const caption = document.createElement('span');
      caption.className = 'appearance-example-label';
      caption.textContent = label;
      const name = document.createElement('span');
      name.textContent = subscriptionAppearance.name(draft, example);
      row.append(caption, name);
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
    order.value = 'forward';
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
      order.value = saved.reverse ? 'reverse' : 'forward';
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
    order.value = 'forward';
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
