'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const path = require('node:path');

const source = ['nodes.js', 'routes.js'].map(file => fs.readFileSync(path.join(__dirname, '../apps/internal/panel/web/scripts', file), 'utf8')).join('\n');
const codeValidation = source.slice(source.indexOf('function validRouteCode('), source.indexOf('const nodeEditName'));
const validRouteCode = vm.runInNewContext(codeValidation + '\nvalidRouteCode');
for (const code of ['F', '🇫🇮', '🇫🇮 FINLAND', '🔥', '👩‍💻', '🏳️‍🌈', 'ГЕРМАНИЯ', 'ger.exit-2', 'GER-2', 'GER.2']) assert.equal(validRouteCode(code), true, code);
for (const code of ['', '<script>', 'AA:BB', 'A/B', 'A|B', '\u202eFIN', 'A\tB', '\x00', '\u0301', '🇫🇮'.repeat(7), ' FIN', 'FIN ', '.', '-']) assert.equal(validRouteCode(code), false, code);
const names = source.slice(source.indexOf('function automaticRouteName('), source.indexOf('const nodeEditDialog'));
const identity = source.slice(source.indexOf('function routeID()'), source.indexOf('let routeFieldWithError'));
const { automaticRouteName, configuredRoutes, routeID } = vm.runInNewContext(
  "const nodeCodeKey = key => key.startsWith('relay:') ? key.slice(0, key.lastIndexOf(':')) : key;\n" + names + identity + '\n({automaticRouteName, configuredRoutes, routeID})',
  { crypto },
);

const config = {
  exit: 'master.example.com', labels: { legacy: 'An obsolete manual name' },
  nodes: [
    { id: 'relay:192.0.2.10:31000', role: 'relay', name: 'Humancheck' },
    { id: 'exit:remote', role: 'exit', name: 'Finland exit' },
  ],
  nodeIDs: { 'relay:192.0.2.10': 'HCH', 'exit:remote': 'FINLAND' },
  routes: [{ id: 'legacy', hops: ['192.0.2.10:31001'], exitId: 'remote', host: 'exit.example.com' }],
};
assert.equal(configuredRoutes(config)[1].label, 'HCH › FINLAND');
assert.equal(configuredRoutes(config)[1].id, 'legacy');
delete config.nodeIDs['relay:192.0.2.10'];
assert.equal(configuredRoutes(config)[1].label, 'Humancheck › FINLAND');
config.nodes[0].name = 'New display name';
assert.equal(configuredRoutes(config)[1].label, 'New display name › FINLAND');
assert.equal(configuredRoutes(config)[1].id, 'legacy');
config.routes.push({ ...config.routes[0], id: 'parallel', hops: ['192.0.2.10:31002'] });
assert.equal(configuredRoutes(config)[1].label, 'New display name:31001 › FINLAND');
assert.equal(configuredRoutes(config)[2].label, 'New display name:31002 › FINLAND');
assert.equal(automaticRouteName(config, { hops: [], exitId: 'remote' }), 'Direct › FINLAND');
const ids = new Set(Array.from({ length: 100 }, () => routeID()));
assert.equal(ids.size, 100);
assert.ok([...ids].every(id => /^route-[a-f0-9]{20}$/.test(id)));
console.log('Automatic route naming tests passed.');

async function checkNodeEditor() {
  const events = new Map();
  const elements = new Map();
  const control = id => {
    if (!elements.has(id)) elements.set(id, {
      value: '', textContent: '', disabled: false, open: false,
      addEventListener: (event, listener) => events.set(id + ':' + event, listener),
      removeAttribute() {}, setAttribute() {}, focus() {}, setSelectionRange() {},
      showModal() { this.open = true; }, close() { this.open = false; },
    });
    return elements.get(id);
  };
  const config = {
    nodes: [{ id: 'exit:netcup-exit', policy: { id: 'netcup-exit' } }],
    nodeIDs: { 'exit:netcup-exit': 'GERMANY2' },
  };
  let submitted;
  const editorSource = source.slice(source.indexOf('const nodeEditDialog'), source.indexOf('function openExitRoute'));
  const editor = vm.runInNewContext(editorSource + '\n({renameNode})', {
    $: control, setupConfig: config, nodeCodeKey: key => key,
    api: { renameNode: async (id, label, code) => { submitted = { id, label, code }; config.nodeIDs[id] = code; } },
    showView: async () => {}, toast: () => {},
  });
  editor.renameNode('exit:netcup-exit', 'Netcup Exit');
  assert.equal(control('#node-edit-name').value, 'Netcup Exit');
  assert.equal(control('#node-edit-code').value, 'GERMANY2');
  assert.equal(control('#node-edit-registration').value, 'netcup-exit');
  control('#node-edit-name').value = 'Netcup revised';
  control('#node-edit-code').value = 'ger.exit-2';
  await events.get('#node-edit-form:submit')({ preventDefault() {} });
  assert.deepEqual(submitted, { id: 'exit:netcup-exit', label: 'Netcup revised', code: 'ger.exit-2' });
  editor.renameNode('exit:netcup-exit', submitted.label);
  assert.equal(control('#node-edit-name').value, 'Netcup revised');
  assert.equal(control('#node-edit-code').value, 'ger.exit-2');
  assert.equal(control('#node-edit-registration').value, 'netcup-exit');
  console.log('Node editor fields and submitted metadata remain independent.');
}
checkNodeEditor().catch(error => { console.error(error); process.exitCode = 1; });
