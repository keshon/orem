const assert = require('node:assert/strict');
const appearance = require('../apps/internal/panel/web/scripts/subscription-appearance.js');
const settings = (format = appearance.defaults.format, separator = '-') => ({ ...appearance.defaults, format, separator });
const example = { protocol: 'Hysteria2', nodes: ['HCH', 'ABS', 'GER'] };
assert.equal(appearance.name(settings(), example), 'Hysteria2--HCH-ABS-GER');
assert.equal(appearance.name(settings('{protocol} · {path}', ' → '), example), 'Hysteria2 · HCH → ABS → GER');
assert.equal(appearance.name(settings('{path}', ''), example), 'HCHABSGER');
assert.equal(appearance.name(settings('{path}', ' '), example), 'HCH ABS GER');
assert.equal(appearance.name(settings('{path}', ' → '), { ...example, nodes: ['GER'] }), 'GER');
assert.equal(appearance.name(settings('{path}', ' → '), { ...example, nodes: ['US-EAST', 'GER'] }), 'US-EAST → GER');
assert.equal(appearance.name(settings('{path}'), { ...example, nodes: ['{protocol}', 'GER'] }), '{protocol}-GER');
assert.equal(appearance.name(settings('<b>{protocol}</b>'), example), '<b>Hysteria2</b>');
assert.deepEqual(appearance.validate({ ...settings(), title: 'Мои маршруты' }), {});
assert.deepEqual(appearance.validate(settings('Same name', '')), {});
for (const format of ['', '{unknown}', '{exit}', '{path', '{path}}', 'x\ny', 'x'.repeat(129)]) assert.ok(appearance.validate(settings(format)).format, format);
for (const title of ['', 'bad\r\nheader', 'я'.repeat(65)]) assert.ok(appearance.validate({ ...settings(), title }).title, title);
for (const separator of ['\n', '\t', 'x'.repeat(17)]) assert.ok(appearance.validate(settings('{path}', separator)).separator, separator);
const reversed = { ...settings('{path} [{protocol}]', ' → '), reverse: true };
assert.equal(appearance.name(reversed, example), 'GER → ABS → HCH [Hysteria2]');
assert.equal(appearance.name(reversed, { ...example, nodes: ['🇫🇮 FINLAND'] }), '🇫🇮 FINLAND [Hysteria2]');
assert.deepEqual(example.nodes, ['HCH', 'ABS', 'GER']);
const direct = { protocol: 'Naive', nodes: ['🇫🇮 FINLAND'] };
const one = { protocol: 'Hysteria2', nodes: ['HCH', '🇫🇮 FINLAND'] };
const samples = [example, direct, one];
assert.deepEqual(appearance.previewExamples(samples), [
  { label: 'Direct', example: direct },
  { label: 'One relay', example: one },
  { label: 'Chain', example },
]);
assert.deepEqual(appearance.previewExamples([]), []);
assert.deepEqual(appearance.previewExamples([example]), [{ label: 'Chain', example }]);
assert.deepEqual(samples, [example, direct, one]);
assert.equal(appearance.previewExamples([...samples, { ...one, protocol: 'Naive' }]).length, 3);
assert.deepEqual(appearance.defaults, { title: 'OREM', format: '{protocol}--{path}', separator: '-', reverse: false });
console.log('PASS: subscription path separators, rendering and validation');
