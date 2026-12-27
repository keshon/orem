const assert = require('node:assert/strict');
const appearance = require('../apps/internal/panel/web/scripts/subscription-appearance.js');

const example = { protocol: 'VLESS', path: 'HCH-ABS-GER', exit: 'GER' };
assert.equal(appearance.name(appearance.defaults.format, example), 'VLESS--HCH-ABS-GER');
assert.equal(appearance.name('{path} · {protocol} / {exit}', example), 'HCH-ABS-GER · VLESS / GER');
assert.equal(appearance.name('{path} {exit}', { ...example, path: '{exit}' }), '{exit} GER');
assert.equal(appearance.name('<b>{protocol}</b>', example), '<b>VLESS</b>');
assert.deepEqual(appearance.validate({ title: 'Мои маршруты', format: '{exit} · {protocol}' }), {});
assert.deepEqual(appearance.validate({ title: 'OREM', format: 'Same name' }), {});
for (const format of ['', '{unknown}', '{path', '{path}}', 'x\ny', 'x'.repeat(129)]) {
  assert.ok(appearance.validate({ title: 'OREM', format }).format, format);
}
for (const title of ['', 'bad\r\nheader', 'я'.repeat(65)]) {
  assert.ok(appearance.validate({ title, format: '{path}' }).title, title);
}
assert.deepEqual(appearance.defaults, { title: 'OREM', format: '{protocol}--{path}' });
console.log('PASS: subscription appearance rendering and validation');
