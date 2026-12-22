'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../apps/internal/panel/web/scripts/topology-camera.js'), 'utf8');
const { routeTopologyCable, roundedTopologyPath, topologySegmentClear, smoothTopologyPath, topologyCubic, topologyCurveClear, topologyTransition } = vm.runInNewContext(
  source + '\n({ routeTopologyCable, roundedTopologyPath, topologySegmentClear, smoothTopologyPath, topologyCubic, topologyCurveClear, topologyTransition })',
);

function assertRoute(start, end, obstacles, channel) {
  const points = routeTopologyCable(start, end, obstacles, channel);
  assert.ok(points, 'expected a routable cable');
  assert.equal(points[0].x, start.x);
  assert.equal(points[0].y, start.y);
  assert.equal(points.at(-1).x, end.x);
  assert.equal(points.at(-1).y, end.y);
  for (let i = 1; i < points.length; i++) {
    const [a, b] = [points[i - 1], points[i]];
    assert.ok(a.x === b.x || a.y === b.y, 'orthogonal segment expected');
    assert.ok(topologySegmentClear(a, b, obstacles), 'cable must not cross a card');
  }
  const svg = roundedTopologyPath(points);
  assert.ok(svg.startsWith(`M ${start.x} ${start.y}`));
  assert.ok(svg.endsWith(`L ${end.x} ${end.y}`));
  assert.ok(!svg.includes('NaN'));
  return points;
}

const card = { left: 250, right: 426, top: 50, bottom: 150 };
const start = { x: 176, y: 100 };
const end = { x: 530, y: 110 };
const bypass = assertRoute(start, end, [card]);
assert.ok(bypass.some(p => p.y < card.top || p.y > card.bottom));
const curvedBypass = smoothTopologyPath(bypass, [card]);
assert.equal((curvedBypass.d.match(/C /g) || []).length, 4);
assert.ok(curvedBypass.caption.y < card.top || curvedBypass.caption.y > card.bottom);
assert.equal(topologyCurveClear(topologyCubic(start, end), [card]), false);
const moved = { ...card, top: 200, bottom: 300 };
const afterMove = assertRoute(start, end, [moved]);
assert.ok(afterMove.every(p => p.y >= 100 && p.y <= 110));
assert.match(smoothTopologyPath(afterMove, [moved]).d, /^M 176 100 C /);
assert.ok(topologyCurveClear(topologyCubic(start, end), [moved]));
assert.ok(topologyCurveClear(topologyCubic({ x: 175.99999, y: 100 }, { x: 280, y: 120 }),
  [{ left: 0, right: 176, top: 50, bottom: 150 }]));

const [entry, exit] = topologyTransition({ x: 0, y: 100 }, { x: 90, y: 0 });
assert.equal(entry[0].y, entry[1].y);
assert.equal(entry[0].y, entry[2].y);
assert.equal(exit[3].y, exit[1].y);
assert.equal(exit[3].y, exit[2].y);
assert.equal(entry[3].x - entry[2].x, exit[1].x - exit[0].x);
assert.equal(entry[3].y - entry[2].y, exit[1].y - exit[0].y);

assertRoute({ x: 426, y: 75 }, { x: 250, y: 240 }, [card, moved]);
assertRoute({ x: 176, y: 100 }, { x: 250, y: 250 }, []);

// Neither the central channel nor vertical travel immediately after the
// source is available. The router must find a corridor around all three cards.
assertRoute({ x: 0, y: 0 }, { x: 300, y: 0 }, [
  { left: 120, right: 180, top: -30, bottom: 30 },
  { left: 10, right: 35, top: -70, bottom: -30 },
  { left: 10, right: 35, top: 30, bottom: 70 },
]);

const first = assertRoute({ x: 176, y: 90 }, { x: 280, y: 170 }, [], 215);
const second = assertRoute({ x: 176, y: 100 }, { x: 280, y: 180 }, [], 240);
assert.ok(first.some(p => p.x === 215));
assert.ok(second.some(p => p.x === 240));

const normal = roundedTopologyPath([{ x: 0, y: 0 }, { x: 50, y: 0 }, { x: 50, y: 100 }, { x: 100, y: 100 }]);
assert.equal((normal.match(/A 18 18/g) || []).length, 2);
const short = roundedTopologyPath([{ x: 0, y: 0 }, { x: 5, y: 0 }, { x: 5, y: 5 }]);
assert.match(short, /A 2\.5 2\.5/);
assert.equal(roundedTopologyPath([{ x: 0, y: 0 }, { x: 10, y: 0 }, { x: 20, y: 0 }]), 'M 0 0 L 20 0');

console.log('Topology geometry tests passed.');
