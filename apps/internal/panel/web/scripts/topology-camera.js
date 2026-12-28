'use strict';

const topologyCornerRadius = 18;
const topologyClearance = 16;

function simplifyTopologyPoints(points) {
  const result = [];
  for (const point of points) {
    const last = result.at(-1);
    if (last && last.x === point.x && last.y === point.y) continue;
    const previous = result.at(-2);
    if (previous && ((previous.x === last.x && last.x === point.x &&
      (last.y - previous.y) * (point.y - last.y) >= 0) ||
      (previous.y === last.y && last.y === point.y &&
      (last.x - previous.x) * (point.x - last.x) >= 0))) result.pop();
    result.push(point);
  }
  return result;
}

function roundedTopologyPath(points, radius = topologyCornerRadius) {
  const path = simplifyTopologyPoints(points);
  let result = `M ${path[0].x} ${path[0].y}`;
  for (let i = 1; i < path.length - 1; i++) {
    const [a, b, c] = path.slice(i - 1, i + 2);
    const first = Math.hypot(b.x - a.x, b.y - a.y);
    const second = Math.hypot(c.x - b.x, c.y - b.y);
    const r = Math.min(radius, first / 2, second / 2);
    const incoming = { x: (b.x - a.x) / first, y: (b.y - a.y) / first };
    const outgoing = { x: (c.x - b.x) / second, y: (c.y - b.y) / second };
    const cross = incoming.x * outgoing.y - incoming.y * outgoing.x;
    if (!cross) {
      result += ` L ${b.x} ${b.y}`;
      continue;
    }
    result += ` L ${b.x - incoming.x * r} ${b.y - incoming.y * r}`;
    result += ` A ${r} ${r} 0 0 ${cross > 0 ? 1 : 0} ${b.x + outgoing.x * r} ${b.y + outgoing.y * r}`;
  }
  const last = path.at(-1);
  return result + ` L ${last.x} ${last.y}`;
}

function topologyCubic(start, end, channel = (start.x + end.x) / 2) {
  return [start, { x: channel, y: start.y }, { x: channel, y: end.y }, end];
}

function topologyTransition(start, end) {
  const center = { x: (start.x + end.x) / 2, y: (start.y + end.y) / 2 };
  const first = { x: (start.x + center.x) / 2, y: start.y };
  const second = { x: (center.x + end.x) / 2, y: end.y };
  // Two cubics meet at a common tangent and reach zero curvature at both
  // horizontal ends, so the transition into a straight cable is continuous.
  return [[start, first, first, center], [center, second, second, end]];
}

function topologyCurveClear(curve, obstacles, depth = 0) {
  const left = Math.min(...curve.map(point => point.x));
  const right = Math.max(...curve.map(point => point.x));
  const top = Math.min(...curve.map(point => point.y));
  const bottom = Math.max(...curve.map(point => point.y));
  // Port centres lie on card borders. DOM transforms can introduce fractional
  // rounding error at that common edge.
  const epsilon = .25;
  if (obstacles.every(box => right <= box.left + epsilon || left >= box.right - epsilon ||
    bottom <= box.top + epsilon || top >= box.bottom - epsilon)) return true;
  if (depth === 10) return false;
  // Subdivide the control polygon until its bounding boxes certify that the
  // curve misses every card. A control point alone cannot establish that.
  const midpoint = (a, b) => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });
  const [a, b, c, d] = curve;
  const ab = midpoint(a, b), bc = midpoint(b, c), cd = midpoint(c, d);
  const abc = midpoint(ab, bc), bcd = midpoint(bc, cd);
  const center = midpoint(abc, bcd);
  return topologyCurveClear([a, ab, abc, center], obstacles, depth + 1) &&
    topologyCurveClear([center, bcd, cd, d], obstacles, depth + 1);
}

function smoothTopologyPath(points, obstacles, vertical = false) {
  const [start, ...rest] = points;
  const end = rest.at(-1);
  const project = point => vertical ? { x: point.y, y: point.x } : point;
  const coord = point => {
    const { x, y } = project(point);
    return `${x} ${y}`;
  };
  const cubic = curve => 'C ' + curve.slice(1).map(coord).join(', ');
  const fallback = () => ({ d: roundedTopologyPath(points.map(project)), caption: null });
  const move = 'M ' + coord(start);
  if (points.length === 2) return { d: move + ' L ' + coord(end), caption: null };
  if (start.x >= end.x) return fallback();

  // A normal connection has horizontal tangents at both ports. Its control
  // points use the measured gap and the assigned channel, never a fixed bend.
  if (points.length === 4) {
    const curve = topologyCubic(start, end, points[1].x);
    if (topologyCurveClear(curve, obstacles)) return { d: move + ' ' + cubic(curve), caption: null };
  }

  // A bypass has a horizontal corridor between two transitions. Each bend
  // can extend only to the first card it needs to clear on that side.
  if (points.length === 6 && points[2].y === points[3].y) {
    const y = points[2].y;
    const middle = (start.x + end.x) / 2;
    const crosses = (box, fromY, toY) =>
      box.right > start.x && box.left < end.x &&
      box.bottom > Math.min(fromY, toY) && box.top < Math.max(fromY, toY);
    const left = Math.min(middle, ...obstacles.filter(box => crosses(box, start.y, y) && box.left > start.x)
      .map(box => box.left - topologyClearance));
    const right = Math.max(middle, ...obstacles.filter(box => crosses(box, y, end.y) && box.right < end.x)
      .map(box => box.right + topologyClearance));
    if (left > start.x && right < end.x && left <= right) {
      const a = { x: left, y };
      const b = { x: right, y };
      const clearance = topologyClearance / 2;
      const protectedCards = obstacles.map(box => {
        const endpoint = point => point.x >= box.left - .25 && point.x <= box.right + .25 &&
          point.y >= box.top && point.y <= box.bottom;
        if (endpoint(start) || endpoint(end)) return box;
        return { left: box.left - clearance, right: box.right + clearance,
          top: box.top - clearance, bottom: box.bottom + clearance };
      });
      const clear = curves => curves.every(curve => topologyCurveClear(curve, protectedCards));
      const stretch = (from, to, moveEnd) => {
        let safe = moveEnd ? to.x : from.x;
        let limit = (left + right) / 2;
        let curves = topologyTransition(from, to);
        if (!clear(curves)) return null;
        // Use as much of the available corridor as the actual obstacle
        // geometry permits, keeping a clearance around intermediate cards.
        for (let i = 0; i < 8; i++) {
          const x = (safe + limit) / 2;
          const candidate = moveEnd ? topologyTransition(from, { x, y: to.y })
            : topologyTransition({ x, y: from.y }, to);
          if (clear(candidate)) {
            safe = x;
            curves = candidate;
          } else limit = x;
        }
        return curves;
      };
      const entry = stretch(start, a, true);
      const exit = stretch(b, end, false);
      if (entry && exit) {
        const joinA = entry.at(-1).at(-1);
        const joinB = exit[0][0];
        if (topologySegmentClear(joinA, joinB, protectedCards)) {
          return { d: move + ' ' + entry.map(cubic).join(' ') + ' L ' + coord(joinB) + ' ' + exit.map(cubic).join(' '),
            caption: project({ x: (joinA.x + joinB.x) / 2, y }) };
        }
      }
    }
  }
  return fallback();
}

function topologySegmentClear(a, b, boxes) {
  if (a.x !== b.x && a.y !== b.y) return false;
  return boxes.every(box => a.y === b.y
    ? a.y <= box.top || a.y >= box.bottom || Math.max(a.x, b.x) <= box.left || Math.min(a.x, b.x) >= box.right
    : a.x <= box.left || a.x >= box.right || Math.max(a.y, b.y) <= box.top || Math.min(a.y, b.y) >= box.bottom);
}

function routeTopologyCable(start, end, obstacles, preferredX = (start.x + end.x) / 2, local = false) {
  const lead = local ? 0 : topologyClearance + 6;
  const a = { x: start.x + lead, y: start.y };
  const b = { x: end.x - lead, y: end.y };
  const boxes = obstacles.map(box => ({
    left: box.left - topologyClearance, right: box.right + topologyClearance,
    top: box.top - topologyClearance, bottom: box.bottom + topologyClearance,
  }));
  const isClear = points => points.slice(1).every((point, i) => topologySegmentClear(points[i], point, boxes));
  const finish = points => simplifyTopologyPoints([start, ...points, end]);
  // Use one vertical channel in the space between neighbouring cards.
  if (a.x <= b.x) {
    const x = Math.max(a.x, Math.min(b.x, preferredX));
    const points = [a, { x, y: a.y }, { x, y: b.y }, b];
    if (isClear(points)) return finish(points);
  }
  // A bypass follows a free horizontal corridor. Its coordinates come from
  // the measured card edges, including when a card has moved off its column.
  const middle = boxes.filter(box => box.right > Math.min(a.x, b.x) && box.left < Math.max(a.x, b.x));
  const cost = y => Math.abs(a.y - y) + Math.abs(b.y - y);
  const corridors = [...new Set(middle.flatMap(box => [box.top, box.bottom]))].sort((y, z) => cost(y) - cost(z));
  const outside = middle.length ? [Math.min(...middle.map(box => box.top)),
    Math.max(...middle.map(box => box.bottom))].sort((y, z) => cost(y) - cost(z)) : [];
  for (const y of new Set([...outside, ...corridors])) {
    const points = [a, { x: a.x, y }, { x: b.x, y }, b];
    if (isClear(points)) return finish(points);
  }
  // Search a rectilinear visibility grid if a simple channel is blocked.
  // Only card edges and port coordinates need to be considered.
  const xs = [...new Set([a.x, b.x, ...boxes.flatMap(box => [box.left, box.right])])].sort((x, y) => x - y);
  const ys = [...new Set([a.y, b.y, ...boxes.flatMap(box => [box.top, box.bottom])])].sort((x, y) => x - y);
  const startCell = { x: xs.indexOf(a.x), y: ys.indexOf(a.y), cost: 0, direction: '', previous: null };
  const queue = [startCell];
  const visited = new Set();
  while (queue.length) {
    queue.sort((left, right) => right.cost - left.cost);
    const cell = queue.pop();
    const key = `${cell.x},${cell.y},${cell.direction}`;
    if (visited.has(key)) continue;
    visited.add(key);
    const point = { x: xs[cell.x], y: ys[cell.y] };
    if (point.x === b.x && point.y === b.y) {
      const points = [];
      for (let step = cell; step; step = step.previous) points.unshift({ x: xs[step.x], y: ys[step.y] });
      return finish(points);
    }
    for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) {
      const x = cell.x + dx;
      const y = cell.y + dy;
      if (x < 0 || y < 0 || x >= xs.length || y >= ys.length) continue;
      const direction = dx ? 'horizontal' : 'vertical';
      if (!topologySegmentClear(point, { x: xs[x], y: ys[y] }, boxes)) continue;
      const distance = Math.abs(point.x - xs[x]) + Math.abs(point.y - ys[y]);
      const turn = cell.direction && cell.direction !== direction ? topologyCornerRadius : 0;
      queue.push({ x, y, direction, cost: cell.cost + distance + turn, previous: cell });
    }
  }
  return null;
}

function drawTopologyWires(layer, connections, scale, vertical = false) {
  const bounds = layer.getBoundingClientRect();
  const svg = name => document.createElementNS('http://www.w3.org/2000/svg', name);
  const project = (x, y) => vertical ? { x: y, y: x } : { x, y };
  const measure = element => {
    const box = element.getBoundingClientRect();
    return [project((box.left - bounds.left) / scale, (box.top - bounds.top) / scale),
      project((box.right - bounds.left) / scale, (box.bottom - bounds.top) / scale)];
  };
  const anchor = port => {
    const [a, b] = measure(port);
    return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
  };
  const cardSelector = '.graph-node, .mobile-node';
  const obstacles = [...layer.parentElement.querySelectorAll(cardSelector)].filter(card => card.offsetWidth).map(card => {
    const [a, b] = measure(card);
    const style = getComputedStyle(card);
    // Ports sit on the centre of the border, not its outside edge.
    const insetA = project(parseFloat(style.borderLeftWidth) / 2, parseFloat(style.borderTopWidth) / 2);
    const insetB = project(parseFloat(style.borderRightWidth) / 2, parseFloat(style.borderBottomWidth) / 2);
    return { left: a.x + insetA.x, right: b.x - insetB.x,
      top: a.y + insetA.y, bottom: b.y - insetB.y };
  });
  const measured = connections.filter(({ from, to }) => from && to).map(connection => ({
    ...connection, start: anchor(connection.from), end: anchor(connection.to),
    local: connection.from.closest(cardSelector) === connection.to.closest(cardSelector),
  }));
  // Parallel links have distinct vertical channels in the same gap. Sorting
  // by physical port positions makes the assignment independent of route IDs.
  const gaps = new Map();
  for (const link of measured) {
    if (link.local || link.kind === 'draft') continue;
    const key = JSON.stringify([Math.round(link.start.x), Math.round(link.end.x)]);
    if (!gaps.has(key)) gaps.set(key, []);
    gaps.get(key).push(link);
  }
  for (const links of gaps.values()) {
    links.sort((a, b) => a.start.y - b.start.y || a.end.y - b.end.y);
    for (const [index, link] of links.entries()) {
      const width = Math.max(0, link.end.x - link.start.x - 2 * (topologyClearance + 6));
      const spacing = Math.min(12, width / Math.max(1, links.length));
      link.channel = (link.start.x + link.end.x) / 2 + (index - (links.length - 1) / 2) * spacing;
    }
  }
  for (const link of measured.filter(link => link.kind === 'draft')) {
    link.channel = measured.find(other => other.kind !== 'draft' &&
      other.from === link.from && other.to === link.to)?.channel;
  }
  const captions = [];
  const wires = [];
  for (const { start, end, local, channel, kind = 'current', label, labels } of measured) {
    const points = routeTopologyCable(start, end, local ? [] : obstacles, channel, local);
    if (!points) continue;
    const projected = points.map(point => project(point.x, point.y));
    const curve = smoothTopologyPath(points, local ? [] : obstacles, vertical);
    const wire = svg('g');
    wire.setAttribute('class', `wire ${kind}`);
    for (const style of ['cable', 'pulse']) {
      const path = svg('path');
      path.setAttribute('d', curve.d);
      path.setAttribute('class', style);
      wire.append(path);
    }
    wires.push(wire);
    if (labels?.length || label) {
      const segments = projected.slice(1).map((point, i) => ({ a: projected[i], b: point }));
      captions.push({ path: wire.firstElementChild, label, labels, point: curve.caption,
        // Adjacent paths from exactly the same port share a junction caption.
        // Bypasses keep their own captions on the horizontal corridor.
        shared: !vertical && !local && points.length <= 4 && segments.length && segments[0].a.y === segments[0].b.y
          ? JSON.stringify([start.x, start.y, end.x]) : null,
        origin: projected[0],
      });
    }
  }
  // Selected paths are drawn last so shared pieces retain their highlight.
  wires.sort((a, b) => Number(a.classList.contains('highlighted')) - Number(b.classList.contains('highlighted')));
  layer.replaceChildren(...wires);
  const sharedCaptions = new Map();
  for (const caption of captions) {
    if (!caption.shared || !caption.labels) continue;
    if (!sharedCaptions.has(caption.shared)) sharedCaptions.set(caption.shared, []);
    sharedCaptions.get(caption.shared).push(caption);
  }
  const tags = [];
  for (const { path, label, labels, point: captionPoint, shared } of captions) {
    const group = sharedCaptions.get(shared);
    if (group?.length > 1) {
      if (group[0].path !== path) continue;
      const routes = [...new Map(group.flatMap(caption => caption.labels).map(route => [route.id, route])).values()];
      tags.push({ point: group[0].origin,
        text: routes.length === 1 ? routes[0].label : routes.length + ' routes', labels: routes });
      continue;
    }
    const point = captionPoint ?? path.getPointAtLength(path.getTotalLength() * .5);
    const text = label ?? (labels.length === 1 ? labels[0].label : labels.length + ' routes');
    tags.push({ point, text, labels });
  }
  for (const { point, text, labels } of tags) {
    const tag = svg('g');
    tag.setAttribute('class', 'wire-tag');
    tag.setAttribute('transform', `translate(${point.x}, ${point.y - 7})`);
    const plate = svg('rect');
    plate.setAttribute('rx', '4');
    const caption = svg('text');
    caption.setAttribute('class', 'wire-caption');
    caption.textContent = text.length > 27 ? text.slice(0, 24) + '...' : text;
    if (labels) {
      tag.dataset.routeTag = JSON.stringify(labels.map(route => route.id));
      tag.dataset.x = point.x;
      tag.dataset.y = point.y;
      tag.setAttribute('role', 'button');
      tag.setAttribute('tabindex', '0');
      tag.setAttribute('aria-label', text);
      if (text.length > 27) {
        const title = svg('title');
        title.textContent = text;
        tag.append(title);
      }
    }
    tag.append(plate, caption);
    layer.append(tag);
    const bounds = caption.getBBox();
    plate.setAttribute('x', bounds.x - 4);
    plate.setAttribute('y', bounds.y - 1);
    plate.setAttribute('width', bounds.width + 8);
    plate.setAttribute('height', bounds.height + 2);
  }
}

function createTopologyCamera(root, { raised = () => false } = {}) {
  const $ = selector => root.querySelector(selector);
  const surface = $('#graph-surface');
  const stage = $('#graph-stage');
  const compactView = matchMedia('(max-width: 680px)');
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  let camera = { x: 0, y: 0, scale: 1, fitted: true };
  let cameraFrame = 0;
  let cameraTarget = null;

  function paintCamera() {
    stage.style.transform = `translate(${camera.x}px, ${camera.y}px) scale(${camera.scale})`;
    surface.style.setProperty('--bm-grid-x', camera.x + 'px');
    surface.style.setProperty('--bm-grid-y', camera.y + 'px');
    surface.style.setProperty('--bm-grid-step', 22 * camera.scale + 'px');
    surface.style.setProperty('--bm-grid-dot', Math.max(.85, camera.scale) + 'px');
    $('#zoom-level').textContent = Math.round(camera.scale * 100) + '%';
  }

  function visibleCanvas() {
    const width = surface.clientWidth;
    const height = surface.clientHeight;
    const drawer = $('#graph-drawer');
    if (drawer.hidden) return { width, height };
    if (compactView.matches) return { width, height: drawer.offsetTop || height };
    return { width: Math.max(1, drawer.offsetLeft), height };
  }

  function cameraPosition(x, y, scale = camera.scale, elastic = false) {
    const visible = visibleCanvas();
    const limit = (value, viewport, clearSpace, content) => {
      const min = Math.min(0, viewport - content, clearSpace / 2 - content);
      const max = Math.max(viewport - content, viewport / 2);
      const edge = Math.max(min, Math.min(max, value));
      if (!elastic || reducedMotion.matches) return edge;
      const excess = (value - edge) * .55;
      return edge + excess / (1 + Math.abs(excess) / 58);
    };
    return {
      x: limit(x, surface.clientWidth, visible.width, stage.offsetWidth * scale),
      y: limit(y, surface.clientHeight, visible.height, stage.offsetHeight * scale),
    };
  }

  function stopCameraAnimation() {
    cancelAnimationFrame(cameraFrame);
    cameraTarget = null;
  }

  function syncCamera() {
    stopCameraAnimation();
    Object.assign(camera, cameraPosition(camera.x, camera.y));
    paintCamera();
  }

  function releaseCamera() {
    animateCamera(cameraPosition(camera.x, camera.y));
  }

  function animateCamera(end, duration = 260) {
    stopCameraAnimation();
    const start = { x: camera.x, y: camera.y, scale: camera.scale };
    const target = { scale: camera.scale, ...end };
    if (reducedMotion.matches || (start.x === target.x && start.y === target.y && start.scale === target.scale)) {
      Object.assign(camera, target);
      syncCamera();
      return;
    }
    cameraTarget = target;
    const startTime = performance.now();
    const settle = time => {
      const progress = Math.max(0, Math.min((time - startTime) / duration, 1));
      const remaining = (1 - progress) ** 3;
      camera.x = target.x + (start.x - target.x) * remaining;
      camera.y = target.y + (start.y - target.y) * remaining;
      camera.scale = target.scale + (start.scale - target.scale) * remaining;
      paintCamera();
      if (progress < 1) cameraFrame = requestAnimationFrame(settle);
      else cameraTarget = null;
    };
    cameraFrame = requestAnimationFrame(settle);
  }

  function fittedY(scale) {
    const center = (surface.clientHeight - stage.offsetHeight * scale) / 2;
    if (raised()) {
      return Math.min(center, 8);
    }
    return center;
  }

  function fitScale() {
    return Math.min(1, surface.clientWidth / stage.offsetWidth, surface.clientHeight / stage.offsetHeight);
  }

  function fitGraph(smooth = false) {
    const scale = fitScale();
    const target = {
      x: (surface.clientWidth - stage.offsetWidth * scale) / 2,
      y: fittedY(scale),
      scale,
      fitted: true,
    };
    camera.fitted = true;
    if (smooth) animateCamera(target);
    else {
      camera = target;
      syncCamera();
    }
  }

  function zoom(factor, x = visibleCanvas().width / 2, y = visibleCanvas().height / 2) {
    if (drag) return;
    const base = cameraTarget ?? camera;
    const scale = Math.max(fitScale(), Math.min(2.5, base.scale * factor));
    if (scale === base.scale) return;
    const ratio = scale / base.scale;
    const target = cameraPosition(x + (base.x - x) * ratio, y + (base.y - y) * ratio, scale);
    camera.fitted = false;
    animateCamera({ ...target, scale }, 180);
  }

  function revealNode(button) {
    if (!surface.hasAttribute('data-camera')) return;
    const view = surface.getBoundingClientRect();
    const node = button.getBoundingClientRect();
    const available = visibleCanvas();
    const shift = (start, size, viewport) => {
      const margin = 12;
      if (size > viewport - 2 * margin) return (viewport - size) / 2 - start;
      return Math.max(margin, Math.min(viewport - size - margin, start)) - start;
    };
    const dx = shift(node.left - view.left, node.width, available.width);
    const dy = shift(node.top - view.top, node.height, available.height);
    if (Math.abs(dx) < 1 && Math.abs(dy) < 1) return;
    camera.fitted = false;
    animateCamera(cameraPosition(camera.x + dx, camera.y + dy));
  }

  $('#fit-graph').onclick = () => fitGraph(true);
  $('#zoom-in').onclick = () => zoom(1.2);
  $('#zoom-out').onclick = () => zoom(1 / 1.2);

  surface.addEventListener('wheel', event => {
    if (!surface.hasAttribute('data-camera') || event.ctrlKey || event.metaKey) return;
    event.preventDefault();
    const bounds = surface.getBoundingClientRect();
    const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? bounds.height : 1;
    const distance = Math.max(-180, Math.min(180, event.deltaY * unit));
    zoom(Math.exp(-distance * .0017), event.clientX - bounds.left, event.clientY - bounds.top);
  }, { passive: false });

  let drag = null;
  let mousePanned = false;
  const touches = new Map();
  let gesture;
  let moved = false;
  function touchFrame() {
    const [a, b] = touches.values();
    return b
      ? { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, distance: Math.hypot(a.x - b.x, a.y - b.y) || 1 }
      : { ...a, distance: 0 };
  }
  function startTouchFrame() {
    gesture = { ...touchFrame(), cameraX: camera.x, cameraY: camera.y, scale: camera.scale };
  }
  surface.addEventListener('pointerdown', event => {
    if (event.pointerType !== 'touch' || !surface.hasAttribute('data-camera')) return;
    if (!touches.size) moved = false;
    stopCameraAnimation();
    touches.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (touches.size > 1) moved = true;
    startTouchFrame();
  });
  surface.addEventListener('pointermove', event => {
    if (!touches.has(event.pointerId)) return;
    touches.set(event.pointerId, { x: event.clientX, y: event.clientY });
    const frame = touchFrame();
    if (!moved && Math.hypot(frame.x - gesture.x, frame.y - gesture.y) < 6) return;
    moved = true;
    const scale = gesture.distance ? Math.max(fitScale(), Math.min(2.5, gesture.scale * frame.distance / gesture.distance)) : gesture.scale;
    const view = surface.getBoundingClientRect();
    const ratio = scale / gesture.scale;
    const x = frame.x - view.left + (gesture.cameraX - gesture.x + view.left) * ratio;
    const y = frame.y - view.top + (gesture.cameraY - gesture.y + view.top) * ratio;
    Object.assign(camera, cameraPosition(x, y, scale, !gesture.distance), { scale, fitted: false });
    paintCamera();
  });
  function endTouch(event) {
    if (!touches.delete(event.pointerId)) return;
    if (touches.size) startTouchFrame();
    else if (moved) releaseCamera();
  }
  for (const type of ['pointerup', 'pointercancel', 'lostpointercapture']) surface.addEventListener(type, endTouch);
  surface.addEventListener('click', event => {
    if (event.detail === 0 || !(event.pointerType === 'touch' ? moved : mousePanned)) return;
    event.preventDefault();
    event.stopPropagation();
  }, true);
  surface.addEventListener('pointerdown', event => {
    if (event.pointerType === 'touch' || drag || !surface.hasAttribute('data-camera')) return;
    mousePanned = false;
    const onBackground = event.button === 0 && !event.target.closest('button, [data-route-tag]');
    if (event.button === 0 && cameraTarget) {
      camera.fitted = false;
      stopCameraAnimation();
    }
    if (!onBackground && event.button !== 1) return;
    event.preventDefault();
    stopCameraAnimation();
    surface.setPointerCapture(event.pointerId);
    drag = { id: event.pointerId, x: event.clientX, y: event.clientY, cameraX: camera.x, cameraY: camera.y };
    surface.setAttribute('data-dragging', '');
  });
  surface.addEventListener('pointermove', event => {
    if (drag?.id !== event.pointerId) return;
    if (!mousePanned && Math.hypot(event.clientX - drag.x, event.clientY - drag.y) < 4) return;
    mousePanned = true;
    Object.assign(camera, cameraPosition(drag.cameraX + event.clientX - drag.x, drag.cameraY + event.clientY - drag.y, camera.scale, true));
    camera.fitted = false;
    paintCamera();
  });
  surface.addEventListener('lostpointercapture', event => {
    if (drag?.id !== event.pointerId) return;
    drag = null;
    surface.removeAttribute('data-dragging');
    releaseCamera();
  });

  surface.addEventListener('keydown', event => {
    if (event.target !== surface) return;
    const offsets = { ArrowLeft: [80, 0], ArrowRight: [-80, 0], ArrowUp: [0, 80], ArrowDown: [0, -80] };
    const move = offsets[event.key];
    if (!move) return;
    event.preventDefault();
    camera.x += move[0];
    camera.y += move[1];
    camera.fitted = false;
    syncCamera();
  });

  surface.addEventListener('focusin', event => {
    if (!event.target.matches('button:focus-visible') || !surface.hasAttribute('data-camera')) return;
    const viewport = surface.getBoundingClientRect();
    const box = event.target.getBoundingClientRect();
    if (box.left >= viewport.left && box.right <= viewport.right &&
        box.top >= viewport.top && box.bottom <= viewport.bottom) return;
    camera.x += (viewport.left + viewport.right - box.left - box.right) / 2;
    camera.y += (viewport.top + viewport.bottom - box.top - box.bottom) / 2;
    camera.fitted = false;
    syncCamera();
  });

  return {
    get scale() { return camera.scale; },
    reset(fitted = true) {
      stopCameraAnimation();
      camera = { x: 0, y: 0, scale: 1, fitted };
    },
    resize({ enabled = true, fit = false } = {}) {
      surface.toggleAttribute('data-camera', enabled);
      surface.tabIndex = enabled ? 0 : -1;
      $('#camera-tools').hidden = !enabled;
      if (fit || !enabled || camera.fitted) fitGraph();
      else syncCamera();
    },
    raise() {
      animateCamera({ x: camera.x, y: fittedY(camera.scale) });
    },
    stop: stopCameraAnimation,
    reveal: revealNode,
  };
}
