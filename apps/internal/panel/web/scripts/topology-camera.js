'use strict';

function drawTopologyWires(layer, connections, scale, vertical = false) {
  const bounds = layer.getBoundingClientRect();
  const svg = name => document.createElementNS('http://www.w3.org/2000/svg', name);
  const anchor = port => {
    const box = port.getBoundingClientRect();
    return {
      x: (box.x + box.width / 2 - bounds.x) / scale,
      y: (box.y + box.height / 2 - bounds.y) / scale,
    };
  };
  const captions = [];
  const fanouts = new Map();
  if (!vertical) {
    for (const { from, to, kind, lane } of connections) {
      if (kind === 'draft' || lane !== undefined || !to.hasAttribute('data-port-row')) continue;
      const card = to.closest('.graph-node');
      if (!fanouts.has(from)) fanouts.set(from, new Map());
      const groups = fanouts.get(from);
      if (!groups.has(card)) groups.set(card, new Set());
      groups.get(card).add(to);
    }
  }

  function wirePath(curve, kind) {
    const wire = svg('g');
    wire.setAttribute('class', `wire ${kind}`);
    for (const style of ['cable', 'pulse']) {
      const path = svg('path');
      path.setAttribute('d', curve);
      path.setAttribute('class', style);
      wire.append(path);
    }
    return wire;
  }

  const trunks = new Map();
  const wires = connections.map(({ from, to, kind = 'current', lane, label, labels }) => {
    const start = anchor(from);
    const end = anchor(to);
    const dx = Math.abs(end.x - start.x) * .58;
    const dy = (end.y - start.y) * .62;
    const handles = vertical ? `${start.x} ${start.y + dy}, ${end.x} ${end.y - dy}`
      : `${start.x + dx} ${start.y}, ${end.x - dx} ${end.y}`;
    let curve = `M ${start.x} ${start.y} C ${handles}, ${end.x} ${end.y}`;
    if (lane !== undefined) {
      const bend = Math.min(108, (end.x - start.x) * .38);
      curve = `M ${start.x} ${start.y}
        C ${start.x + bend * .53} ${start.y}, ${start.x + bend * .53} ${lane}, ${start.x + bend} ${lane}
        H ${end.x - bend}
        C ${end.x - bend * .53} ${lane}, ${end.x - bend * .53} ${end.y}, ${end.x} ${end.y}`;
    }
    const fanout = fanouts.get(from)?.get(to.closest('.graph-node'));
    const branched = kind !== 'draft' && lane === undefined && fanout?.size > 1 && end.x > start.x;
    let tagPoint;
    if (branched) {
      const width = end.x - start.x;
      const split = end.x - Math.min(80, width * .65);
      const handle = (end.x - split) * .55;
      tagPoint = { x: split - 16, y: start.y };
      if (!trunks.has(fanout)) trunks.set(fanout, wirePath(`M ${start.x} ${start.y} H ${split}`, kind));
      if (kind === "highlighted") trunks.get(fanout).setAttribute("class", "wire highlighted");
      curve = `M ${split} ${start.y} C ${split + handle} ${start.y}, ${end.x - handle} ${end.y}, ${end.x} ${end.y}`;
    }
    const wire = wirePath(curve, kind);
    if (labels?.length || label && !branched) captions.push({ path: wire.firstElementChild, label, labels, lane, start, end, tagPoint });
    return wire;
  });
  layer.replaceChildren(...trunks.values(), ...wires);
  const tags = [];
  for (const { path, label, labels, lane, start, end, tagPoint } of captions) {
    const point = tagPoint ?? (vertical ? path.getPointAtLength(path.getTotalLength() * .5)
      : { x: (start.x + end.x) / 2, y: lane ?? (start.y + end.y) / 2 });
    const text = label ?? (labels.length === 1 ? labels[0].label : labels.length + ' routes');
    const width = Math.min(148, text.length * 5.5 + 8);
    const nearby = labels && tags.find(tag => tag.labels && Math.abs(tag.point.y - point.y) < 14 &&
      Math.abs(tag.point.x - point.x) < (tag.width + width) / 2 + 5);
    if (nearby) {
      nearby.labels = [...new Map([...nearby.labels, ...labels].map(route => [route.id, route])).values()];
      nearby.text = nearby.labels.length + ' routes';
      nearby.width = nearby.text.length * 5.5 + 8;
    } else {
      tags.push({ point, text, labels, width });
    }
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
