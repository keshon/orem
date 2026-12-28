'use strict';

const namingDemo = (() => {
  const nodes = {
    back: { name: 'Back2bed', code: 'B2B', host: '192.0.2.10' },
    abs: { name: 'Absalямов', code: 'ABS', host: '192.0.2.20' },
    human: { name: 'Humancheck', code: 'HC', host: '192.0.2.30' },
    north: { name: 'North', code: 'NTH', host: '192.0.2.40' },
    east: { name: 'East', code: 'EST', host: '192.0.2.50' },
    west: { name: 'West', code: 'WST', host: '192.0.2.60' },
    south: { name: 'South', code: 'STH', host: '192.0.2.70' },
    remote: { name: 'Relay 8', code: 'R8', host: '192.0.2.80' },
    archive: { name: 'Archive exit', code: 'ARC', host: 'archive.example.com' },
    local: { name: 'Master exit', code: 'MST', host: 'master.example.com' },
  };
  const chain = [['back', 18443], ['abs', 18443], ['human', 29451]];
  const routes = {
    'archive-direct': { name: 'Direct', exit: 'archive', hops: [] },
    'one-hop': { name: 'One relay', exit: 'archive', hops: [chain[0]] },
    'three-hop': { name: 'Three relays · Archive', exit: 'archive', hops: chain },
    'master-chain': { name: 'Three relays · Master', exit: 'local', hops: chain },
    'parallel-chain': { name: 'Three relays · alternate port', exit: 'archive', hops: [...chain.slice(0, 2), ['human', 29452]] },
    'long-chain': { name: 'Eight relays', exit: 'archive', hops: [...chain, ...['north', 'east', 'west', 'south', 'remote'].map(id => [id, 18443])] },
  };
  function validCode(value) {
    return value === value.trim() && [...value].length <= 12 && /^[\p{L}\p{Nd}\p{So}\p{Sk}\p{M}\u200d .-]+$/u.test(value) && /[\p{L}\p{Nd}\p{So}]/u.test(value);
  }

  function readCodes(source) {
    const codes = Object.fromEntries(Object.entries(nodes).map(([id, node]) => [id, node.code]));
    for (const id of Object.keys(nodes)) {
      const proposed = source.get(id);
      if (proposed === '' || validCode(proposed ?? '')) codes[id] = proposed;
    }
    return new Set(Object.values(codes).filter(Boolean)).size === Object.values(codes).filter(Boolean).length ? codes :
      Object.fromEntries(Object.entries(nodes).map(([id, node]) => [id, node.code]));
  }

  function labels(id, codes) {
    const route = routes[id];
    if (!codes[route.exit] || route.hops.some(([node]) => !codes[node])) return;
    const siblings = Object.values(routes).filter(other => other !== route && other.exit === route.exit &&
      other.hops.length === route.hops.length && other.hops.every(([node], index) => node === route.hops[index][0]));
    const ports = new Set(siblings.map(other => other.hops.findIndex(([, port], index) => port !== route.hops[index][1])));
    const hops = route.hops.map(([node, port], index) => codes[node] + (ports.has(index) ? ':' + port : ''));
    const full = [...(hops.length ? hops : ['Direct']), codes[route.exit]];
    const compact = hops.length > 4 ? [full[0], '… +' + (hops.length - 2), full.at(-2), full.at(-1)] : full;
    const profile = full.map(label => label.replace(':', '-')).join('-');
    return { full: full.join(' › '), caption: compact.join(' › '), profile };
  }

  function fixture(id, codes, names = {}) {
    const selected = Object.hasOwn(routes, id) ? id : 'three-hop';
    const choices = ['three-hop', 'master-chain', 'parallel-chain'].includes(selected)
      ? ['three-hop', 'master-chain', 'parallel-chain'] : [selected];
    const nodeLabels = { 'exit:local': names.local ?? nodes.local.name, 'exit:archive': names.archive ?? nodes.archive.name };
    const labelsByID = { direct: 'Direct' };
    const nodeIDs = {};
    const codedRoutes = {};
    if (codes.local) codedRoutes.direct = { caption: 'Direct › ' + codes.local, profile: 'Direct-' + codes.local };
    for (const [id, node] of Object.entries(nodes)) {
      if (codes[id]) nodeIDs[(id === 'local' || id === 'archive' ? 'exit:' + id : 'relay:' + node.host)] = codes[id];
    }
    const routeList = choices.map(key => {
      const route = routes[key];
      labelsByID[key] = route.name;
      const generated = labels(key, codes);
      if (generated) codedRoutes[key] = generated;
      const hops = route.hops.map(([node, port]) => {
        const address = nodes[node].host + ':' + port;
        nodeLabels['relay:' + address] = names[node] ?? nodes[node].name;
        return address;
      });
      return { id: key, hops, exitId: route.exit, host: nodes[route.exit].host };
    });
    return { routes: routeList, labels: labelsByID, nodeLabels, nodeIDs, codedRoutes };
  }
  function nodeID(key) {
    if (key.startsWith('exit:') && Object.hasOwn(nodes, key.slice(5))) return key.slice(5);
    const address = key.match(/^relay:(.+):[0-9]+$/)?.[1];
    return Object.keys(nodes).find(id => nodes[id].host === address);
  }
  return { nodes, routes, validCode, readCodes, labels, fixture, nodeID };
})();
