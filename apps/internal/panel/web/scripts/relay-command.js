const shellQuote = value => "'" + value.replaceAll("'", "'\\''") + "'";

function relayNetworkOptions({ name, hostname, mode, network, entrypoint, port, additionalNames = [] }) {
  if (mode !== 'traefik') return ['--publish ' + shellQuote(port + ':8443/tcp')];
  const router = 'traefik.tcp.routers.' + name;
  const names = [...new Set([hostname, ...additionalNames])];
  const rule = names.map(name => 'HostSNI(`' + name + '`)').join(' || ');
  const labels = [
    'traefik.enable=true',
    'traefik.docker.network=' + network,
    router + '.rule=' + rule,
    router + '.entrypoints=' + entrypoint,
    router + '.tls.passthrough=true',
    router + '.service=' + name,
    'traefik.tcp.services.' + name + '.loadbalancer.server.port=8443',
  ];
  return ['--network ' + shellQuote(network), ...labels.map(label => '--label ' + shellQuote(label))];
}

function enrolledRelayCommand({ route, hop, upstream, hostname, mode, network, entrypoint, additionalNames, enrollment, token }) {
  const instance = route + (enrollment.instanceSuffix ?? '');
  const name = 'naive-entry-' + instance;
  const volume = 'naive-entry-key-' + instance;
  const port = hop.slice(hop.lastIndexOf(':') + 1);
  const image = shellQuote(enrollment.image);
  const mount = '--mount ' + shellQuote('type=volume,source=' + volume + ',target=/keys');
  const enroll = [
    'docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges', mount, image,
    '-mode enroll -state /keys -route ' + shellQuote(route),
    '-enrollment-url ' + shellQuote(enrollment.url),
  ].join(' \\\n  ');
  const run = [
    'docker run -d --name ' + shellQuote(name), '--restart unless-stopped',
    '--read-only --cap-drop ALL --security-opt no-new-privileges', mount,
    ...relayNetworkOptions({ name, hostname, mode, network, entrypoint, port, additionalNames }),
    image, '-mode entry -listen :8443 -route ' + shellQuote(route),
    '-target ' + shellQuote(upstream) + ' -server-name ' + shellQuote(enrollment.gatewayName),
    '-cert /keys/entry/entry.pem -key /keys/entry/entry.key -ca /keys/entry/ca.pem',
    '-renewal-url ' + shellQuote(new URL('/relay-renew', enrollment.url).href),
  ].join(' \\\n  ');
  const load = enrollment.archiveURL ? `(
  asset=$(mktemp) || exit 1
  trap 'rm -f -- "$asset"' EXIT
  curl --proto '=https' --fail --silent --show-error --output "$asset" ${shellQuote(enrollment.archiveURL)} &&
  printf '%s  %s\\n' ${shellQuote(enrollment.archiveHash)} "$asset" | sha256sum --check --status &&
  docker load --input "$asset"
) &&
` : '';
  return `${load}docker volume create ${shellQuote(volume)} >/dev/null &&
${enroll} <<'NAIVE_INVITATION' &&
${token}
NAIVE_INVITATION
${run}
`;
}

function managedRelayCommand(node, enrollment, first, last) {
  const name = 'naive-node-' + node.id;
  const dir = '/opt/dockers/' + name;
  const ports = Array.from({ length: last - first + 1 }, (_, index) => first + index);
  const image = shellQuote(enrollment.image);
  const loadImage = enrollment.archiveURL
    ? [
      'asset="$scratch/image.tar"',
      'curl --proto \'=https\' -fsS -o "$asset" ' + shellQuote(enrollment.archiveURL),
      'printf \'%s  %s\\n\' ' + shellQuote(enrollment.archiveHash) + ' "$asset" | sha256sum --check --status',
      'docker load -i "$asset"',
    ]
    : ['docker image inspect ' + image + ' >/dev/null 2>&1 || docker pull ' + image];
  const run = [
    'docker run -d --name "$name" --restart unless-stopped --read-only --cap-drop ALL',
    '  --security-opt no-new-privileges --env-file "$dir/.env"',
    '  --mount "type=bind,src=$dir/public.key,dst=/keys/public.key,readonly"',
    '  --mount "type=bind,src=$dir/state,dst=/keys/state"',
    '  --publish ' + shellQuote(first + '-' + last + ':' + first + '-' + last + '/tcp'),
    '  ' + image + ' -mode managed -route ' + shellQuote(node.id),
  ].join(' \\\n');
  return [
    "sh <<'NAIVE_MANAGED_RELAY'",
    'set -eu',
    'umask 077',
    'dir=' + shellQuote(dir),
    'name=' + shellQuote(name),
    'test ! -L "$dir"',
    'mkdir -p "$dir/state"',
    'scratch=$(mktemp -d "$dir/.install.XXXXXXXX")',
    "trap 'rm -f -- \"$scratch/.env\" \"$scratch/public.key\" \"$scratch/image.tar\"; rmdir -- \"$scratch\"' EXIT",
    "cat > \"$scratch/.env\" <<'NAIVE_RELAY_SETTINGS'",
    'NODE_POLICY_ID=' + node.id,
    'NODE_POLICY_URL=' + node.policyURL,
    'NODE_POLICY_TOKEN=' + node.token,
    'NODE_POLICY_KEY=/keys/public.key',
    'NODE_POLICY_STATE=/keys/state',
    'NODE_POLICY_LISTEN_PORTS=' + ports.join(','),
    'NAIVE_RELAY_SETTINGS',
    'printf \'%s\\n\' ' + shellQuote(node.publicKey) + ' > "$scratch/public.key"',
    'for file in .env public.key; do',
    '  test ! -L "$dir/$file"',
    '  if test -e "$dir/$file"; then cmp -s "$scratch/$file" "$dir/$file"; else mv "$scratch/$file" "$dir/$file"; fi',
    'done',
    ...loadImage,
    'if docker container inspect "$name" >/dev/null 2>&1; then',
    '  expected_image=$(docker image inspect --format "{{.Id}}" ' + image + ')',
    '  installed_image=$(docker container inspect --format "{{.Image}}" "$name")',
    '  installed_command=$(docker container inspect --format "{{json .Config.Cmd}}" "$name")',
    '  installed_ports=$(docker container inspect --format "{{json .HostConfig.PortBindings}}" "$name")',
    '  installed_mounts=$(docker container inspect --format ' + shellQuote('{{range .Mounts}}{{println .Type .Source .Destination .RW}}{{end}}') + ' "$name")',
    '  installed_env=$(docker container inspect --format ' + shellQuote('{{range .Config.Env}}{{println .}}{{end}}') + ' "$name" | LC_ALL=C grep "^NODE_POLICY_" | LC_ALL=C sort)',
    '  expected_ports=' + shellQuote(JSON.stringify(Object.fromEntries(ports.map(port => port + '/tcp').sort().map(key => [key, [{ HostIp: '', HostPort: key.split('/')[0] }]])))),
    '  expected_mounts=$(printf "%s\\n" "bind $dir/public.key /keys/public.key false" "bind $dir/state /keys/state true" | LC_ALL=C sort)',
    '  if [ "$installed_image" != "$expected_image" ] ||',
    '     [ "$installed_command" != ' + shellQuote(JSON.stringify(['-mode', 'managed', '-route', node.id])) + ' ] ||',
    '     [ "$installed_ports" != "$expected_ports" ] ||',
    '     [ "$(printf "%s\\n" "$installed_mounts" | LC_ALL=C sort)" != "$expected_mounts" ] ||',
    '     [ "$installed_env" != "$(LC_ALL=C sort "$dir/.env")" ]; then',
    '    printf "%s\\n" "Existing relay container differs from the requested configuration: $name" >&2',
    '    exit 1',
    '  fi',
    '  docker start "$name"',
    '  exit 0',
    'fi',
    run,
    'NAIVE_MANAGED_RELAY',
  ].join('\n') + '\n';
}

function relayCommand({ hop, upstream, hostname, mode, network, entrypoint }) {
  const port = hop.slice(hop.lastIndexOf(':') + 1);
  const name = 'naive-relay-' + hop.replace(/[^0-9]/g, '-');
  const quote = shellQuote;
  const config = [
    'defaults',
    '    mode tcp',
    '    timeout connect 8s',
    '    timeout client 1h',
    '    timeout server 1h',
    'listen naive',
    '    bind :8443',
    '    server upstream ' + upstream,
  ].join('\n');
  const args = [
    'docker run -d --name ' + quote(name),
    '--restart unless-stopped --user 65534:65534',
    '--cap-drop ALL --security-opt no-new-privileges --read-only',
    '--tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777,size=1m',
    '--env ' + quote('RELAY_CONFIG=' + config),
  ];
  args.push(...relayNetworkOptions({ name, hostname, mode, network, entrypoint, port }));
  args.push(
    '--entrypoint /bin/sh haproxy:3.2-alpine -ec ' +
      quote('printf "%s\\n" "$RELAY_CONFIG" > /tmp/relay.cfg && exec haproxy -db -f /tmp/relay.cfg'),
  );
  return args.join(' \\\n  ') + '\n';
}

function renderRelayCommands(container, hops, hostname, buttonClass, enrollment, reconnect, reused) {
  const toast = container.closest('dialog').querySelector('[data-relay-toast]');
  let toastTimer;
  const showCopied = () => {
    toast.textContent = 'Relay command copied';
    toast.showPopover();
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.hidePopover(), 1800);
  };
  const steps = [...hops.entries()].reverse();
  for (const [index, hop] of steps) {
    if (index > 0 && reused?.has(hop)) continue;
    const authenticated = enrollment && index === 0;
    const upstream = hops[index + 1] ?? enrollment?.gateway ?? hostname + ':443';
    if (reconnect && !authenticated && reconnect.has(hop)) continue;
    if (reconnect && !authenticated) reconnect.add(hop);
    const tlsName = enrollment && index > 0 ? enrollment.gatewayName : hostname;
    const row = document.createElement('details');
    row.className = 'relay-command';
    row.innerHTML = `
      <summary></summary>
      <div class="relay-command-body">
        <p class="relay-target"></p>
        <label>Deployment mode
          <select>
            <option value="standalone">Standalone Docker</option>
            <option value="traefik">Existing Traefik</option>
          </select>
        </label>
        <div class="relay-traefik" hidden>
          <label>Docker network<input value="proxy" spellcheck="false"></label>
          <label>Traefik entrypoint<input value="https" spellcheck="false"></label>
          <label data-extra-sni hidden>Additional TLS hostnames<input spellcheck="false" placeholder="exit.example.com"></label>
        </div>
        <p class="relay-requirements"></p>
        <label>Command to run<textarea rows="9" readonly spellcheck="false"></textarea></label>
        <div class="relay-command-actions">
          <span class="relay-copy-status" role="status"></span>
          <button type="button" class="${buttonClass}" data-invite hidden>Generate invitation</button>
          <button type="button" class="${buttonClass}" data-replace hidden>Replace inactive key</button>
          <button type="button" class="${buttonClass}" data-copy-command>Copy relay command</button>
        </div>
      </div>`;
    row.querySelector('summary').textContent = reconnect && authenticated
      ? 'Entry for ' + enrollment.route + ' at ' + hop
      : 'Relay ' + (index + 1) + ' at ' + hop;
    row.querySelector('.relay-target').textContent = 'Forwards to ' + upstream;
    const mode = row.querySelector('select');
    const traefik = row.querySelector('.relay-traefik');
    const [network, entrypoint, extraSNI] = row.querySelectorAll('input');
    const allowExtraSNI = authenticated && !reconnect;
    extraSNI.parentElement.hidden = !allowExtraSNI;
    const requirements = row.querySelector('.relay-requirements');
    const command = row.querySelector('textarea');
    const invite = row.querySelector('[data-invite]');
    const replace = row.querySelector('[data-replace]');
    const copy = row.querySelector('[data-copy-command]');
    const status = row.querySelector('[role=status]');
    const port = hop.slice(hop.lastIndexOf(':') + 1);
    if (reconnect) {
      mode.value = authenticated ? 'traefik' : 'standalone';
      mode.disabled = true;
    }
    let token = '';
    let replacementSlot = '';
    invite.hidden = !authenticated;
    replace.hidden = !authenticated || !enrollment.replace;

    const update = () => {
      const behindTraefik = mode.value === 'traefik';
      traefik.hidden = !behindTraefik;
      const validName = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;
      const additionalNames = behindTraefik && allowExtraSNI
        ? extraSNI.value.toLowerCase().split(/[\s,]+/).filter(Boolean) : [];
      const validDNSLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
      const validHosts = additionalNames.every(name => name.length <= 253 && name.includes('.') && name.split('.').every(label => validDNSLabel.test(label)));
      const valid = validHosts && (!behindTraefik || [network, entrypoint].every(field => validName.test(field.value.trim())));
      const instructions = behindTraefik
        ? `Traefik must listen on TCP ${port} and watch the selected Docker network. TLS hostname is ${tlsName}. Check for an existing rule for this hostname before running.`
        : `TCP ${port} must be free on this host. Docker publishes it on all interfaces.`;
      requirements.textContent = authenticated
        ? instructions + ' The invitation is single-use and expires after 10 minutes. Run this command before saving the route.'
        : instructions;
      if (replacementSlot) {
        requirements.textContent += ' This command uses a new key volume. If a previous candidate serves this same TLS hostname on this entry, stop that candidate before starting the replacement.';
      }
      copy.disabled = !valid || Boolean(authenticated && !token);
      status.textContent = valid ? '' : !validHosts
        ? 'Enter exact TLS hostnames separated by commas or spaces.'
        : 'Enter a valid Docker network and Traefik entrypoint name.';
      const settings = { hop, upstream, hostname: tlsName, mode: mode.value, network: network.value.trim(), entrypoint: entrypoint.value.trim(), additionalNames };
      command.value = !valid ? '' : authenticated
        ? (token ? enrolledRelayCommand({ ...settings, route: enrollment.route,
          enrollment: { ...enrollment, instanceSuffix: (enrollment.instanceSuffix ?? '') + replacementSlot }, token }) : '')
        : relayCommand(settings);
    };
    async function requestInvitation(replacement) {
      invite.disabled = true;
      replace.disabled = true;
      try {
        const request = replacement ? enrollment.replace : enrollment.invite;
        const result = await request(enrollment.route);
        if (!row.isConnected) return;
        token = result.token;
        replacementSlot = replacement ? '-key-' + crypto.randomUUID().slice(0, 8) : '';
        update();
        status.textContent = replacement ? 'Replacement invitation ready' : 'Invitation ready';
      } catch (error) {
        if (row.isConnected) status.textContent = error.message || 'Could not generate an invitation.';
      } finally {
        invite.disabled = false;
        replace.disabled = false;
      }
    }
    invite.addEventListener('click', () => void requestInvitation(false));
    replace.addEventListener('click', () => void requestInvitation(true));
    row.addEventListener('input', update);
    traefik.addEventListener('keydown', event => {
      if (event.key === 'Enter' && event.target instanceof HTMLInputElement) event.preventDefault();
    });
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(command.value);
      } catch {
        command.focus();
        command.select();
        status.textContent = 'Command selected. Copy it manually.';
        return;
      }
      if (!row.isConnected || !row.closest('dialog').open) return;
      if (toast.showPopover) {
        status.textContent = '';
        showCopied();
      } else {
        status.textContent = 'Relay command copied';
      }
    });
    update();
    container.append(row);
  }
}
