const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../apps/internal/panel/web/scripts/relay-command.js'), 'utf8');
const context = { shellQuote: value => "'" + value.replaceAll("'", "'\\''") + "'" };
vm.createContext(context);
vm.runInContext(source, context);
const command = context.managedRelayCommand({
  id: 'relay-test', policyURL: 'https://example.test/exit-policy/relay-test',
  token: 'test-token', publicKey: 'test-key',
}, { image: 'relay:test' }, 29451, 29452).replace('/opt/dockers/naive-node-relay-test', './relay-state');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-installer-'));
try {
  fs.writeFileSync(path.join(dir, 'docker'), `#!/bin/sh
case "$1 $2 $3" in
  'image inspect relay:test') exit 0 ;;
  'image inspect --format') echo sha256:expected ;;
  'container inspect naive-node-relay-test') exit 0 ;;
  'container inspect --format')
    case "$4" in
      '{{.Image}}') echo "sha256:$FIXTURE_IMAGE" ;;
      '{{json .Config.Cmd}}') echo '["-mode","managed","-route","relay-test"]' ;;
      '{{json .HostConfig.PortBindings}}') echo '{"29451/tcp":[{"HostIp":"","HostPort":"29451"}],"29452/tcp":[{"HostIp":"","HostPort":"29452"}]}' ;;
      *'.Mounts'*) printf '%s\\n' 'bind ./relay-state/public.key /keys/public.key false' 'bind ./relay-state/state /keys/state true' ;;
      *'.Config.Env'*) cat ./relay-state/.env ;;
      *) exit 88 ;;
    esac ;;
  'start naive-node-relay-test ') touch started ;;
  *) exit 89 ;;
esac
`, { mode: 0o755 });
  function run(image) {
    return spawnSync(process.env.TEST_SH || 'sh', [], {
      cwd: dir, input: 'export PATH=".:$PATH"\n' + command, encoding: 'utf8',
      env: { ...process.env, FIXTURE_IMAGE: image },
    });
  }
  const mismatch = run('wrong');
  assert.equal(mismatch.status, 1, mismatch.error || mismatch.stderr);
  assert.match(mismatch.stderr, /Existing relay container differs/);
  assert.equal(fs.existsSync(path.join(dir, 'started')), false);
  const match = run('expected');
  assert.equal(match.status, 0, match.error || match.stderr);
  assert.equal(fs.existsSync(path.join(dir, 'started')), true);
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
