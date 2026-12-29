const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../apps/internal/panel/web/scripts/relay-command.js'), 'utf8');
const context = { URL };
vm.createContext(context);
vm.runInContext(source, context);
const command = context.enrolledRelayCommand({
  route: 'relay-test', hop: '192.0.2.1:29451', upstream: 'exit.example.test:17442',
  enrollment: { image: 'relay:test', gatewayName: 'exit.example.test', url: 'https://example.test/enroll' },
  token: 'test-token',
});

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-installer-'));
try {
  fs.writeFileSync(path.join(dir, 'docker'), `#!/bin/sh
case "$*" in
  'volume create naive-entry-key-relay-test') ;;
  *'-mode enroll '*)
    read -r token
    test "$token" = test-token && test "$FAIL_ENROLL" = no ;;
  *'-mode entry '*) printf '%s' "$*" > started ;;
  *) exit 89 ;;
esac
`, { mode: 0o755 });
  function run(fail) {
    return spawnSync(process.env.TEST_SH || 'sh', [], {
      cwd: dir, input: 'export PATH=".:$PATH"\n' + command, encoding: 'utf8',
      env: { ...process.env, FAIL_ENROLL: fail },
    });
  }
  const failed = run('yes');
  assert.equal(failed.status, 1, failed.error || failed.stderr);
  assert.equal(fs.existsSync(path.join(dir, 'started')), false);
  const success = run('no');
  assert.equal(success.status, 0, success.error || success.stderr);
  const args = fs.readFileSync(path.join(dir, 'started'), 'utf8');
  assert.match(args, /--publish 29451:8443\/tcp/);
  assert.ok(args.includes('-target exit.example.test:17442'));
  assert.ok(!args.includes('test-token'));
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
