'use strict';
// Offline tests of the CLI argument handling, plus one live check when NETWORK=1.
const assert = require('assert');
const { execFileSync } = require('child_process');
const path = require('path');
const CLI = path.join(__dirname, '..', 'bin', 'pqc-tls-check.js');
const run = (args) => { try { return { code: 0, out: execFileSync(process.execPath, [CLI, ...args], { encoding: 'utf8', stdio: 'pipe' }) }; } catch (e) { return { code: e.status, out: e.stdout + e.stderr }; } };

assert.match(run(['--version']).out, /^\d+\.\d+\.\d+/);
assert.strictEqual(run(['--help']).code, 0);
assert.strictEqual(run([]).code, 2);
assert.strictEqual(run(['--bogus']).code, 2);
assert.strictEqual(run(['--timeout', 'x', 'example.com']).code, 2);
console.log('offline tests passed');

if (process.env.NETWORK === '1') {
  const r = run(['--json', '--require-hybrid', 'www.cloudflare.com']);
  const [res] = JSON.parse(r.out);
  assert.strictEqual(res.ok, true);
  assert.strictEqual(res.pq_kex.status, 'yes');
  assert.strictEqual(r.code, 0);
  console.log('live test passed');
}
