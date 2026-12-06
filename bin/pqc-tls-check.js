#!/usr/bin/env node
'use strict';
// Command-line interface of pqc-tls-check. Run with --help.
const { check, HYBRID_GROUPS, LEGACY_SUPPORTED } = require('../lib/check.js');
const { version } = require('../package.json');

const HELP = `pqc-tls-check ${version}: does a TLS server accept post-quantum (hybrid ML-KEM) key exchange?

Usage: pqc-tls-check [options] <host[:port]>...

Options:
  --smtp             SMTP with STARTTLS (default port 25)
  --json             print the full results as JSON
  --markdown         print a Markdown table
  --summary <file>   also append the Markdown table to this file (GitHub job summary)
  --require-hybrid   exit with code 1 if a target does not accept hybrid ML-KEM
  --fail-on-legacy   exit with code 1 if a target still accepts TLS 1.0 or 1.1
  --no-legacy        skip the TLS 1.0 / 1.1 test
  --timeout <ms>     per-step timeout, default 10000
  --ipv6 / --ipv4    connect over this address family only
  -v, --version      print the version
  -h, --help         print this help

Exit codes: 0 all checks passed, 1 a requirement failed (or a target could not be
checked), 2 usage or runtime error.

Each target gets up to three TLS handshakes (modern offer, hybrid ML-KEM only,
TLS 1.0/1.1 only). No HTTP request is sent; for SMTP no message is sent.
Needs Node.js 24 or later (OpenSSL 3.5) for ML-KEM.
More: https://www.cryptagion.io/tls-quantum-checker`;

function parseArgs(argv) {
  const o = { targets: [], smtp: false, json: false, markdown: false, requireHybrid: false, failOnLegacy: false, legacy: true, timeout: 10000, family: 0 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (a === '--smtp') o.smtp = true;
    else if (a === '--json') o.json = true;
    else if (a === '--markdown') o.markdown = true;
    else if (a === '--summary') { o.summary = argv[++i]; if (!o.summary) throw new Error('--summary needs a file path'); }
    else if (a === '--require-hybrid') o.requireHybrid = true;
    else if (a === '--fail-on-legacy') o.failOnLegacy = true;
    else if (a === '--no-legacy') o.legacy = false;
    else if (a === '--ipv6') o.family = 6;
    else if (a === '--ipv4') o.family = 4;
    else if (a === '--timeout') { o.timeout = Number(argv[++i]); if (!(o.timeout > 0)) throw new Error('--timeout needs a number of milliseconds'); }
    else if (a.startsWith('-')) throw new Error(`unknown option ${a}`);
    else o.targets.push(...a.split(/[\s,]+/).filter(Boolean));
  }
  return o;
}

function splitTarget(t) {
  t = t.replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '');
  const v6 = /^\[([0-9a-f:.]+)\](?::(\d+))?$/i.exec(t);
  if (v6) return { host: v6[1], port: v6[2] ? Number(v6[2]) : undefined };
  const m = /^([^:]+)(?::(\d+))?$/.exec(t);
  if (!m) throw new Error(`cannot read target "${t}"`);
  return { host: m[1].toLowerCase(), port: m[2] ? Number(m[2]) : undefined };
}

async function pickIp(host, family) {
  if (!family) return undefined;
  const dns = require('dns');
  const r = await dns.promises.lookup(host, { family });
  return r.address;
}

function verdict(r, o) {
  const problems = [];
  if (!r.ok) problems.push(`not checked (${r.error})`);
  else {
    if (o.requireHybrid && r.pq_kex.status !== 'yes') problems.push('no hybrid ML-KEM');
    if (o.failOnLegacy && r.legacy_protocols.status === 'accepted') problems.push(`accepts ${r.legacy_protocols.protocol}`);
  }
  return problems;
}

const PQ_TEXT = { yes: 'yes', no: 'no', unknown: 'unknown', not_tested: 'not tested' };

function line(r) {
  const t = `${r.host}:${r.port}${r.starttls ? ' (STARTTLS)' : ''}`;
  if (!r.ok) return `${t}\n  error: ${r.error}${r.detail && r.detail !== r.error ? ` (${r.detail})` : ''}`;
  const c = r.cert || {};
  const key = c.key_type ? `${c.key_type}${c.key_size ? ' ' + c.key_size : ''}` : 'unknown';
  return [
    t,
    `  hybrid ML-KEM : ${PQ_TEXT[r.pq_kex.status]}${r.pq_kex.group ? ` (${r.pq_kex.group})` : ''}`,
    `  negotiated    : ${r.tls.protocol}, ${r.tls.group || 'unknown group'}, ${r.tls.cipher || ''}`,
    `  TLS 1.0/1.1   : ${r.legacy_protocols.status}${r.legacy_protocols.protocol ? ` (${r.legacy_protocols.protocol})` : ''}`,
    `  certificate   : ${key}, ${c.signature_algorithm || ''}, issuer ${c.issuer_o || c.issuer_cn || 'unknown'}, ` +
      `${c.lifetime_days} days, ${c.trusted ? 'trusted' : 'NOT trusted'}${c.name_match === false ? ', name mismatch' : ''}`,
  ].join('\n');
}

function markdown(results, o) {
  const rows = results.map((r) => {
    const p = verdict(r, o);
    const status = p.length ? `❌ ${p.join('; ')}` : '✅';
    if (!r.ok) return `| \`${r.host}:${r.port}\` | – | – | – | – | ${status} |`;
    const c = r.cert || {};
    return `| \`${r.host}:${r.port}\`${r.starttls ? ' STARTTLS' : ''} | ${PQ_TEXT[r.pq_kex.status]} | ${r.tls.protocol}, ${r.tls.group || '?'} | ` +
      `${r.legacy_protocols.status} | ${c.key_type || '?'}${c.key_size ? ' ' + c.key_size : ''} | ${status} |`;
  });
  return ['### Post-quantum TLS check', '',
    '| Target | Hybrid ML-KEM | Negotiated | TLS 1.0/1.1 | Certificate key | Result |',
    '|---|---|---|---|---|---|', ...rows, '',
    `<sub>[pqc-tls-check](https://github.com/Cryptagion-io/pqc-tls-check) ${version}, Node ${process.version}, OpenSSL ${process.versions.openssl}. ` +
    'Public CAs do not issue post-quantum TLS certificates yet, so certificate keys are still classical.</sub>', ''].join('\n');
}

(async () => {
  let o;
  try { o = parseArgs(process.argv.slice(2)); } catch (e) { console.error(e.message); process.exit(2); }
  if (o.version) { console.log(version); return; }
  if (o.help || !o.targets.length) { console.log(HELP); process.exit(o.help ? 0 : 2); }
  if (!HYBRID_GROUPS.length) {
    console.error(`This Node.js (${process.version}, OpenSSL ${process.versions.openssl}) cannot offer ML-KEM. Use Node.js 24 or later.`);
    process.exit(2);
  }
  if (o.legacy && !LEGACY_SUPPORTED && !o.json) console.error('note: this OpenSSL cannot offer TLS 1.0/1.1, that test is skipped');
  const results = [];
  for (const t of o.targets) {
    let target;
    try { target = splitTarget(t); } catch (e) { console.error(e.message); process.exit(2); }
    let ip;
    try { ip = await pickIp(target.host, o.family); } catch { results.push({ host: target.host, port: target.port || (o.smtp ? 25 : 443), ok: false, error: 'dns_failed' }); continue; }
    results.push(await check({ ...target, ip, starttls: o.smtp ? 'smtp' : null, timeoutMs: o.timeout, legacy: o.legacy }));
  }
  if (o.summary) require('fs').appendFileSync(o.summary, markdown(results, o) + '\n');
  if (o.json) console.log(JSON.stringify(results, null, 2));
  else if (o.markdown) console.log(markdown(results, o));
  else console.log(results.map(line).join('\n\n'));
  const failed = results.filter((r) => verdict(r, o).length);
  if (!o.json && !o.markdown && (o.requireHybrid || o.failOnLegacy || failed.some((r) => !r.ok))) {
    console.log(failed.length ? `\n${failed.length} of ${results.length} target(s) failed.` : `\nAll ${results.length} target(s) passed.`);
  }
  process.exit(failed.length ? 1 : 0);
})().catch((e) => { console.error(e && e.stack || e); process.exit(2); });
