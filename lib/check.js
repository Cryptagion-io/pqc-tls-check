'use strict';
// pqc-tls-check: does a TLS server accept hybrid post-quantum key exchange (ML-KEM)?
//
// Three handshakes per target, each on its own connection:
//   1. modern  : hybrid + classical groups offered -> protocol, cipher, group, certificate
//   2. hybrid  : ONLY hybrid groups offered (TLS 1.3) -> is ML-KEM accepted?
//   3. legacy  : ONLY TLS 1.0 / 1.1 offered -> are deprecated protocols still accepted?
//
// Direct TLS (HTTPS, IMAPS, ...) or SMTP with STARTTLS. No application data is sent:
// for SMTP the session is EHLO, STARTTLS, handshake, QUIT. No dependency; needs a
// Node.js build linked to OpenSSL 3.5 or later (Node 24+) for the ML-KEM groups.
const net = require('net');
const tls = require('tls');
const dns = require('dns');

function canUse(opts) {
  try { tls.createSecureContext(opts); return true; } catch { return false; }
}
const HYBRID_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'].filter((g) => canUse({ ecdhCurve: g }));
const CLASSICAL_GROUPS = ['X25519', 'P-256', 'P-384'].filter((g) => canUse({ ecdhCurve: g }));
const LEGACY_OPTS = { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' };
const LEGACY_SUPPORTED = canUse(LEGACY_OPTS);
// OpenSSL / Node report some groups under other names.
const GROUP_NAMES = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' };

function groupName(sock) {
  const k = sock.getEphemeralKeyInfo && sock.getEphemeralKeyInfo();
  if (!k || !k.name) return null;
  return GROUP_NAMES[k.name] || k.name;
}

function dnField(dn, key) {
  if (dn && typeof dn === 'object') return dn[key] || null;
  const m = String(dn || '').split('\n').map((l) => l.trim()).find((l) => l.startsWith(key + '='));
  return m ? m.slice(key.length + 1) : null;
}

function describeCert(sock, host) {
  const x = sock.getPeerX509Certificate && sock.getPeerX509Certificate();
  if (!x) return null;
  const kt = x.publicKey.asymmetricKeyType || 'unknown';
  const kd = x.publicKey.asymmetricKeyDetails || {};
  let keyType = kt, keySize = null;
  if (kt === 'rsa' || kt === 'rsa-pss') { keyType = 'RSA'; keySize = kd.modulusLength || null; }
  else if (kt === 'ec') { keyType = 'ECDSA'; keySize = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' }[kd.namedCurve] || kd.namedCurve || null; }
  else if (/^ml-dsa/i.test(kt)) keyType = kt.toUpperCase();
  const from = x.validFromDate || new Date(x.validFrom);
  const to = x.validToDate || new Date(x.validTo);
  let nameMatch = null;
  try { nameMatch = !x.checkHost || x.checkHost(host) !== undefined; } catch { nameMatch = null; }
  return {
    subject_cn: dnField(x.subject, 'CN'),
    issuer_o: dnField(x.issuer, 'O'),
    issuer_cn: dnField(x.issuer, 'CN'),
    issuer_c: dnField(x.issuer, 'C'),
    key_type: keyType,
    key_size: keySize,
    signature_algorithm: x.signatureAlgorithm || null,
    valid_from: from.toISOString(),
    valid_to: to.toISOString(),
    lifetime_days: Math.round((to - from) / 86400000),
    expired: to.getTime() < Date.now(),
    trusted: sock.authorized === true,
    trust_error: sock.authorized ? null : String(sock.authorizationError || 'unknown'),
    name_match: nameMatch,
  };
}

// SMTP up to the point where TLS starts. Resolves with the plain socket, rejects with
// an Error whose .code is one of: timeout, connect_failed, smtp_rejected, no_starttls.
function smtpStartTls(ip, port, ehloName, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: ip, port });
    let buf = '', step = 'banner', lines = [], settled = false;
    const fail = (code, detail) => {
      if (settled) return; settled = true; clearTimeout(timer);
      sock.destroy();
      const e = new Error(detail || code); e.code = code; reject(e);
    };
    const timer = setTimeout(() => fail('timeout'), timeoutMs);
    sock.on('error', (e) => fail(e && /ETIMEDOUT/.test(e.code) ? 'timeout' : 'connect_failed', e && e.code));
    sock.on('close', () => fail('connect_failed', 'closed'));
    sock.on('data', (chunk) => {
      buf += chunk.toString('latin1');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, ''); buf = buf.slice(i + 1);
        lines.push(line);
        if (!/^\d{3} /.test(line) && !/^\d{3}$/.test(line)) continue; // continuation line
        const code = Number(line.slice(0, 3)), reply = lines; lines = [];
        if (step === 'banner') {
          if (code !== 220) return fail('smtp_rejected', line.slice(0, 120));
          step = 'ehlo'; sock.write(`EHLO ${ehloName}\r\n`);
        } else if (step === 'ehlo') {
          if (code !== 250) return fail('smtp_rejected', line.slice(0, 120));
          if (!reply.some((l) => /^250[ -]STARTTLS\b/i.test(l))) {
            sock.write('QUIT\r\n'); return fail('no_starttls');
          }
          step = 'starttls'; sock.write('STARTTLS\r\n');
        } else if (step === 'starttls') {
          if (code !== 220) return fail('no_starttls', line.slice(0, 120));
          settled = true; clearTimeout(timer);
          sock.removeAllListeners('data'); sock.removeAllListeners('close'); sock.removeAllListeners('error');
          return resolve(sock);
        }
      }
    });
  });
}

// One TLS handshake; resolves with { ok, ...inspect(sock) } or { ok: false, error }.
async function handshake(target, opts, inspect) {
  const { ip, host, port, starttls, timeoutMs, ehloName } = target;
  let raw = null;
  if (starttls === 'smtp') {
    try { raw = await smtpStartTls(ip, port, ehloName, timeoutMs); }
    catch (e) { return { ok: false, error: e.code || 'connect_failed', detail: e.message }; }
  }
  return new Promise((resolve) => {
    let done = false, sock;
    const finish = (r) => {
      if (done) return; done = true; clearTimeout(timer);
      if (sock) {
        if (r.ok && starttls === 'smtp') { try { sock.write('QUIT\r\n'); } catch {} sock.end(); setTimeout(() => sock.destroy(), 500); }
        else sock.destroy();
      }
      if (raw && !r.ok) raw.destroy();
      resolve(r);
    };
    const timer = setTimeout(() => finish({ ok: false, error: 'timeout' }), timeoutMs);
    const base = { servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, ...opts };
    try {
      sock = tls.connect(raw ? { socket: raw, ...base } : { host: ip, port, ...base }, () => {
        let info = null;
        try { info = inspect(sock); } catch {}
        finish(info ? { ok: true, ...info } : { ok: false, error: 'tls_failed' });
      });
      sock.on('error', (e) => finish({ ok: false, error: e && e.code === 'ETIMEDOUT' ? 'timeout' : 'tls_failed' }));
      sock.on('close', () => finish({ ok: false, error: 'tls_failed' }));
    } catch { finish({ ok: false, error: 'tls_failed' }); }
  });
}

async function resolveIp(host) {
  if (net.isIP(host)) return host;
  const addrs = await dns.promises.lookup(host, { all: true, verbatim: true });
  return (addrs.find((a) => a.family === 4) || addrs[0]).address;
}

/**
 * Check one TLS endpoint.
 * @param {object} o
 * @param {string} o.host       hostname (or IP address)
 * @param {number} [o.port]     default 443, or 25 with starttls 'smtp'
 * @param {string} [o.ip]       connect to this address instead of resolving host
 * @param {'smtp'|null} [o.starttls]
 * @param {number} [o.timeoutMs] per step, default 10000 (SMTP greetings can be slow)
 * @param {string} [o.ehloName] name sent in EHLO, default "pqc-tls-check.invalid"
 * @param {boolean} [o.legacy]  also test TLS 1.0 / 1.1, default true
 */
async function check(o) {
  const starttls = o.starttls || null;
  const target = {
    host: o.host,
    port: o.port || (starttls === 'smtp' ? 25 : 443),
    starttls,
    timeoutMs: o.timeoutMs || 10000,
    ehloName: o.ehloName || 'pqc-tls-check.invalid',
  };
  const out = { host: target.host, port: target.port, starttls, checked_at: new Date().toISOString(),
    runtime: { node: process.version, openssl: process.versions.openssl, mlkem: HYBRID_GROUPS.length > 0 } };
  try { target.ip = o.ip || await resolveIp(target.host); }
  catch { return { ...out, ok: false, error: 'dns_failed' }; }
  out.ip = target.ip;
  // Sequential: mail servers often limit parallel connections from one client.
  const modernGroups = [...HYBRID_GROUPS.slice(0, 1), ...CLASSICAL_GROUPS].join(':');
  const modern = await handshake(target, { ecdhCurve: modernGroups }, (s) => ({
    protocol: s.getProtocol(),
    cipher: (s.getCipher() || {}).standardName || (s.getCipher() || {}).name || null,
    group: groupName(s),
    cert: describeCert(s, target.host),
  }));
  if (!modern.ok) return { ...out, ok: false, error: modern.error, detail: modern.detail };
  let pq;
  if (HYBRID_GROUPS.includes(modern.group)) pq = { status: 'yes', group: modern.group };
  else if (!HYBRID_GROUPS.length) pq = { status: 'not_tested', group: null };
  else {
    const h = await handshake(target, { ecdhCurve: HYBRID_GROUPS.join(':'), minVersion: 'TLSv1.3' }, (s) => ({ group: groupName(s) }));
    if (h.ok && HYBRID_GROUPS.includes(h.group)) pq = { status: 'yes', group: h.group };
    else if (h.ok || h.error === 'timeout' || (starttls && h.error !== 'tls_failed')) pq = { status: 'unknown', group: null };
    else pq = { status: 'no', group: null };
  }
  let legacy = { status: 'not_tested', protocol: null };
  if (o.legacy !== false && LEGACY_SUPPORTED) {
    const l = await handshake(target, LEGACY_OPTS, (s) => ({ protocol: s.getProtocol() }));
    if (l.ok && /^TLSv1(\.1)?$/.test(l.protocol)) legacy = { status: 'accepted', protocol: l.protocol };
    else if (l.ok || l.error === 'timeout' || (starttls && l.error !== 'tls_failed')) legacy = { status: 'unknown', protocol: null };
    else legacy = { status: 'refused', protocol: null };
  }
  return {
    ...out,
    ok: true,
    tls: { protocol: modern.protocol, cipher: modern.cipher, group: modern.group },
    pq_kex: pq,
    legacy_protocols: legacy,
    cert: modern.cert,
  };
}

module.exports = { check, HYBRID_GROUPS, CLASSICAL_GROUPS, LEGACY_SUPPORTED };
