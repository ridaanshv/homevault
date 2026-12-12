'use strict';

// Category A (sessions): replay after logout, expired cookies, tampering, password change.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createSandbox, defineIntegrityTest } = require('./harness');
const { hashPassword } = require('../../src/auth');

const PORT = 3102;
const DAY = 24 * 60 * 60 * 1000;

test('[A3] Cookie replay after logout is rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A3' });
  try {
    const { cookie } = await sb.login();
    const before = await sb.request('/api/roots', { cookie });
    const logout = await sb.request('/auth/logout', { method: 'POST', csrf: true, cookie });
    const replay = await sb.request('/api/roots', { cookie });
    t.diagnostic(`before logout: ${before.status}; logout: ${logout.status}; replay old cookie: ${replay.status} ${replay.text.slice(0, 80)}`);
    assert.equal(before.status, 200);
    assert.equal(replay.status, 401, `attack worked: logged-out cookie still returns ${replay.status}`);
  } finally {
    await sb.close();
  }
});

test('[A4a] Expired cookie (issued 8 days ago, maxAge is 7 days) is rejected server-side', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A4a' });
  try {
    // Equivalent to replaying a genuinely captured 8-day-old cookie: same fields the server
    // sets at login, signed with this sandbox's throwaway secret.
    const cookie = sb.forgeCookie({ authenticated: true, pwdFp: sb.passwordFingerprint(), iat: Date.now() - 8 * DAY });
    const res = await sb.request('/api/roots', { cookie });
    t.diagnostic(`8-day-old session -> ${res.status} ${res.text.slice(0, 80)}`);
    assert.equal(res.status, 401, `attack worked: expired session accepted (${res.status})`);
  } finally {
    await sb.close();
  }
});

test('[A4b] Session without an issue time (iat) is rejected', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A4b' });
  try {
    const cookie = sb.forgeCookie({ authenticated: true, pwdFp: sb.passwordFingerprint() });
    const res = await sb.request('/api/roots', { cookie });
    t.diagnostic(`session without iat -> ${res.status}`);
    assert.equal(res.status, 401, `attack worked: session with no iat accepted (${res.status})`);
  } finally {
    await sb.close();
  }
});

test('[A6] Tampered, truncated, unsigned and wrong-key cookies rejected; cookie flags set', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A6' });
  try {
    const { cookie, setCookie } = await sb.login();
    const sig = /hv_session\.sig=([^;]+)/.exec(cookie)[1];
    const forgedValue = Buffer.from(JSON.stringify({ authenticated: true, pwdFp: 'x', iat: Date.now() })).toString('base64');
    const wrongKey = (() => {
      const s = crypto.createHmac('sha1', 'attacker-guess-secret').update(`hv_session=${forgedValue}`).digest('base64')
        .replace(/\/|\+|=/g, (x) => ({ '/': '_', '+': '-', '=': '' })[x]);
      return `hv_session=${forgedValue}; hv_session.sig=${s}`;
    })();
    const cases = {
      tamperedPayload: `hv_session=${forgedValue}; hv_session.sig=${sig}`,
      truncatedSig: cookie.replace(sig, sig.slice(0, 10)),
      unsigned: cookie.split(';')[0],
      wrongKey,
      garbage: 'hv_session=%%%%; hv_session.sig=AAAA'
    };
    const out = {};
    for (const [k, c] of Object.entries(cases)) out[k] = (await sb.request('/api/roots', { cookie: c })).status;
    const flags = setCookie.join(' | ');
    t.diagnostic(`statuses: ${JSON.stringify(out)}`);
    t.diagnostic(`Set-Cookie: ${flags.replace(/hv_session(\.sig)?=[^;]+/g, 'hv_session$1=<redacted>')}`);
    for (const [k, s] of Object.entries(out)) assert.equal(s, 401, `${k} accepted (${s})`);
    assert.match(flags, /httponly/i);
    assert.match(flags, /secure/i);
    assert.match(flags, /samesite=lax/i);
  } finally {
    await sb.close();
  }
});

test('[A5] Old cookie rejected after the password is changed', async (t) => {
  const sb = await createSandbox({ port: PORT, label: 'A5' });
  try {
    const { cookie } = await sb.login();
    const newPassword = `changed-${crypto.randomBytes(4).toString('hex')}`;
    await sb.restart({ PASSWORD_HASH: hashPassword(newPassword) });
    const replay = await sb.request('/api/roots', { cookie });
    const fresh = await sb.login(newPassword);
    t.diagnostic(`old cookie after password change: ${replay.status}; new password login: ${fresh.res.status}`);
    assert.equal(replay.status, 401);
    assert.equal(fresh.res.status, 200);
  } finally {
    await sb.close();
  }
});

defineIntegrityTest(test);
