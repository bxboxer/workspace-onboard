#!/usr/bin/env node
// workspace-onboard: create Google Workspace users and hand them a first sign-in, with a read-back after every write.
//
// It talks to the Admin SDK Directory API as a Workspace admin through a service account with domain-wide
// delegation for ONE scope, admin.directory.user. That scope can create, rename, suspend and reset users; it cannot
// read anyone's mail. No dependencies: Node 18+ signs the service account's token itself.
//
//   workspace-onboard check                                   list users through the delegation (proves the grant)
//   workspace-onboard read <email>                            one user, fresh from Google, as JSON
//   workspace-onboard create <email> --first F --last L       plan; add --live to create (a new paid seat)
//   workspace-onboard welcome <email> --to <personal> [--cc a,b] [--org Name] [--from you@x] [--out file.eml]
//                                                             plan, and write a preview .eml; add --live to set a
//                                                             temporary password (changed at first sign-in) and
//                                                             write the real welcome .eml for you to send
//
// Exit 0 ok, 1 a failure, 2 could not check. The password is never printed: it goes into the .eml only, mode 0600.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const SCOPE = 'https://www.googleapis.com/auth/admin.directory.user';
const API = 'https://admin.googleapis.com/admin/directory/v1';

const argv = process.argv.slice(2);
const cmd = argv[0];
const pos = argv[1];
const arg = (n) => { const i = argv.indexOf(`--${n}`); return i > -1 ? argv[i + 1] : null; };
const has = (n) => argv.includes(`--${n}`);

const ok = (m) => console.log(`ok    ${m}`);
const fail = (m, fix) => { console.log(`FAIL  ${m}${fix ? `\n      fix: ${fix}` : ''}`); process.exitCode = 1; };
const cannot = (m, fix) => { console.log(`--    ${m}${fix ? `\n      fix: ${fix}` : ''}`); if (process.exitCode !== 1) process.exitCode = 2; };

class Unchecked extends Error {}

// ─── Credentials ────────────────────────────────────────────────────────────

function serviceAccount() {
  const file = process.env.GWS_SA_KEY_FILE;
  const b64 = process.env.GWS_SA_KEY_BASE64;
  if (!file && !b64) throw new Unchecked('no service account key: set GWS_SA_KEY_FILE (a path) or GWS_SA_KEY_BASE64');
  const key = JSON.parse(file ? fs.readFileSync(file, 'utf8') : Buffer.from(b64, 'base64').toString('utf8'));
  if (!key.client_email || !key.private_key) throw new Unchecked('the key has no client_email or private_key: it is not a service account JSON key');
  if (!process.env.GWS_ADMIN) throw new Unchecked('GWS_ADMIN is not set: the Workspace admin address the service account acts as');
  return key;
}

const b64url = (b) => Buffer.from(b).toString('base64url');

let token = null;
async function accessToken() {
  if (token && token.exp > Date.now() + 60_000) return token.value;
  const key = serviceAccount();
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({ iss: key.client_email, sub: process.env.GWS_ADMIN, scope: SCOPE, aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const sig = crypto.createSign('RSA-SHA256').update(`${head}.${claims}`).sign(key.private_key, 'base64url');
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${head}.${claims}.${sig}` }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    // unauthorized_client: the delegation is not granted (or not for this exact scope). Nothing was checked.
    if (body.error === 'unauthorized_client') throw new Unchecked(`delegation not granted for ${key.client_email} (${body.error_description || body.error}); grant client id ${key.client_id} the scope ${SCOPE} in admin.google.com > Security > API controls > Domain-wide delegation`);
    throw new Error(`token refused: ${body.error_description || body.error || res.status}`);
  }
  token = { value: body.access_token, exp: Date.now() + body.expires_in * 1000 };
  return token.value;
}

async function dir(p, init = {}) {
  const res = await fetch(`${API}${p}`, {
    ...init,
    headers: { Authorization: `Bearer ${await accessToken()}`, 'Content-Type': 'application/json' },
    body: init.body ? JSON.stringify(init.body) : undefined,
  });
  const body = res.status === 204 ? null : await res.json().catch(() => null);
  if (!res.ok) {
    const e = new Error(body?.error?.message || `HTTP ${res.status}`);
    e.status = res.status;
    throw e;
  }
  return body;
}

const getUser = (email, fields = 'primaryEmail,name,suspended,lastLoginTime,changePasswordAtNextLogin,orgUnitPath,isAdmin') =>
  dir(`/users/${encodeURIComponent(email)}?fields=${fields}`);

// A just-created or just-changed user can read back stale or 404 for a few seconds. Poll until the state we wrote
// is the state Google reports, or give up and say so: the write's own 200 is never the proof.
async function settle(email, done, tries = 10) {
  for (let i = 0; i < tries; i += 1) {
    const u = await getUser(email).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    if (u && done(u)) return u;
    await new Promise((r) => setTimeout(r, 2000));
  }
  return null;
}

// Letters and digits a person can type from an email without confusing 0/O or 1/l.
function tempPassword() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  return Array.from(crypto.randomBytes(16), (b) => A[b % A.length]).join('');
}

// ─── Commands ───────────────────────────────────────────────────────────────

async function check() {
  const domains = (process.env.GWS_DOMAINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const scopes = domains.length ? domains.map((d) => `domain=${d}`) : ['customer=my_customer'];
  let n = 0;
  for (const q of scopes) n += ((await dir(`/users?${q}&maxResults=500&fields=users(primaryEmail)`)).users ?? []).length;
  if (n === 0) return cannot('the delegation answered but listed 0 users: a Workspace has at least its admin, so this read is wrong', 'check GWS_DOMAINS and GWS_ADMIN');
  ok(`the delegation answers: ${n} users in ${domains.length ? domains.join(', ') : 'the whole customer'}`);
}

async function read() {
  if (!pos) return fail('usage: workspace-onboard read <email>');
  console.log(JSON.stringify(await getUser(pos.toLowerCase()), null, 2));
}

async function create() {
  const email = String(pos || '').toLowerCase();
  const [first, last] = [arg('first'), arg('last')];
  if (!email.includes('@') || !first || !last) return fail('usage: workspace-onboard create <email> --first <name> --last <name> [--live]');
  const existing = await getUser(email, 'primaryEmail').catch((e) => (e.status === 404 ? null : Promise.reject(e)));
  if (existing) return fail(`${email} already exists`, `workspace-onboard read ${email}`);
  if (!has('live')) return console.log(`plan: create ${email} (${first} ${last}), a new paid seat; --live to do it`);
  // A random password nobody sees; `welcome` replaces it with the one that is handed over.
  await dir('/users', { method: 'POST', body: { primaryEmail: email, name: { givenName: first, familyName: last }, password: tempPassword() + tempPassword(), changePasswordAtNextLogin: true } });
  const back = await settle(email, (u) => u.primaryEmail.toLowerCase() === email);
  if (!back) return cannot(`created, but ${email} did not read back within 20 seconds`, `workspace-onboard read ${email} in a minute`);
  ok(`read back fresh: ${back.primaryEmail}, ${back.name?.fullName}, ${back.suspended ? 'SUSPENDED' : 'active'}, ${back.orgUnitPath}`);
}

function eml({ from, to, cc, subject, text }) {
  const enc = (s) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${Buffer.from(s).toString('base64')}?=`);
  return [
    ...(from ? [`From: ${from}`] : []),
    `To: ${to}`,
    ...(cc.length ? [`Cc: ${cc.join(', ')}`] : []),
    `Subject: ${enc(subject)}`,
    'X-Unsent: 1', // Outlook and Apple Mail open this as a draft ready to send
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    text,
  ].join('\r\n');
}

async function welcome() {
  const email = String(pos || '').toLowerCase();
  const to = arg('to');
  const cc = (arg('cc') || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!email.includes('@') || !to) return fail('usage: workspace-onboard welcome <email> --to <their personal address> [--cc a,b] [--org Name] [--live]');
  const u = await getUser(email);
  if (u.isAdmin) return fail(`${email} is a Workspace administrator: reset it in admin.google.com, not from a script`);
  ok(`${u.primaryEmail}: ${u.name?.fullName}, ${u.suspended ? 'SUSPENDED' : 'active'}, last sign-in ${u.lastLoginTime?.startsWith('1970') ? 'never' : u.lastLoginTime}`);
  const live = has('live');
  const password = live ? tempPassword() : '(set when run with --live)';
  const org = arg('org') || email.split('@')[1];
  const first = u.name?.givenName || '';
  const text = [
    `Hi ${first},`,
    '',
    `Your ${org} email account is ready:`,
    '',
    `  Email address:       ${email}`,
    `  Temporary password:  ${password}`,
    '  Sign in at:          https://mail.google.com',
    '',
    'Google will ask you to choose your own password the first time you sign in, so the one above works only once.',
    '',
    'If anything gives you trouble signing in, reply here.',
    '',
    'Thanks,',
  ].join('\n');
  const out = path.resolve(arg('out') || `welcome-${email.split('@')[0]}${live ? '' : '-preview'}.eml`);
  if (live) {
    await dir(`/users/${encodeURIComponent(email)}`, { method: 'PUT', body: { password, changePasswordAtNextLogin: true, suspended: false } });
    const back = await settle(email, (x) => x.changePasswordAtNextLogin && !x.suspended);
    if (!back) return fail('the password was set, but Google does not read back "active, change at next sign-in" after 20 seconds', `workspace-onboard read ${email}`);
    ok('read back fresh: active, change password at next sign-in');
  }
  fs.writeFileSync(out, eml({ from: arg('from'), to, cc, subject: `Your ${org} email account: ${email}`, text }), { mode: 0o600 });
  const written = fs.readFileSync(out, 'utf8');
  if (!written.includes(`To: ${to}`) || !written.includes(email)) return fail(`${out} did not read back with the recipient and address in it`);
  ok(`${live ? 'welcome' : 'preview'} written to ${out} (mode 0600): to ${to}${cc.length ? `, cc ${cc.join(', ')}` : ''}`);
  if (live) console.log('      send it from your mail client, then delete the file: it holds the temporary password');
  else console.log(`\nplan: set a temporary password on ${email} and write the welcome for ${to}; --live to do it`);
}

const COMMANDS = { check, read, create, welcome };
try {
  if (!COMMANDS[cmd]) {
    console.log('usage: workspace-onboard check | read <email> | create <email> --first F --last L [--live] | welcome <email> --to <personal> [--cc a,b] [--org Name] [--from you@x] [--out f.eml] [--live]');
    process.exitCode = cmd ? 1 : 0;
  } else await COMMANDS[cmd]();
} catch (e) {
  if (e instanceof Unchecked) cannot(e.message);
  else if (/fetch failed|ENOTFOUND|ECONN|timed? ?out/i.test(e.message)) cannot(`could not reach Google: ${e.message}`, 'check the network and retry');
  else fail(e.message);
}
