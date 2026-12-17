// PasskeyPay demo — SOFTWARE-EMULATED passkey (not a hardware authenticator).
// A P-256 key is generated in this script and signs WebAuthn-format assertions
// (authenticatorData + clientDataJSON) exactly the way a real passkey would. The sponsor Worker
// pays all fees; the "user" account is a contract and never holds a classic Stellar account.
import crypto from 'node:crypto';
import fs from 'node:fs';

const BASE = process.env.SPONSOR_URL || 'https://passkey-sponsored-pay.pinnaclefi-app.workers.dev';
const RP_ID = new URL(BASE).hostname;
const RECIPIENT = process.env.RECIPIENT || 'GBYWT2AYYAGJOXGI5HPCS3DM5VM5DTJAPBR4QDOSVU3Z2F2IZFLDXG52';
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

const b64u = (b) => Buffer.from(b).toString('base64url');
const hex = (b) => Buffer.from(b).toString('hex');
async function api(path, body) {
  const r = await fetch(BASE + path, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {});
  const j = await r.json();
  return { status: r.status, ...j };
}

class SoftPasskey {
  constructor() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.priv = privateKey;
    const jwk = publicKey.export({ format: 'jwk' });
    this.pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  }
  /** Produce a WebAuthn assertion for `challenge` (32 bytes). Options let us forge bad ones. */
  assert(challenge, { flags = 0x05, type = 'webauthn.get', rpId = RP_ID, highS = false, rawSig = true } = {}) {
    const authData = Buffer.concat([crypto.createHash('sha256').update(rpId).digest(), Buffer.from([flags]), Buffer.from([0, 0, 0, 1])]);
    const clientDataJSON = Buffer.from(`{"type":"${type}","challenge":"${b64u(challenge)}","origin":"https://${RP_ID}","crossOrigin":false}`);
    const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJSON).digest()]);
    const der = crypto.sign('sha256', signed, this.priv);
    // DER -> raw r||s
    const rl = der[3]; let r = der.subarray(4, 4 + rl); const sl = der[5 + rl]; let s = der.subarray(6 + rl, 6 + rl + sl);
    let sv = BigInt('0x' + hex(s));
    if (highS) { if (sv <= N / 2n) sv = N - sv; } else if (sv > N / 2n) sv = N - sv;
    const raw = Buffer.alloc(64);
    Buffer.from(r.subarray(r[0] === 0 ? 1 : 0)).copy(raw, 32 - (r.length - (r[0] === 0 ? 1 : 0)));
    Buffer.from(sv.toString(16).padStart(64, '0'), 'hex').copy(raw, 32);
    return { publicKey: hex(this.pub), authenticatorData: b64u(authData), clientDataJSON: b64u(clientDataJSON), signature: b64u(raw) };
  }
}

const results = [];
function record(label, r) {
  const line = r.hash ? `ALLOWED  ${label}  tx ${r.hash}` : r.blocked ? `BLOCKED  ${label}  -> ${r.reason} (#${r.code})` : `OTHER    ${label}  ${r.status} ${r.error ?? ''} ${r.detail ?? ''}`;
  console.log(line);
  results.push({ label, outcome: r.hash ? 'ALLOWED' : r.blocked ? 'BLOCKED' : 'OTHER', hash: r.hash, ledger: r.ledger, code: r.code, reason: r.reason, error: r.error, detail: r.detail });
}

// One attempt: prepare (server simulates + returns the challenge), sign, submit.
async function attempt(account, action, key, opts, mutate) {
  const prep = await api('/api/prepare', { account, ...action });
  if (!prep.challenge) return { status: prep.status, error: prep.error, detail: prep.detail };
  let challenge = Buffer.from(prep.challengeHex, 'hex');
  if (opts?.signChallengeOf) challenge = opts.signChallengeOf;
  const signature = key.assert(challenge, opts);
  if (mutate) mutate(signature);
  return api('/api/submit', { account, ...action, authEntry: prep.authEntry, signature });
}

const cfg = await api('/api/config');
console.log('Software-emulated passkey demo against', BASE, '(rpId', cfg.rpId + ', sponsor', cfg.sponsor + ')');
const key = new SoftPasskey();
const created = await api('/api/create', { publicKey: hex(key.pub) });
if (!created.account) { console.error('create failed', created); process.exit(1); }
const account = created.account;
console.log('account', account, '\ndeploy tx', created.deployTx, '\nwelcome tx', created.welcomeTx);
const bal0 = await api('/api/balance?account=' + account);
console.log('balance before:', bal0.xlm, 'XLM (the owner holds no classic account and pays no fees)');

const xfer = (xlm) => ({ to: RECIPIENT, xlm });
record('1. 1 XLM transfer, valid passkey assertion', await attempt(account, xfer(1), key));

const other = new SoftPasskey();
record('2. signed by a passkey that is not registered', await attempt(account, xfer(1), other));
record('3. assertion signed for a different challenge', await attempt(account, xfer(1), key, { signChallengeOf: crypto.randomBytes(32) }));
record('4. clientData type is webauthn.create', await attempt(account, xfer(1), key, { type: 'webauthn.create' }));
record('5. user-presence flag missing (flags=0x04)', await attempt(account, xfer(1), key, { flags: 0x04 }));
record('6. user-verification flag missing (flags=0x01)', await attempt(account, xfer(1), key, { flags: 0x01 }));
record('7. high-S signature', await attempt(account, xfer(1), key, { highS: true }));
record('8. assertion for a different website (rpId)', await attempt(account, xfer(1), key, { rpId: 'evil.example' }));

// replay: re-submit the exact signed entry of a successful payment
{
  const act = xfer(1);
  const prep = await api('/api/prepare', { account, ...act });
  const signature = key.assert(Buffer.from(prep.challengeHex, 'hex'));
  const body = { account, ...act, authEntry: prep.authEntry, signature };
  const first = await api('/api/submit', body);
  record('9a. fresh payment (1 XLM)', first);
  record('9b. replay of the same signed payment', await api('/api/submit', body));
}

// recovery: add a second passkey with the first, then the second can pay
const second = new SoftPasskey();
record('10. add second passkey (approved by first)', await attempt(account, { action: 'add_passkey', publicKey: hex(second.pub) }, key));
record('11. payment signed by the SECOND passkey', await attempt(account, xfer(1), second));
record('12. remove first passkey (approved by second)', await attempt(account, { action: 'remove_passkey', publicKey: hex(key.pub) }, second));
record('13. old (removed) passkey tries to pay', await attempt(account, xfer(1), key));

const bal1 = await api('/api/balance?account=' + account);
console.log('balance after:', bal1.xlm, 'XLM');
fs.writeFileSync(new URL('./results.json', import.meta.url), JSON.stringify({
  note: 'SOFTWARE-EMULATED passkey (P-256 key generated in the script), not a hardware authenticator',
  worker: BASE, ranAt: new Date().toISOString(), account, deployTx: created.deployTx, welcomeTx: created.welcomeTx,
  balanceBefore: bal0.xlm, balanceAfter: bal1.xlm, results,
}, null, 2));
