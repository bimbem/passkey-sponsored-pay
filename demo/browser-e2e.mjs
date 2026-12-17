// End-to-end test of the REAL browser WebAuthn code path on the LIVE Worker.
// Headless Chrome + CDP "WebAuthn" virtual authenticator (software CTAP2 device built into Chrome).
// This proves navigator.credentials.create/get + our page + Worker + contract work together.
// It is NOT a physical authenticator / Touch ID test.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const URL_ = process.env.APP_URL || 'https://passkey-sponsored-pay.pinnaclefi-app.workers.dev';
const CHROME = process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const RPC = 'https://soroban-testnet.stellar.org';
const RECIPIENT = process.env.RECIPIENT || 'GBYWT2AYYAGJOXGI5HPCS3DM5VM5DTJAPBR4QDOSVU3Z2F2IZFLDXG52';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'pkp-chrome-'));
const proc = spawn(CHROME, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--window-size=1000,900', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const port = await new Promise((resolve, reject) => {
  let buf = '';
  proc.stderr.on('data', (d) => { buf += d; const m = /DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)/.exec(buf); if (m) resolve(m[1]); });
  setTimeout(() => reject(new Error('chrome did not start')), 20000);
});
const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const page = targets.find((t) => t.type === 'page');

class Cdp {
  constructor(u) { this.ws = new WebSocket(u); this.id = 1; this.p = new Map(); }
  async connect() {
    await new Promise((res, rej) => { this.ws.addEventListener('open', res, { once: true }); this.ws.addEventListener('error', rej, { once: true }); });
    this.ws.addEventListener('message', (e) => { const m = JSON.parse(String(e.data)); if (m.id && this.p.has(m.id)) { const { res, rej } = this.p.get(m.id); this.p.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); } });
  }
  send(method, params = {}) { const id = this.id++; return new Promise((res, rej) => { this.p.set(id, { res, rej }); this.ws.send(JSON.stringify({ id, method, params })); }); }
  async js(expr) { const r = await this.send('Runtime.evaluate', { expression: `(async()=>{${expr}})()`, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails).slice(0, 300)); return r.result.value; }
}

const out = { note: 'Headless Chrome + CDP virtual authenticator (software). Not a physical authenticator / Touch ID.', app: URL_, steps: [], hashes: [] };
let exitCode = 0;
try {
  const c = new Cdp(page.webSocketDebuggerUrl); await c.connect();
  await c.send('Page.enable'); await c.send('Runtime.enable');
  await c.send('WebAuthn.enable', { enableUI: false });
  const { authenticatorId } = await c.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
  } });
  await c.send('Page.navigate', { url: URL_ });
  await sleep(3000);
  const logText = () => c.js(`return [...document.querySelectorAll('#log div')].map(d=>d.textContent).join('\\n')`);
  const waitFor = async (re, ms = 90000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { const t = await logText(); if (re.test(t)) return t; await sleep(1500); } throw new Error(`timeout waiting for ${re}\n${await logText()}`); };

  await c.js(`document.getElementById('create').click()`);
  let t = await waitFor(/Wallet ready|Could not create/);
  if (/Could not create/.test(t)) throw new Error('create failed: ' + t);
  const state = JSON.parse(await c.js(`return localStorage.getItem('passkeypay')`));
  out.account = state.account; out.steps.push({ step: 'create wallet', ok: true });
  console.log('wallet', state.account);
  await sleep(2000);
  out.balanceShownAfterCreate = await c.js(`return document.getElementById('bal').textContent`);

  await c.js(`document.getElementById('to').value='${RECIPIENT}'; document.getElementById('amt').value='1'; document.getElementById('send').click()`);
  t = await waitFor(/Sent!|Not sent/);
  if (/Not sent/.test(t)) throw new Error('send failed: ' + t);
  out.steps.push({ step: 'send 1 XLM with passkey', ok: true });

  await c.js(`document.getElementById('addkey').click()`);
  t = await waitFor(/Second passkey added|Could not add/);
  if (/Could not add/.test(t)) throw new Error('add key failed: ' + t);
  out.steps.push({ step: 'add second passkey (approved by first)', ok: true });

  // pay again, signed with the first key, then check credential count in the virtual authenticator
  const { credentials } = await c.send('WebAuthn.getCredentials', { authenticatorId });
  out.virtualAuthenticatorCredentials = credentials.length;
  out.balanceAfter = await c.js(`return document.getElementById('bal').textContent`);
  out.log = (await logText()).split('\n');
  out.hashes = await c.js(`return [...document.querySelectorAll('#log a')].map(a=>a.href.split('/tx/')[1])`);
  c.send('WebAuthn.disable').catch(() => {});

  for (const h of out.hashes) {
    const r = await (await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getTransaction', params: { hash: h } }) })).json();
    out.steps.push({ step: `rpc getTransaction ${h}`, status: r.result?.status, ledger: r.result?.ledger });
    if (r.result?.status !== 'SUCCESS') { exitCode = 1; console.error('NOT SUCCESS', h, r.result?.status); }
  }
  console.log(JSON.stringify(out, null, 2));
} catch (e) {
  exitCode = 1; out.error = String(e.message); console.error('E2E FAILED:', e.message);
} finally {
  fs.writeFileSync(new URL('./browser-e2e-results.json', import.meta.url), JSON.stringify({ ...out, ranAt: new Date().toISOString() }, null, 2));
  proc.kill(); await sleep(1500); try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 }); } catch {}
  process.exit(exitCode);
}
