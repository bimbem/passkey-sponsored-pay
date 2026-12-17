// PasskeyPay sponsor Worker.
// - Holds the fee-source key ONLY as the Worker secret SPONSOR_SECRET (wrangler secret put).
// - Never relays arbitrary calls: it only builds (a) deploy of THIS account contract and
//   (b) native-XLM `transfer` / `add_passkey` / `remove_passkey` for accounts running our wasm.
// - The user's passkey signature is verified ON-CHAIN by the account contract's __check_auth.
import {
  Account, Address, Keypair, Networks, Operation, TransactionBuilder, hash, nativeToScVal, rpc, scValToNative, xdr,
} from '@stellar/stellar-sdk';

interface Env {
  ASSETS: { fetch(req: Request): Promise<Response> };
  LIMITS?: { get(k: string): Promise<string | null>; put(k: string, v: string, o?: object): Promise<void> };
  SPONSOR_SECRET: string;
  RPC_URL: string; WASM_HASH: string; XLM_SAC: string; RP_ID?: string;
  DAILY_TX_CAP: string; DAILY_CREATE_CAP: string; WELCOME_XLM: string;
}

const PASS = Networks.TESTNET;
const STROOPS = 10_000_000n;
const hits = new Map<string, { n: number; t: number }>();
function limited(ip: string): boolean {
  const now = Date.now();
  const h = hits.get(ip);
  if (!h || now - h.t > 60_000) { hits.set(ip, { n: 1, t: now }); return false; }
  return ++h.n > 60; // <= 60 requests / minute / IP (per isolate)
}

const json = (v: unknown, status = 200) =>
  new Response(JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? x.toString() : x)), {
    status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });
class HttpError extends Error { constructor(public status: number, msg: string, public extra: object = {}) { super(msg); } }

const ERRORS: Record<number, string> = {
  1: 'NotInitialized', 2: 'UnknownKey', 3: 'BadAuthData', 4: 'UserNotPresent', 5: 'UserNotVerified',
  6: 'RpIdMismatch', 7: 'WrongType', 8: 'ChallengeMismatch', 9: 'HighS', 10: 'Replayed',
  11: 'UnsupportedContext', 12: 'DuplicateKey', 13: 'LastKey', 14: 'NoSuchKey',
};

// ---- helpers ----------------------------------------------------------------
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s: string) => {
  if (!/^([0-9a-f]{2})+$/i.test(s)) throw new HttpError(400, 'bad hex');
  return Uint8Array.from(s.match(/../g)!.map((x) => parseInt(x, 16)));
};
const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
function derToRawLowS(der: Uint8Array): Uint8Array {
  if (der[0] !== 0x30 || der[2] !== 0x02) throw new HttpError(400, 'bad DER signature');
  const rl = der[3]; const r = der.slice(4, 4 + rl);
  if (der[4 + rl] !== 0x02) throw new HttpError(400, 'bad DER signature');
  const sl = der[5 + rl]; const s = der.slice(6 + rl, 6 + rl + sl);
  let sv = BigInt('0x' + (hex(s) || '0'));
  if (sv > N / 2n) sv = N - sv;
  const out = new Uint8Array(64);
  const rr = r[0] === 0 ? r.slice(1) : r;
  if (rr.length > 32) throw new HttpError(400, 'bad DER signature');
  out.set(rr, 32 - rr.length);
  out.set(unhex(sv.toString(16).padStart(64, '0')), 32);
  return out;
}

function rpIdOf(env: Env, url: URL) { return env.RP_ID || url.hostname; }
async function sha256(b: Uint8Array) { return new Uint8Array(await crypto.subtle.digest('SHA-256', b)); }

async function budget(env: Env, kind: 'tx' | 'create', cap: number) {
  if (!env.LIMITS) return;
  const key = `${kind}:${new Date().toISOString().slice(0, 10)}`;
  const n = Number((await env.LIMITS.get(key)) ?? '0');
  if (n >= cap) throw new HttpError(429, `Daily sponsor cap reached for today (${cap}). Try again tomorrow.`);
  await env.LIMITS.put(key, String(n + 1), { expirationTtl: 172800 });
}

function contractCodeFromEvents(events: unknown[]): number | null {
  const scan = (v: xdr.ScVal): number | null => {
    try {
      const t = v.switch().name;
      if (t === 'scvError' && v.error().switch().name === 'sceContract') return v.error().contractCode();
      if (t === 'scvVec' && v.vec()) for (const x of v.vec()!) { const r = scan(x); if (r != null) return r; }
      if (t === 'scvMap' && v.map()) for (const e of v.map()!) { const r = scan(e.val()) ?? scan(e.key()); if (r != null) return r; }
    } catch { /* ignore */ }
    return null;
  };
  for (const raw of events) {
    const ev = typeof raw === 'string' ? xdr.DiagnosticEvent.fromXDR(raw, 'base64') : (raw as xdr.DiagnosticEvent);
    const body = ev.event().body().v0();
    for (const x of [...body.topics(), body.data()]) { const r = scan(x); if (r != null) return r; }
  }
  return null;
}

function blocked(sim: rpc.Api.SimulateTransactionErrorResponse): never {
  const code = contractCodeFromEvents(sim.events ?? []) ?? Number((/Error\(Contract, #(\d+)\)/.exec(sim.error) || [])[1] ?? NaN);
  const known = Number.isFinite(code) ? code : null;
  throw new HttpError(422, 'blocked', {
    blocked: true, code: known, reason: known != null ? (ERRORS[known] ?? 'unattributed') : 'unattributed (host-level rejection)',
    detail: sim.error.slice(0, 220),
  });
}

async function waitTx(server: rpc.Server, h: string) {
  for (let i = 0; i < 40; i++) {
    const r = await server.getTransaction(h);
    if (r.status !== 'NOT_FOUND') return r;
    await new Promise((res) => setTimeout(res, 1000));
  }
  throw new HttpError(504, 'transaction not confirmed in time', { hash: h });
}

async function sendAssembled(env: Env, server: rpc.Server, sponsor: Keypair, tx: ReturnType<TransactionBuilder['build']>, sim: rpc.Api.SimulateTransactionSuccessResponse) {
  const built = rpc.assembleTransaction(tx, sim).build();
  built.sign(sponsor);
  const sent = await server.sendTransaction(built);
  if (sent.status === 'ERROR') throw new HttpError(502, 'submit failed', { detail: JSON.stringify(sent.errorResult).slice(0, 200) });
  const res = await waitTx(server, sent.hash);
  if (res.status !== 'SUCCESS') throw new HttpError(502, 'transaction failed on chain', { hash: sent.hash });
  return { hash: sent.hash, ledger: res.ledger, returnValue: (res as any).returnValue as xdr.ScVal | undefined };
}

async function isOurAccount(env: Env, server: rpc.Server, account: string): Promise<boolean> {
  try {
    const key = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
      contract: new Address(account).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent(),
    }));
    const r = await server.getLedgerEntries(key);
    const inst = r.entries[0]?.val.contractData().val().instance();
    const ex = inst?.executable();
    return !!ex && ex.switch().name === 'contractExecutableWasm' && hex(ex.wasmHash()) === env.WASM_HASH;
  } catch { return false; }
}

const sigScVal = (pk: Uint8Array, ad: Uint8Array, cd: Uint8Array, sig: Uint8Array) => {
  const e = (k: string, v: Uint8Array) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val: xdr.ScVal.scvBytes(Buffer.from(v)) });
  // contracttype struct => ScMap with keys sorted alphabetically
  return xdr.ScVal.scvMap([e('authenticator_data', ad), e('client_data_json', cd), e('public_key', pk), e('signature', sig)]);
};

type Action =
  | { kind: 'transfer'; account: string; to: string; stroops: bigint }
  | { kind: 'add_passkey' | 'remove_passkey'; account: string; publicKey: Uint8Array };

function invokeOp(env: Env, a: Action, auth?: xdr.SorobanAuthorizationEntry[]) {
  if (a.kind === 'transfer') {
    return Operation.invokeContractFunction({
      contract: env.XLM_SAC, function: 'transfer', auth,
      args: [new Address(a.account).toScVal(), new Address(a.to).toScVal(), nativeToScVal(a.stroops, { type: 'i128' })],
    });
  }
  return Operation.invokeContractFunction({
    contract: a.account, function: a.kind, auth,
    args: [xdr.ScVal.scvBytes(Buffer.from(a.publicKey))],
  });
}

function parseAction(b: any): Action {
  if (typeof b?.account !== 'string' || !/^C[A-Z2-7]{55}$/.test(b.account)) throw new HttpError(400, 'account must be a contract address (C...)');
  if (b.action === 'add_passkey' || b.action === 'remove_passkey') {
    const pk = unhex(String(b.publicKey ?? ''));
    if (pk.length !== 65 || pk[0] !== 4) throw new HttpError(400, 'publicKey must be 65-byte uncompressed P-256 (hex)');
    return { kind: b.action, account: b.account, publicKey: pk };
  }
  if (typeof b.to !== 'string' || !/^[GC][A-Z2-7]{55}$/.test(b.to)) throw new HttpError(400, 'bad destination address');
  const xlm = Number(b.xlm);
  if (!(xlm > 0) || xlm > 1000) throw new HttpError(400, 'amount must be between 0 and 1000 XLM');
  return { kind: 'transfer', account: b.account, to: b.to, stroops: BigInt(Math.round(xlm * Number(STROOPS))) };
}

// The auth entry comes back from the client, so re-check it matches an allowed action exactly.
function assertEntryMatches(env: Env, a: Action, entry: xdr.SorobanAuthorizationEntry) {
  const c = entry.credentials();
  if (c.switch().name !== 'sorobanCredentialsAddress' || Address.fromScAddress(c.address().address()).toString() !== a.account)
    throw new HttpError(400, 'auth entry is not for this account');
  const inv = entry.rootInvocation();
  if (inv.subInvocations().length) throw new HttpError(400, 'sub-invocations are not allowed');
  const fn = inv.function().contractFn();
  const target = Address.fromScAddress(fn.contractAddress()).toString();
  const name = fn.functionName().toString();
  const args = fn.args().map((x) => scValToNative(x));
  if (a.kind === 'transfer') {
    if (target !== env.XLM_SAC || name !== 'transfer' || args[0] !== a.account || args[1] !== a.to || BigInt(args[2]) !== a.stroops)
      throw new HttpError(400, 'auth entry does not match the requested transfer');
  } else if (target !== a.account || name !== a.kind || hex(args[0]) !== hex(a.publicKey)) {
    throw new HttpError(400, `auth entry does not match ${a.kind}`);
  }
}

async function sponsorKey(env: Env, server: rpc.Server) {
  if (!env.SPONSOR_SECRET) throw new HttpError(503, 'sponsor not configured');
  const kp = Keypair.fromSecret(env.SPONSOR_SECRET);
  return { kp, account: await server.getAccount(kp.publicKey()) };
}

// ---- routes -----------------------------------------------------------------
async function config(env: Env, url: URL) {
  const server = new rpc.Server(env.RPC_URL);
  const kp = Keypair.fromSecret(env.SPONSOR_SECRET);
  return {
    network: 'testnet', rpId: rpIdOf(env, url), sponsor: kp.publicKey(), wasmHash: env.WASM_HASH,
    nativeAsset: env.XLM_SAC, welcomeXlm: Number(env.WELCOME_XLM), latestLedger: (await server.getLatestLedger()).sequence,
  };
}

async function balance(env: Env, account: string) {
  if (!/^[GC][A-Z2-7]{55}$/.test(account)) throw new HttpError(400, 'bad address');
  const server = new rpc.Server(env.RPC_URL);
  const kp = Keypair.fromSecret(env.SPONSOR_SECRET);
  const tx = new TransactionBuilder(new Account(kp.publicKey(), '0'), { fee: '100', networkPassphrase: PASS })
    .addOperation(Operation.invokeContractFunction({ contract: env.XLM_SAC, function: 'balance', args: [new Address(account).toScVal()] }))
    .setTimeout(30).build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new HttpError(502, 'balance lookup failed');
  const stroops = BigInt(scValToNative(sim.result!.retval));
  return { account, stroops, xlm: Number(stroops) / Number(STROOPS) };
}

async function create(env: Env, url: URL, body: any) {
  const pk = unhex(String(body?.publicKey ?? ''));
  if (pk.length !== 65 || pk[0] !== 4) throw new HttpError(400, 'publicKey must be 65-byte uncompressed P-256 (hex)');
  await budget(env, 'create', Number(env.DAILY_CREATE_CAP));
  const server = new rpc.Server(env.RPC_URL);
  const { kp, account } = await sponsorKey(env, server);
  const rpHash = await sha256(new TextEncoder().encode(rpIdOf(env, url)));
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const op = Operation.createCustomContract({
    address: new Address(kp.publicKey()), wasmHash: Buffer.from(unhex(env.WASM_HASH)), salt: Buffer.from(salt),
    constructorArgs: [xdr.ScVal.scvBytes(Buffer.from(pk)), xdr.ScVal.scvBytes(Buffer.from(rpHash))],
  });
  const tx = new TransactionBuilder(account, { fee: '1000000', networkPassphrase: PASS }).addOperation(op).setTimeout(60).build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new HttpError(502, 'create simulation failed', { detail: sim.error.slice(0, 200) });
  const deployed = await sendAssembled(env, server, kp, tx, sim);
  const accountId = Address.fromScVal(deployed.returnValue!).toString();

  // welcome balance (so the demo has something to send); the user still never pays a fee
  const welcome = BigInt(Math.round(Number(env.WELCOME_XLM) * Number(STROOPS)));
  const acc2 = await server.getAccount(kp.publicKey());
  const fundTx = new TransactionBuilder(acc2, { fee: '1000000', networkPassphrase: PASS })
    .addOperation(Operation.invokeContractFunction({
      contract: env.XLM_SAC, function: 'transfer',
      args: [new Address(kp.publicKey()).toScVal(), new Address(accountId).toScVal(), nativeToScVal(welcome, { type: 'i128' })],
    })).setTimeout(60).build();
  const fsim = await server.simulateTransaction(fundTx);
  if (rpc.Api.isSimulationError(fsim)) throw new HttpError(502, 'welcome transfer simulation failed', { detail: fsim.error.slice(0, 200) });
  const funded = await sendAssembled(env, server, kp, fundTx, fsim);
  return { account: accountId, deployTx: deployed.hash, welcomeTx: funded.hash, welcomeXlm: Number(env.WELCOME_XLM), rpId: rpIdOf(env, url) };
}

async function prepare(env: Env, body: any) {
  const a = parseAction(body);
  const server = new rpc.Server(env.RPC_URL);
  if (!(await isOurAccount(env, server, a.account))) throw new HttpError(400, 'that account is not a PasskeyPay account');
  const { kp, account } = await sponsorKey(env, server);
  const tx = new TransactionBuilder(account, { fee: '1000000', networkPassphrase: PASS }).addOperation(invokeOp(env, a)).setTimeout(120).build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) throw new HttpError(422, 'cannot prepare this action', { detail: sim.error.slice(0, 200) });
  const entry = (sim.result!.auth ?? []).find((e) =>
    e.credentials().switch().name === 'sorobanCredentialsAddress' && Address.fromScAddress(e.credentials().address().address()).toString() === a.account);
  if (!entry) throw new HttpError(422, 'no authorization needed from the account');
  assertEntryMatches(env, a, entry);
  const expiry = sim.latestLedger + 120;
  entry.credentials().address().signatureExpirationLedger(expiry);
  const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(new xdr.HashIdPreimageSorobanAuthorization({
    networkId: hash(Buffer.from(PASS)), nonce: entry.credentials().address().nonce(),
    signatureExpirationLedger: expiry, invocation: entry.rootInvocation(),
  }));
  const payload = hash(preimage.toXDR());
  return { authEntry: entry.toXDR('base64'), challenge: b64u(payload), challengeHex: hex(payload), expiresAtLedger: expiry, sponsor: kp.publicKey() };
}

async function submit(env: Env, body: any) {
  const a = parseAction(body);
  const s = body?.signature ?? {};
  const entry = xdr.SorobanAuthorizationEntry.fromXDR(String(body.authEntry), 'base64');
  assertEntryMatches(env, a, entry);
  const pk = unhex(String(s.publicKey ?? ''));
  const ad = unb64u(String(s.authenticatorData)); const cd = unb64u(String(s.clientDataJSON));
  let sig = unb64u(String(s.signature));
  if (sig.length !== 64) sig = derToRawLowS(sig); // browsers return DER; contract needs raw low-S
  if (pk.length !== 65 || sig.length !== 64) throw new HttpError(400, 'bad key or signature length');
  if (ad.length > 512 || cd.length > 1024) throw new HttpError(400, 'assertion too large');
  entry.credentials().address().signature(sigScVal(pk, ad, cd, sig));

  const server = new rpc.Server(env.RPC_URL);
  if (!(await isOurAccount(env, server, a.account))) throw new HttpError(400, 'that account is not a PasskeyPay account');
  const { kp, account } = await sponsorKey(env, server);
  const tx = new TransactionBuilder(account, { fee: '1000000', networkPassphrase: PASS })
    .addOperation(invokeOp(env, a, [entry])).setTimeout(120).build();
  // enforcing-mode simulation runs the contract's __check_auth
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) blocked(sim);
  await budget(env, 'tx', Number(env.DAILY_TX_CAP));
  const done = await sendAssembled(env, server, kp, tx, sim);
  return { ok: true, hash: done.hash, ledger: done.ledger, feePaidBy: kp.publicKey() };
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try {
      const ip = req.headers.get('cf-connecting-ip') ?? 'local';
      if (limited(ip)) throw new HttpError(429, 'Too many requests (max 60/minute). Slow down.');
      if (url.pathname === '/api/config' && req.method === 'GET') return json(await config(env, url));
      if (url.pathname === '/api/balance' && req.method === 'GET') return json(await balance(env, url.searchParams.get('account') ?? ''));
      if (req.method !== 'POST') throw new HttpError(405, 'POST only');
      if (Number(req.headers.get('content-length') ?? '0') > 8192) throw new HttpError(413, 'too large');
      const body = await req.json().catch(() => { throw new HttpError(400, 'invalid JSON'); });
      if (url.pathname === '/api/create') return json(await create(env, url, body));
      if (url.pathname === '/api/prepare') return json(await prepare(env, body));
      if (url.pathname === '/api/submit') return json(await submit(env, body));
      throw new HttpError(404, 'not found');
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, ...e.extra }, e.status);
      return json({ error: 'internal error', detail: String((e as Error).message).slice(0, 200) }, 500);
    }
  },
};
