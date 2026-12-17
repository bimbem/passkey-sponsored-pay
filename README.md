# PasskeyPay — a Stellar wallet with no seed phrase and no fees to pay

Most people quit crypto at "write down 24 words" and "buy a coin to pay fees". **PasskeyPay** is a Soroban
smart account that is opened with a **passkey** (fingerprint / face / screen lock) and whose network fees are
paid by a sponsor. Built for **Stellar Hacks: Full Orbit** (Stellar Testnet).

## How it works
```
browser passkey (P-256) ──signs──▶ Soroban auth payload
         │ authenticatorData + clientDataJSON + signature
         ▼
Worker (sponsor): checks the request is a transfer / add_passkey / remove_passkey on OUR account wasm,
                  rate limits, daily caps, then submits with its own fee-source key
         ▼
Account contract __check_auth  (our own code, not smart-account-kit)
   ├ key is one of the account's registered passkeys
   ├ rpIdHash matches the website, flags UP + UV set
   ├ clientDataJSON starts {"type":"webauthn.get","challenge":"<base64url(signature_payload)>"
   ├ signature is low-S (required by Soroban secp256r1_verify)
   ├ secp256r1 over sha256(authData || sha256(clientDataJSON))
   ├ payload not used before (replay mark, on top of Soroban's auth nonce)
   └ only contract-call contexts (no contract creation)
```
Recovery: `add_passkey` / `remove_passkey` are authorised by an existing passkey; the last key can't be removed.

## Live on Testnet
- Worker + try-it page: https://passkey-sponsored-pay.pinnaclefi-app.workers.dev
- Account wasm hash: `3e83374de4cba87469d51dd7a5f9a84c80ab421bbe20a5757fa2635ab59be3f1`
- Demo account contract: `CAKTHOYCAGMPQ6K7SRBJ2FMV6GKREELVAYCPIKXCLOUDGETPAY4M5FZT`
- All tx hashes, allowed and blocked: **[docs/evidence.md](docs/evidence.md)**

## What is real vs. emulated / limited (please read)
- **Real:** the contract, its 14 unit tests (real P-256 ECDSA over WebAuthn-formatted data), the Testnet
  deployment, the sponsor Worker, and sponsored on-chain transfers / key changes with real tx hashes.
- **Software-emulated passkey:** the Node demo (`demo/demo.mjs`) and every passkey result in `docs/evidence.md`
  use a P-256 key generated in the script that mimics a WebAuthn assertion. It is **not** a hardware authenticator.
- **Physical authenticator — one manual test on a Mac with Touch ID (browser not recorded), 2026-12-17.** On the live page the owner created a wallet, added a second passkey and sent 1 XLM; all transactions are `successful` on-chain (hashes in `docs/evidence.md`). Single device only.
- **Browser page — also tested with a Chrome virtual authenticator (software).**
  `demo/browser-e2e.mjs` drives headless Chrome over CDP with the `WebAuthn` virtual authenticator
  (CTAP2, internal, resident key, user-verifying) against the LIVE Worker and `public/index.html`: create wallet
  (real `navigator.credentials.create`, SPKI key parsing), send 1 XLM (real `navigator.credentials.get`, DER signature),
  add a second passkey. All 3 tx hashes were confirmed `SUCCESS` via Soroban RPC (see `docs/evidence.md`).
  This exercises the genuine browser WebAuthn code path, but the authenticator is still software. Not tested on
  Safari/Firefox, Windows Hello or a hardware security key; other authenticators may differ
  (e.g. the contract requires the spec key order in `clientDataJSON`, which Chrome follows).
  The page cannot yet sign with the *backup* passkey (the add-key step is verified; paying with the 2nd key
  is verified only by the Node demo).
- Blocked cases have no tx hash (rejected in simulation, decoded from diagnostic events).
- Sponsor limits: 60 req/min per IP (per Worker isolate, in memory), daily caps of 200 txs / 25 new accounts
  (Workers KV, eventually consistent so approximate). The Worker sponsors one tx at a time from a single
  fee-source account; concurrent requests may collide on sequence numbers.
- The account has no spend limits of its own: whoever holds a registered passkey can move everything in it.
- Testnet only, unaudited. The sponsor key exists only as a Worker secret.

## Run it
```bash
cargo test                      # 14 tests
stellar contract build
node demo/demo.mjs              # software-emulated passkey vs the live Worker
node demo/browser-e2e.mjs       # headless Chrome + virtual authenticator vs the live page
npm install && npm run dev      # local Worker (set SPONSOR_SECRET in .dev.vars, WASM_HASH is in wrangler.jsonc)
```
Code: [contract](contracts/passkey_account/src/lib.rs) · [tests](contracts/passkey_account/src/test.rs) ·
[Worker](src/worker.ts) · [page](public/index.html) · [demo](demo/demo.mjs)

## License
MIT

## Demo video

[`videos/passkeypay-demo.mp4`](videos/passkeypay-demo.mp4) — about 1 minute, plain English, recorded from the live page (1080p, Gemini text-to-speech voice).
