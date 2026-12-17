# AGENTS.md — PasskeyPay

Run instructions (no secrets needed for 1–3):

```bash
cargo test                  # 14 contract tests, real P-256 signatures (needs Rust + wasm32v1-none)
stellar contract build      # target/wasm32v1-none/release/passkey_account.wasm
npm install && npm run dev  # Worker + page at http://localhost:8787 (needs SPONSOR_SECRET in .dev.vars to sponsor)
node demo/demo.mjs          # software-emulated passkey against the LIVE Worker (Node 22+)
```

Prereqs: Rust stable, `rustup target add wasm32v1-none`, Stellar CLI 30.x, Node 22+.

Rules:
- Never commit keys. The sponsor key is only a Worker secret (`wrangler secret put SPONSOR_SECRET`) / Stellar CLI alias `pk-sponsor`.
- Do not claim behaviour that is not in `docs/evidence.md`. Passkey results there are software-emulated.
- Run `cargo test` after touching `contracts/passkey_account/src/lib.rs`.
