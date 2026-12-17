# On-chain evidence (Stellar Testnet)

**All signatures below come from a SOFTWARE-EMULATED passkey** (a P-256 key generated inside `demo/demo.mjs`,
producing WebAuthn-format `authenticatorData` / `clientDataJSON`). It is *not* a hardware authenticator.
Every success below was confirmed `SUCCESS` by the Worker via Soroban RPC `getTransaction` before it returned the hash.
Raw output: [`demo/results.json`](../demo/results.json).

| Item | Value |
| :-- | :-- |
| Account wasm hash (uploaded by sponsor) | `3e83374de4cba87469d51dd7a5f9a84c80ab421bbe20a5757fa2635ab59be3f1` |
| Wasm upload tx | `95c8d18e2a3104e296f0d1a72ea4b87ab9619d0eaf809f7a5ec5678961aa871a` |
| Demo passkey account contract | `CAKTHOYCAGMPQ6K7SRBJ2FMV6GKREELVAYCPIKXCLOUDGETPAY4M5FZT` |
| Fee source (sponsor, pays every fee) | `GC4NYFW346KNHGUP3W7S5RF3YKGRNLXRVBJPCU3IEWOETNJWEI3KBQCZ` |
| Worker | https://passkey-sponsored-pay.pinnaclefi-app.workers.dev |
| Account deploy tx (sponsored) | `0f665d0221cd873c1fbd42ddc6c0d9b65adb426bfa0984c3f3b67b016e732162` |
| Welcome 5 XLM (sponsor -> account) | `dc3d8f5a868454fe8909ccba01dedcef34bd1105b5936fee796a8be4a8933df1` |

The account holder has no classic Stellar account and pays no fee; balance went 5 XLM -> 2 XLM = three 1 XLM payments, no fee deducted.

## Demo run (software-emulated passkey)
| # | Case | Result | Tx |
| :-: | :-- | :-- | :-- |
| 1 | 1 XLM transfer, valid assertion | ALLOWED | `92b8b94088f8705c9a1054e82b16b0a5313984e4b1e9a9efb5ee49f8ce549086` |
| 2 | Key not registered | BLOCKED `UnknownKey` (#2) | — |
| 3 | Signed for a different challenge | BLOCKED `ChallengeMismatch` (#8) | — |
| 4 | clientData type `webauthn.create` | BLOCKED `WrongType` (#7) | — |
| 5 | UP flag missing | BLOCKED `UserNotPresent` (#4) | — |
| 6 | UV flag missing | BLOCKED `UserNotVerified` (#5) | — |
| 7 | High-S signature | BLOCKED `HighS` (#9) | — |
| 8 | Assertion for another site (rpId) | BLOCKED `RpIdMismatch` (#6) | — |
| 9a | Fresh 1 XLM payment | ALLOWED | `3eeec0065c659509d1f3392b88dad92c85779edb5f45b7a4258039dbc93a90b4` |
| 9b | Replay of 9a's exact signed entry | BLOCKED `Replayed` (#10) | — |
| 10 | Add 2nd passkey, approved by 1st | ALLOWED | `4c163190c6c823df810b8eabb0eef72dad0a06186790b95cdb10476772fc1d98` |
| 11 | Payment signed by 2nd passkey | ALLOWED | `55c7934f2e3a19dd7e35e378cce88d8ee098b1a72bb866c136ea78453ead036d` |
| 12 | Remove 1st passkey, approved by 2nd | ALLOWED | `36d02acb0ac61166a9bab19e6204c1089bec37d3313261ebd9e04f1c321c43d2` |
| 13 | Removed passkey tries to pay | BLOCKED `UnknownKey` (#2) | — |

Blocked cases have no tx hash: the Worker's simulation runs the contract's `__check_auth` in enforcing mode and
the contract error code is decoded from the diagnostic events. They would be rejected on submit too.
Case 9b note: the contract's own replay mark fired (`Replayed`); Soroban's protocol nonce would also reject it.

## Physical authenticator: Mac with Touch ID (2026-12-17)
Tested by the project owner by hand on the LIVE page, on a Mac using **Touch ID**. The browser was not recorded.
This is a **single-device** result; it was reported by the tester and then checked on-chain by us via Horizon.
Wallet: `CCRLMABBZQZ3FRGJPFAGQCMEIA6KOTX73QDQ6XPMGBN6FNM67LA4WTR4`

| Step | Tx (all `successful = true`) |
| :-- | :-- |
| Create wallet (sponsored deploy) | `2e5187a3d9978cc18068904be1caa78012983aa08846b7845318a7bc49778726` (ledger 6294922) |
| 5 XLM welcome gift (sponsor -> wallet) | `0ea6ae4a2641681b49020aefc522f1ed5b0dce6cabec07aec3ca2b7e57303d75` (6294923) |
| Add second passkey (approved by the Touch ID passkey) | `01431c0fd17f52ce8f852dcc0f64c6cab177709a93ee9a6ff91284d31284926e` (6294929) |
| Add second passkey, tried again | `d40ba1ace972db6c2dc290678a88d7a97613e418de9484899c05797e13c11b0e` (6295011) |
| **Send 1 XLM wallet -> `GBYWT2AY…FLDXG52`, approved by Touch ID, fee paid by sponsor** | `c6b1736628de1bf6e55ad023db8b5e934fcc6f724b11edd75c3baa5fdbd442ad` (6295038) |

What this shows: the contract accepted real Touch ID WebAuthn signatures (clientDataJSON key order, SPKI key parsing,
DER signature, flags) for two different operations. What it does not show: other devices, browsers, Windows Hello,
hardware security keys, or signing with the backup passkey from the page.

## Real browser flow (headless Chrome + CDP virtual authenticator)
`demo/browser-e2e.mjs` loaded the live page in headless Chrome with a CDP `WebAuthn` virtual authenticator
(ctap2, internal, resident key, UV). The page's own JS did `navigator.credentials.create` / `get`.
**Software authenticator inside Chrome; not a physical authenticator / Touch ID.** Raw output: `demo/browser-e2e-results.json`.
(The script's final temp-dir cleanup threw after the results were written; cleanup was fixed afterwards, test not re-run.)

| Step | Result | Tx (all confirmed SUCCESS via Soroban RPC) |
| :-- | :-- | :-- |
| Create wallet via passkey (sponsored deploy + 5 XLM welcome) | account `CBT5HJPF7EEHAZ43FCOBJGVOIFMGUXPXRZLHQG57TTSMUM7DYMR7E3UK` | welcome `7fd250b08559990e95cea1b811a307470ecc3821411e563a6fe338b72a6b6b23` (ledger 6291451) |
| Send 1 XLM, approved by browser passkey | page balance 5.00 -> 4.00 | `4e703f552208ee0b65d3a39c32062412f97e4cab2dd76272f578420a70b5d270` (6291453) |
| Add second passkey, approved by first | virtual authenticator holds 2 credentials | `d6f62734152efd50b9ebb91388dccdc0d32ddf473d8a8308e1ca9b9bee9285d5` (6291454) |

No code changes were needed: SPKI parsing, DER->low-S, and Chrome's clientDataJSON key order all worked on the first run.
