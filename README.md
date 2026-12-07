# perpetual-lib

Perpetual license keys with an update window, for desktop software sold once. A key names the licensee and the last day
of free updates; it works in every version released up to that day, forever. Keys are Ed25519-signed and checked offline:
no server, no activation, no clock games.

This is the reference implementation in TypeScript (Bun, `@noble/curves`). The format is in [PERPETUAL_SPEC.md](PERPETUAL_SPEC.md);
`vectors/perpetual.json` lets implementations in other languages prove they match it byte for byte.

```
demo1.AQEIZGVtby1hcHABAAAAOlEAAKdSAAALRXhhbXBsZSBMdGT0-lStCH-6f-_5VBH3CPZMN85fKmdJhBqXDjyulNymK-Twq_xkn-BPLsK7PUJVpTmxQG0MTbjEu0hgOnci2ZAP
```

Implementations checked against these vectors: [Rust](https://github.com/slnknrr-dev/perpetual-lib-in-rust-for-licensing) and [Zig](https://github.com/slnknrr-dev/perpetual-lib-in-zig-for-licensing) (Zig 0.17; branch `zig-0.14` for Zig 0.14).

## Use

```ts
import { sign, verify, covers, newSecret, publicKey, parseDay } from "perpetual-lib";

// once, by the seller: keep the secret out of every repository
const secret = newSecret();            // 32-byte Ed25519 seed
const pub = publicKey(secret);         // build this into the program, as kid 1

// on every sale
const key = sign(
  { kid: 1, product: "my-app", id: 1042, issued: parseDay("2026-12-07")!, updatesUntil: parseDay("2027-12-07")!, name: "Example Ltd" },
  secret,
  "myapp1.",
);

// in the program
const r = verify(key, { prefix: "myapp1.", product: "my-app", keys: { 1: pub }, revoked: [] });
if (r.ok && covers(r.license, parseDay("2027-03-01")!)) {
  // licensed: this build was released while the key had updates
}
```

`verify` returns `{ ok: true, license }` or `{ ok: false, error }` with `error` one of `malformed`, `unknown_key`, `forged`,
`wrong_product`, `revoked`. Spaces, tabs and line breaks inside a pasted key are ignored, and so is any text before the prefix.

## What it is not

There is no way to take back a key once it is out, other than a list of revoked numbers shipped with the next release, and no
device limit. Nothing stops a determined person from patching the check out of a program. The key proves a purchase and puts the
buyer's name on it; that is the whole design.

## Develop

```sh
bun install
bun test               # vectors on disk == a fresh build, every vector re-run
bun run typecheck
bun run vectors        # rebuild vectors/perpetual.json after a deliberate format change
```

## License

MIT
