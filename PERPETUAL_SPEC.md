# perpetual v1: a perpetual license key with an update window

Русская версия: [PERPETUAL_RU_SPEC.md](PERPETUAL_RU_SPEC.md).

A key is one line of text. It holds the name of the licensee and the last day of free updates. The key works in every
version of the program released up to and including that day, forever. It is checked offline, against a public key built into the program.

The reference implementation is this repository (TypeScript). Other implementations check themselves against `vectors/perpetual.json`.

## 1. What it does and what it does not

| does | does not |
|---|---|
| prove that the seller issued the key (Ed25519 signature) | revoke a key already issued: the check is offline. There is only a list of revoked numbers that the product builds into its next release (§6) |
| show who the license is for | limit the number of devices |
| tell whether the key works in a given version (§7) | protect against changes to the program itself: the check can be cut out |
| change the signing key without a new format (`kid`) | |

## 2. Key text

```
key    = prefix ‖ base64url(payload ‖ signature)
prefix = tag "."            tag: 1–32 characters [a-z0-9], chosen by the product, e.g. "fastpro1."
```

- base64url as in RFC 4648 §5, **without** `=`. The decoder is strict: only the alphabet `A–Z a–z 0–9 - _`, length modulo 4 is not 1,
  the unused low bits of the last symbol are zero.
- The prefix is not signed: it is a label for people and for finding the key in text. The `product` field (§3) binds the key to a product.

## 3. Payload

All numbers are little-endian.

| field | size | value |
|---|---|---|
| `version` | u8 | `1` |
| `kid` | u8 | number of the signing key |
| `product_len` | u8 | 1–64 |
| `product` | `product_len` bytes | ASCII `[a-z0-9._-]`, e.g. `fast-pro` |
| `id` | u32 | the seller's license number |
| `issued` | u32 | day of issue |
| `updates_until` | u32 | last day of free updates, `≥ issued` |
| `name_len` | u8 | 0–200 |
| `name` | `name_len` bytes | licensee name, UTF-8 |

A day is the number of days since 1970-01-01 UTC (`floor(unix_seconds / 86400)`). The payload length is exactly the sum of its fields, with no extra bytes.

## 4. Signature

```
signature = Ed25519.sign(secret[kid], context ‖ payload)        64 bytes
context   = "perpetual license v1" 0x00                          21 bytes
```

- The secret is a 32-byte Ed25519 seed (RFC 8032 §5.1.5), stored as 64 hex digits.
- Verification: RFC 8032 §5.1.7 without the cofactor, `S < L` required (a non-canonical `S` is a forgery).
  Implementations may be stricter (reject small-order points); the vectors do not test that case, and seller keys never produce it.

## 5. Issuing

1. `product` and `kid` come from the product settings; `id`, `issued`, `updates_until` and `name` from the order.
2. A name longer than 200 bytes is cut to at most 200 bytes **at a UTF-8 character boundary** (no character is split). Issuing does no Unicode normalization.
3. Issuing fails when `product` breaks the rules of §3, `kid`/`id`/days are out of range, `updates_until < issued`, or the name is not valid UTF-8.

## 6. Verification

Parameters: the prefix, the expected `product`, public keys by `kid`, an optional list of revoked `id`s.
The steps run strictly in order; the first one that fails gives the error.

| step | what | error |
|---|---|---|
| 1 | remove every SP, HT, CR, LF from the text; length over 1024 UTF-8 bytes | `malformed` |
| 2 | find the first occurrence of the prefix; drop the text before it, the body is everything after | `malformed` if there is no prefix |
| 3 | strict base64url (§2) | `malformed` |
| 4 | length < 64 + 17; cut the last 64 bytes off as the signature | `malformed` |
| 5 | parse the payload as in §3: `version = 1`, `product` by the rules, `name_len ≤ 200`, length exactly by the fields, `name` valid UTF-8 | `malformed` |
| 6 | no public key for `kid` | `unknown_key` |
| 7 | the signature is wrong (§4) | `forged` |
| 8 | `product` is not the expected one | `wrong_product` |
| 9 | `id` is in the revoked list | `revoked` |

On success: the license with `kid`, `product`, `id`, `issued`, `updates_until`, `name`.

Steps 1–2 let a user paste the key with a label such as "License: …", or split into lines by a mail program.
Verification does not require `updates_until ≥ issued`: the fields are signed, and that is an issuing rule.

## 7. Update window

```
covers(license, released) = released ≤ updates_until
```

`released` is the release day of the version, built into the program. The key works in that version and in every earlier one, forever.
What happens without a key (a trial, a limited mode) is up to the product.

## 8. Calendar

Year-month-day ↔ day uses the proleptic Gregorian calendar, with the `days_from_civil` / `civil_from_days` algorithm
(H. Hinnant). Years 1970–9999.

## 9. Vectors

`bun run vectors` builds `vectors/perpetual.json` from `tools/vectors.ts`; a test compares the file on disk with a fresh build.

| section | what |
|---|---|
| `keys` | seeds and public keys by `kid` (for the vectors only!) |
| `sign` | issuing input → payload in hex → key text |
| `sign_errors` | issuing input that must be refused |
| `verify` | text and verification parameters → `ok` with the license, or an error code |
| `days` | date ↔ day, and dates that do not exist |
| `covers` | `updates_until`, `released` → yes/no |

An implementation in another language copies `vectors/` whole and puts `SPEC_SOURCE` next to it: the commit hash of this repository.
