# sd-jwt-check

Check one saved SD-JWT or SD-JWT+KB offline and find the RFC 9901 mistakes that make a Verifier reject it: Disclosures that no digest points to, repeated digests or salts, reserved claim names, and a Key Binding `sd_hash` that does not match.

[![Checks](https://github.com/bde-labs/sd-jwt-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/sd-jwt-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/sd-jwt-check sd-jwt-check check samples/bad-disclosures.txt
pipx install git+https://github.com/bde-labs/sd-jwt-check
python3 -B -m sd_jwt_check check samples/bad-disclosures.txt
```

```text
error: duplicate-digest: part 1 payload $["_sd"][3]: the digest also appears at part 1 payload $["_sd"][0] (RFC 9901 Sections 4.1, 7.1 step 4)
error: duplicate-salt: part 4: the salt is the same as in part 3; every claim needs a new salt (RFC 9901 Section 9.3)
error: reserved-name: part 5: the claim name "_sd" is reserved (RFC 9901 Section 4.2.1)
error: unreferenced-disclosure: part 5: no digest in the payload or in another referenced Disclosure matches this Disclosure (RFC 9901 Section 7.1 step 5)
warning: short-salt: part 3: the salt decodes to 4 bytes; RFC 9901 Section 9.3 recommends at least 128 bits (16 bytes) of randomness
summary: type=sd-jwt sd_alg=sha-256 disclosures=4 digests=4 matched=3 unmatched=0
check: FAIL (4 errors, 1 warnings, 0 info); signatures were not verified
```

The RFC's own presentation example (Section 5.2, saved with its line wraps) passes: all 4 Disclosures match a digest, 6 digests stay hidden, and the Key Binding `sd_hash` matches.

```text
$ python3 -B -m sd_jwt_check check samples/rfc-presentation.txt
info: unmatched-digests: part 1 payload: 6 of 10 digests have no Disclosure; they are hidden claims or decoys, which is allowed (RFC 9901 Section 7.1 step 3.c.i)
summary: type=sd-jwt+kb sd_alg=sha-256 disclosures=4 digests=10 matched=4 unmatched=6
check: PASS (0 errors, 0 warnings, 1 info); signatures were not verified
```

This tool checks the structure and hashes of a saved string.
It does not verify the Issuer or Holder signature, check expiry, or trust anything.
A clean result does not mean the credential is valid.

## Usage

`sd-jwt-check check FILE [--expect sd-jwt|sd-jwt+kb] [--json]`

- `FILE` holds one compact SD-JWT (`<JWT>~<D1>~...~<DN>~`) or SD-JWT+KB (`<JWT>~<D1>~...~<DN>~<KB-JWT>`). Spaces, tabs and line breaks are ignored, so a wrapped copy works. Any other byte outside `A-Z a-z 0-9 - _ . ~` is an input error.
- Without `--expect`, the last part decides the type: empty means SD-JWT, anything else is a Key Binding JWT.
- `--json` prints one JSON report with sorted keys.
- Exit codes: `0` no errors, `1` at least one error, `2` usage or input error.
- Each finding is one line: `<severity>: <code>: <where>: <message>`. `where` is a part number (part 1 is the Issuer-signed JWT) and, for digests, a JSON path inside that part. Output never contains a salt or a Disclosure's claim value.

## What it checks

- **Format (RFC 9901 Section 4):** the `~` parts, empty Disclosures, three-segment JWTs, strict unpadded base64url, JSON objects, and `alg` not `none`.
- **Disclosures (Sections 4.2.1, 4.2.2):** a 3-element `[salt, name, value]` or 2-element `[salt, value]` array, string salt and name, no `_sd` or `...` name, no Disclosure sent twice.
- **Digests (Sections 4.1.1, 4.2.3, 4.2.4, 7.1):** each digest is the hash of the Disclosure text as received, not of the decoded JSON. `_sd_alg` is top level only and one of `sha-256` (default), `sha-384` or `sha-512`. Digests in `_sd` arrays and `{"...": digest}` array elements are matched recursively. A repeated digest, an unreferenced Disclosure, a wrong Disclosure kind, or a claim name that already exists is an error. A digest that is not the base64url of a full-size hash is an error. Digests with no Disclosure are allowed and counted.
- **Salts (Sections 9.3, 9.4):** salts must be unique; a base64url salt under 16 bytes is a warning; truncated hashes such as `sha-256-32` are errors.
- **Key Binding (Sections 4.3, 4.3.1):** `typ` is `kb+jwt`, `alg` is not `none`, `iat`, `aud`, `nonce` and `sd_hash` are present with the right types, and `sd_hash` equals the hash of everything before the Key Binding JWT, final `~` included.

## Scope and non-goals

- No signature checks of any kind, no key handling (`cnf`), no expiry or `nbf` checks, and no trust decisions.
- No JWS JSON serialization (RFC 9901 Section 8), no issuing or presenting, no status lists, and no network access.
- Only `sha-256`, `sha-384` and `sha-512` digests are supported.

## Contributing

Issues, new fixtures and pull requests are welcome. `samples/rfc-presentation.txt` is the example from RFC 9901 Section 5.2; the other samples are made up. Please keep fixtures synthetic or taken from public RFC examples, never a real credential. Run `bash check` before you open a pull request. It needs only Python 3.9 or newer.
