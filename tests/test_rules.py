import unittest

from sd_jwt_check import codec, rules
from tests.helpers import (
    D421, D421_DIGEST, HEADER, SALT, b64, codes, disclosure, dropped, jwt, kb, rfc_sd_jwt, run, sd_jwt, sha, text_of
)

ISS = '"iss": "https://issuer.example.com"'
DA = disclosure('["%s", "member_level", "gold"]' % SALT)
DB = disclosure('["lklxF5jMYlGTPUovMNIvCA", "FR"]')
DC = disclosure('["2GLC42sKQveCfGfryNRN9w", "iss", "x"]')


def p(*items):
    return "{" + ", ".join(items) + "}"


def sd(*digests):
    return '"_sd": [%s]' % ", ".join('"%s"' % d for d in digests)


def kb_for(sd_part, payload=None, header=None):
    if header is None:
        return sd_part + kb(sha(sd_part), payload)
    return sd_part + kb(sha(sd_part), payload, header)


INNER = disclosure('["16_mAd0GiwaZokU26_0i0h", "DE"]')
OUTER = disclosure('["4drfeTtSUK3aY_-PF12gcX", "nationalities", [{"...": "%s"}, {"...": "%s"}]]' % (sha(INNER), sha(DB)))
DUP = disclosure('["Tq1N0r3lYKH1FqSRP2CZNw", "list", [{"...": "%s"}, {"...": "%s"}]]' % (sha(DB), sha(DB)))
DEEP = "[" * 60 + "1" + "]" * 60
DEEP_D = disclosure('["2GLC42sKQveCfGfryNRN9w", "deep", %s]' % DEEP)

UNREF = "no digest in the payload or in another referenced Disclosure matches this Disclosure (RFC 9901 Section 7.1 step 5)"
SHAPE = "the digest is not the base64url encoding of a 32-byte sha-256 hash (RFC 9901 Sections 4.2.3, 4.2.5)"

CODES = [
    "no-tilde", "expect-mismatch", "empty-part", "jwt-shape", "base64url", "json", "issuer-alg",
    "disclosure-shape", "reserved-name", "duplicate-disclosure", "duplicate-salt", "short-salt",
    "salt-format", "sd-alg-unsupported", "sd-alg-nested", "sd-shape", "ellipsis-shape", "digest-shape",
    "duplicate-digest", "disclosure-kind", "name-exists", "unreferenced-disclosure", "unmatched-digests",
    "nesting-depth", "kb-typ", "kb-alg", "kb-claim", "sd-hash-mismatch",
]

CASES = [
    ("no-tilde", "a.b.c", None),
    ("expect-sd-jwt", sd_jwt(p(sd(D421_DIGEST)), [D421]) + kb(sha(sd_jwt(p(sd(D421_DIGEST)), [D421]))), "sd-jwt"),
    ("expect-kb", sd_jwt(p(sd(D421_DIGEST)), [D421]), "sd-jwt+kb"),
    ("empty-part", jwt(p(sd(D421_DIGEST))) + "~" + D421 + "~~", None),
    ("jwt-segments", "abc~", None),
    ("jwt-empty-payload", b64(HEADER) + ".." + b64("sig") + "~", None),
    ("payload-b64", b64(HEADER) + ".QR." + b64("sig") + "~", None),
    ("payload-array", jwt("[1]") + "~", None),
    ("payload-json", jwt("{") + "~", None),
    ("header-dup", jwt(p(ISS), '{"alg": "ES256", "alg": "none"}') + "~", None),
    ("issuer-alg-none", jwt(p(ISS), '{"alg": "none"}') + "~", None),
    ("issuer-alg-missing", jwt(p(ISS), '{"typ": "example+sd-jwt"}') + "~", None),
    ("issuer-alg-number", jwt(p(ISS), '{"alg": 7}') + "~", None),
    ("disclosure-dot", sd_jwt(p(ISS), ["ab.c"]), None),
    ("disclosure-json", sd_jwt(p(ISS), [b64("[1,")]), None),
    ("disclosure-object", sd_jwt(p(ISS), [disclosure('{"a": 1}')]), None),
    ("disclosure-length", sd_jwt(p(ISS), [disclosure('["%s"]' % SALT)]), None),
    ("disclosure-salt-type", sd_jwt(p(sd(sha(disclosure('[1, "a", "b"]')))), [disclosure('[1, "a", "b"]')]), None),
    ("disclosure-name-type", sd_jwt(p(sd(sha(disclosure('["%s", 2, "b"]' % SALT)))), [disclosure('["%s", 2, "b"]' % SALT)]), None),
    ("reserved-sd", sd_jwt(p(sd(sha(disclosure('["%s", "_sd", "b"]' % SALT)))), [disclosure('["%s", "_sd", "b"]' % SALT)]), None),
    ("reserved-dots", sd_jwt(p(sd(sha(disclosure('["%s", "...", "b"]' % SALT)))), [disclosure('["%s", "...", "b"]' % SALT)]), None),
    ("duplicate-disclosure", sd_jwt(p(sd(D421_DIGEST)), [D421, D421]), None),
    ("duplicate-salt", sd_jwt(p(sd(D421_DIGEST, sha(DA))), [D421, DA]), None),
    ("short-salt", sd_jwt(p(sd(sha(disclosure('["c2FsdA", "a", 1]')))), [disclosure('["c2FsdA", "a", 1]')]), None),
    ("salt-format", sd_jwt(p(sd(sha(disclosure('["not base64url!", "a", 1]')))), [disclosure('["not base64url!", "a", 1]')]), None),
    ("alg-truncated", jwt(p(ISS, '"_sd_alg": "sha-256-32"')) + "~", None),
    ("alg-unknown", jwt(p(ISS, '"_sd_alg": "SHA-256"')) + "~", None),
    ("alg-type", jwt(p(ISS, '"_sd_alg": null')) + "~", None),
    ("alg-nested", jwt(p(ISS, '"address": {"_sd_alg": "sha-256"}')) + "~", None),
    ("sha-384", sd_jwt(p(sd(sha(D421, "sha384")), '"_sd_alg": "sha-384"'), [D421]), None),
    ("sha-512-wrong", sd_jwt(p(sd(D421_DIGEST), '"_sd_alg": "sha-512"'), [D421]), None),
    ("sd-not-array", jwt(p('"_sd": "%s"' % D421_DIGEST)) + "~", None),
    ("sd-entry-type", jwt(p('"_sd": [1, "%s"]' % D421_DIGEST)) + "~" + D421 + "~", None),
    ("ellipsis-extra-key", jwt(p('"a": [{"...": "%s", "b": 1}]' % sha(DB))) + "~", None),
    ("ellipsis-type", jwt(p('"a": [{"...": 5}]')) + "~", None),
    ("ellipsis-object-key", jwt(p('"...": "%s"' % D421_DIGEST)) + "~", None),
    ("digest-shape", jwt(p(sd("abc", D421_DIGEST + "A"))) + "~", None),
    ("duplicate-digest", sd_jwt(p(sd(D421_DIGEST), '"a": [{"...": "%s"}]' % D421_DIGEST), [D421]), None),
    ("kind-in-sd", sd_jwt(p(sd(sha(DB))), [DB]), None),
    ("kind-in-array", sd_jwt(p('"a": [{"...": "%s"}]' % D421_DIGEST), [D421]), None),
    ("name-permanent", sd_jwt(p(ISS, sd(sha(DC))), [DC]), None),
    ("name-disclosed", sd_jwt(p(sd(D421_DIGEST, sha(disclosure('["lklxF5jMYlGTPUovMNIvCA", "family_name", 1]')))), [D421, disclosure('["lklxF5jMYlGTPUovMNIvCA", "family_name", 1]')]), None),
    ("unreferenced", sd_jwt(p(ISS), [D421]), None),
    ("duplicate-in-value", sd_jwt(p(sd(sha(DUP))), [DUP, DB]), None),
    ("orphan-chain", sd_jwt(p(ISS), [OUTER, INNER]), None),
    ("sha-512", sd_jwt(p(sd(sha(D421, "sha512")), '"_sd_alg": "sha-512"'), [D421]), None),
    ("alg-truncated-64", jwt(p(ISS, '"_sd_alg": "sha-256-64"')) + "~", None),
    ("recursive-ok", sd_jwt(p(sd(sha(OUTER))), [OUTER, INNER]), None),
    ("recursive-orphan", sd_jwt(p(sd(sha(OUTER), "Qm" + D421_DIGEST[2:])), [INNER]), None),
    ("nesting-depth", sd_jwt(p('"x": %s{%s}%s' % ("[" * 50, sd(sha(DEEP_D)), "]" * 50)), [DEEP_D]), None),
    ("kb-ok", kb_for(sd_jwt(p(sd(D421_DIGEST)), [D421])), None),
    ("kb-hash-mismatch", sd_jwt(p(sd(D421_DIGEST)), [D421]) + kb(D421_DIGEST), None),
    ("kb-typ-missing", kb_for(sd_jwt(p(sd(D421_DIGEST)), [D421]), header='{"alg": "ES256"}'), None),
    ("kb-typ-wrong", kb_for(sd_jwt(p(sd(D421_DIGEST)), [D421]), header='{"alg": "none", "typ": "JWT"}'), None),
    ("kb-typ-type", kb_for(sd_jwt(p(sd(D421_DIGEST)), [D421]), header='{"typ": 1}'), None),
    ("kb-claims-missing", kb_for(sd_jwt(p(sd(D421_DIGEST)), [D421]), payload="{}"), None),
    ("kb-claims-types", kb_for(sd_jwt(p(sd(D421_DIGEST)), [D421]), payload='{"iat": true, "aud": ["a"], "nonce": 5, "sd_hash": null}'), None),
    ("kb-hash-alg-unknown", jwt(p('"_sd_alg": "md5"')) + "~" + kb("x"), None),
    ("kb-shape", sd_jwt(p(sd(D421_DIGEST)), [D421]) + "a.b", None),
]

COUNTS = {
    'no-tilde': ('unknown', 'unknown', 0, 0, 0, 0),
    'expect-sd-jwt': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'expect-kb': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'empty-part': ('sd-jwt', 'sha-256', 2, 1, 1, 0),
    'jwt-segments': ('sd-jwt', 'unknown', 0, 0, 0, 0),
    'jwt-empty-payload': ('sd-jwt', 'unknown', 0, 0, 0, 0),
    'payload-b64': ('sd-jwt', 'unknown', 0, 0, 0, 0),
    'payload-array': ('sd-jwt', 'unknown', 0, 0, 0, 0),
    'payload-json': ('sd-jwt', 'unknown', 0, 0, 0, 0),
    'header-dup': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'issuer-alg-none': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'issuer-alg-missing': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'issuer-alg-number': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'disclosure-dot': ('sd-jwt', 'sha-256', 1, 0, 0, 0),
    'disclosure-json': ('sd-jwt', 'sha-256', 1, 0, 0, 0),
    'disclosure-object': ('sd-jwt', 'sha-256', 1, 0, 0, 0),
    'disclosure-length': ('sd-jwt', 'sha-256', 1, 0, 0, 0),
    'disclosure-salt-type': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'disclosure-name-type': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'reserved-sd': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'reserved-dots': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'duplicate-disclosure': ('sd-jwt', 'sha-256', 2, 1, 1, 0),
    'duplicate-salt': ('sd-jwt', 'sha-256', 2, 2, 2, 0),
    'short-salt': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'salt-format': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'alg-truncated': ('sd-jwt', 'unsupported', 0, 0, 0, 0),
    'alg-unknown': ('sd-jwt', 'unsupported', 0, 0, 0, 0),
    'alg-type': ('sd-jwt', 'unsupported', 0, 0, 0, 0),
    'alg-nested': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'sha-384': ('sd-jwt', 'sha-384', 1, 1, 1, 0),
    'sha-512-wrong': ('sd-jwt', 'sha-512', 1, 0, 0, 0),
    'sd-not-array': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'sd-entry-type': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'ellipsis-extra-key': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'ellipsis-type': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'ellipsis-object-key': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'digest-shape': ('sd-jwt', 'sha-256', 0, 0, 0, 0),
    'duplicate-digest': ('sd-jwt', 'sha-256', 1, 2, 1, 0),
    'kind-in-sd': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'kind-in-array': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'name-permanent': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'name-disclosed': ('sd-jwt', 'sha-256', 2, 2, 2, 0),
    'unreferenced': ('sd-jwt', 'sha-256', 1, 0, 0, 0),
    'recursive-ok': ('sd-jwt', 'sha-256', 2, 3, 2, 1),
    'recursive-orphan': ('sd-jwt', 'sha-256', 1, 2, 0, 2),
    'nesting-depth': ('sd-jwt', 'sha-256', 1, 1, 1, 0),
    'duplicate-in-value': ('sd-jwt', 'sha-256', 2, 3, 2, 0),
    'orphan-chain': ('sd-jwt', 'sha-256', 2, 0, 0, 0),
    'sha-512': ('sd-jwt', 'sha-512', 1, 1, 1, 0),
    'alg-truncated-64': ('sd-jwt', 'unsupported', 0, 0, 0, 0),
    'kb-hash-mismatch': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'kb-ok': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'kb-typ-missing': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'kb-typ-wrong': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'kb-typ-type': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'kb-claims-missing': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'kb-claims-types': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
    'kb-hash-alg-unknown': ('sd-jwt+kb', 'unsupported', 0, 0, 0, 0),
    'kb-shape': ('sd-jwt+kb', 'sha-256', 1, 1, 1, 0),
}

FINDINGS = {
    'no-tilde': [
        ('error', 'no-tilde', 'input', 'the input has no ~ separator, so it is a plain JWT, not an SD-JWT (RFC 9901 Section 4)'),
    ],
    'expect-sd-jwt': [
        ('error', 'expect-mismatch', 'part 3', 'expected an SD-JWT, whose last part is empty, but the last part is not empty (RFC 9901 Section 4)'),
    ],
    'expect-kb': [
        ('error', 'expect-mismatch', 'part 3', 'expected an SD-JWT+KB, but the last part is empty, so there is no Key Binding JWT (RFC 9901 Section 4)'),
    ],
    'empty-part': [
        ('error', 'empty-part', 'part 3', 'the Disclosure is empty (two ~ in a row) (RFC 9901 Section 4)'),
    ],
    'jwt-segments': [
        ('error', 'jwt-shape', 'part 1', 'splits into 1 segments at "."; a JWT has 3 (RFC 9901 Section 4)'),
    ],
    'jwt-empty-payload': [
        ('error', 'jwt-shape', 'part 1 payload', 'the payload segment is empty (RFC 9901 Section 4)'),
    ],
    'payload-b64': [
        ('error', 'base64url', 'part 1 payload', 'the payload has non-zero unused bits in its last character, so it is not canonical base64url (RFC 4648 Section 3.5)'),
    ],
    'payload-array': [
        ('error', 'json', 'part 1 payload', 'the payload is a JSON array, not an object'),
    ],
    'payload-json': [
        ('error', 'json', 'part 1 payload', 'the payload is not valid JSON'),
    ],
    'header-dup': [
        ('error', 'json', 'part 1 header', 'the header repeats a member name'),
    ],
    'issuer-alg-none': [
        ('error', 'issuer-alg', 'part 1 header', 'alg is "none"; this JWT MUST be signed (RFC 9901 Section 4.1)'),
    ],
    'issuer-alg-missing': [
        ('error', 'issuer-alg', 'part 1 header', 'the header has no alg (RFC 9901 Section 4.1)'),
    ],
    'issuer-alg-number': [
        ('error', 'issuer-alg', 'part 1 header', 'alg is a JSON number, not a string (RFC 9901 Section 4.1)'),
    ],
    'disclosure-dot': [
        ('error', 'base64url', 'part 2', 'the Disclosure has character "." at offset 2, which is not base64url (RFC 9901 Section 4)'),
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
    ],
    'disclosure-json': [
        ('error', 'json', 'part 2', 'the Disclosure is not valid JSON'),
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
    ],
    'disclosure-object': [
        ('error', 'disclosure-shape', 'part 2', 'the Disclosure is a JSON object, not an array (RFC 9901 Section 4.2)'),
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
    ],
    'disclosure-length': [
        ('error', 'disclosure-shape', 'part 2', 'the Disclosure array has 1 elements; it needs 3 (salt, name, value) or 2 (salt, value) (RFC 9901 Sections 4.2.1, 4.2.2)'),
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
    ],
    'disclosure-salt-type': [
        ('error', 'disclosure-shape', 'part 2', 'the salt is a JSON number, not a string (RFC 9901 Section 4.2.1)'),
    ],
    'disclosure-name-type': [
        ('error', 'disclosure-shape', 'part 2', 'the claim name is a JSON number, not a string (RFC 9901 Section 4.2.1)'),
    ],
    'reserved-sd': [
        ('error', 'reserved-name', 'part 2', 'the claim name "_sd" is reserved (RFC 9901 Section 4.2.1)'),
    ],
    'reserved-dots': [
        ('error', 'reserved-name', 'part 2', 'the claim name "..." is reserved (RFC 9901 Section 4.2.1)'),
    ],
    'duplicate-disclosure': [
        ('error', 'duplicate-disclosure', 'part 3', 'the same Disclosure was already sent as part 2 (RFC 9901 Section 4)'),
    ],
    'duplicate-salt': [
        ('error', 'duplicate-salt', 'part 3', 'the salt is the same as in part 2; every claim needs a new salt (RFC 9901 Section 9.3)'),
    ],
    'short-salt': [
        ('warning', 'short-salt', 'part 2', 'the salt decodes to 4 bytes; RFC 9901 Section 9.3 recommends at least 128 bits (16 bytes) of randomness'),
    ],
    'salt-format': [
        ('info', 'salt-format', 'part 2', 'the salt is not base64url, so its length in bytes is not checked'),
    ],
    'alg-truncated': [
        ('error', 'sd-alg-unsupported', 'part 1 payload $["_sd_alg"]', '_sd_alg "sha-256-32" is a truncated hash that is unfit for security (RFC 9901 Section 9.4)'),
    ],
    'alg-unknown': [
        ('error', 'sd-alg-unsupported', 'part 1 payload $["_sd_alg"]', '_sd_alg "SHA-256" is not supported; this tool supports sha-256, sha-384 and sha-512 (RFC 9901 Section 4.1.1)'),
    ],
    'alg-type': [
        ('error', 'sd-alg-unsupported', 'part 1 payload $["_sd_alg"]', '_sd_alg is a JSON null, not a string (RFC 9901 Section 4.1.1)'),
    ],
    'alg-nested': [
        ('error', 'sd-alg-nested', 'part 1 payload $["address"]["_sd_alg"]', '_sd_alg is only allowed at the top level of the payload (RFC 9901 Section 4.1.1)'),
    ],
    'sha-384': [],
    'sha-512-wrong': [
        ('error', 'digest-shape', 'part 1 payload $["_sd"][0]', 'the digest is not the base64url encoding of a 64-byte sha-512 hash (RFC 9901 Sections 4.2.3, 4.2.5)'),
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
    ],
    'sd-not-array': [
        ('error', 'sd-shape', 'part 1 payload $["_sd"]', '_sd is a JSON string, not an array of strings (RFC 9901 Section 4.2.4.1)'),
    ],
    'sd-entry-type': [
        ('error', 'sd-shape', 'part 1 payload $["_sd"][0]', 'the _sd entry is a JSON number, not a string (RFC 9901 Section 4.2.4.1)'),
    ],
    'ellipsis-extra-key': [
        ('error', 'ellipsis-shape', 'part 1 payload $["a"][0]', 'the object with "..." has 2 keys; it must have only "..." (RFC 9901 Section 4.2.4.2)'),
    ],
    'ellipsis-type': [
        ('error', 'ellipsis-shape', 'part 1 payload $["a"][0]', 'the "..." value is a JSON number, not a string (RFC 9901 Section 4.2.4.2)'),
    ],
    'ellipsis-object-key': [
        ('error', 'ellipsis-shape', 'part 1 payload $["..."]', 'the key "..." is only allowed alone in an array element (RFC 9901 Sections 4.1, 4.2.4.2)'),
    ],
    'digest-shape': [
        ('error', 'digest-shape', 'part 1 payload $["_sd"][0]', SHAPE),
        ('error', 'digest-shape', 'part 1 payload $["_sd"][1]', SHAPE),
    ],
    'duplicate-digest': [
        ('error', 'duplicate-digest', 'part 1 payload $["a"][0]', 'the digest also appears at part 1 payload $["_sd"][0] (RFC 9901 Sections 4.1, 7.1 step 4)'),
    ],
    'kind-in-sd': [
        ('error', 'disclosure-kind', 'part 1 payload $["_sd"][0]', 'the digest is in _sd, but the Disclosure in part 2 has 2 elements; _sd needs a 3-element Disclosure (RFC 9901 Section 7.1 step 3.c.ii.1)'),
    ],
    'kind-in-array': [
        ('error', 'disclosure-kind', 'part 1 payload $["a"][0]', 'the digest is an array element, but the Disclosure in part 2 has 3 elements; an array element needs a 2-element Disclosure (RFC 9901 Section 7.1 step 3.c.iii.1)'),
    ],
    'name-permanent': [
        ('error', 'name-exists', 'part 1 payload $["_sd"][0]', 'the Disclosure in part 2 names "iss", which already exists in this object (RFC 9901 Section 7.1 step 3.c.ii.3)'),
    ],
    'name-disclosed': [
        ('error', 'name-exists', 'part 1 payload $["_sd"][1]', 'the Disclosure in part 3 names "family_name", which already exists in this object (RFC 9901 Section 7.1 step 3.c.ii.3)'),
    ],
    'unreferenced': [
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
    ],
    'recursive-ok': [
        ('info', 'unmatched-digests', 'part 1 payload', '1 of 3 digests have no Disclosure; they are hidden claims or decoys, which is allowed (RFC 9901 Section 7.1 step 3.c.i)'),
    ],
    'recursive-orphan': [
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
        ('info', 'unmatched-digests', 'part 1 payload', '2 of 2 digests have no Disclosure; they are hidden claims or decoys, which is allowed (RFC 9901 Section 7.1 step 3.c.i)'),
    ],
    'nesting-depth': [
        ('error', 'nesting-depth', 'part 2 $[2]' + '[0]' * 49, 'the processed payload nests deeper than 100 levels; deeper values are not checked'),
    ],
    'duplicate-in-value': [
        ('error', 'duplicate-digest', 'part 2 $[2][1]', 'the digest also appears at part 2 $[2][0] (RFC 9901 Sections 4.1, 7.1 step 4)'),
    ],
    'orphan-chain': [
        ('error', 'unreferenced-disclosure', 'part 2', UNREF),
        ('error', 'unreferenced-disclosure', 'part 3', UNREF),
    ],
    'sha-512': [],
    'alg-truncated-64': [
        ('error', 'sd-alg-unsupported', 'part 1 payload $["_sd_alg"]', '_sd_alg "sha-256-64" is a truncated hash that is unfit for security (RFC 9901 Section 9.4)'),
    ],
    'kb-hash-mismatch': [
        ('error', 'sd-hash-mismatch', 'part 3 payload', 'sd_hash is "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0", but the sha-256 hash of the SD-JWT before the Key Binding JWT is ABlEIX9Yr1BIR7ZbC_fZbtLDxayY-lPt_A5t7rlG7Uo (RFC 9901 Section 4.3.1)'),
    ],
    'kb-ok': [],
    'kb-typ-missing': [
        ('error', 'kb-typ', 'part 3 header', 'typ is missing; it must be "kb+jwt" (RFC 9901 Section 4.3)'),
    ],
    'kb-typ-wrong': [
        ('error', 'kb-alg', 'part 3 header', 'alg is "none"; this JWT MUST be signed (RFC 9901 Section 4.3)'),
        ('error', 'kb-typ', 'part 3 header', 'typ is "JWT"; it must be "kb+jwt" (RFC 9901 Section 4.3)'),
    ],
    'kb-typ-type': [
        ('error', 'kb-alg', 'part 3 header', 'the header has no alg (RFC 9901 Section 4.3)'),
        ('error', 'kb-typ', 'part 3 header', 'typ is a JSON number; it must be "kb+jwt" (RFC 9901 Section 4.3)'),
    ],
    'kb-claims-missing': [
        ('error', 'kb-claim', 'part 3 payload', 'aud is missing (RFC 9901 Section 4.3)'),
        ('error', 'kb-claim', 'part 3 payload', 'iat is missing (RFC 9901 Section 4.3)'),
        ('error', 'kb-claim', 'part 3 payload', 'nonce is missing (RFC 9901 Section 4.3)'),
        ('error', 'kb-claim', 'part 3 payload', 'sd_hash is missing (RFC 9901 Section 4.3)'),
    ],
    'kb-claims-types': [
        ('error', 'kb-claim', 'part 3 payload', 'aud is a JSON array, not a single string (RFC 9901 Section 4.3)'),
        ('error', 'kb-claim', 'part 3 payload', 'iat is a JSON boolean, not a number (RFC 9901 Section 4.3)'),
        ('error', 'kb-claim', 'part 3 payload', 'nonce is a JSON number, not a string (RFC 9901 Section 4.3)'),
        ('error', 'kb-claim', 'part 3 payload', 'sd_hash is a JSON null, not a string (RFC 9901 Section 4.3)'),
    ],
    'kb-hash-alg-unknown': [
        ('error', 'sd-alg-unsupported', 'part 1 payload $["_sd_alg"]', '_sd_alg "md5" is not supported; this tool supports sha-256, sha-384 and sha-512 (RFC 9901 Section 4.1.1)'),
    ],
    'kb-shape': [
        ('error', 'jwt-shape', 'part 3', 'splits into 2 segments at "."; a JWT has 3 (RFC 9901 Section 4)'),
    ],
}


class RulesTests(unittest.TestCase):
    def test_finding_table(self):
        self.assertEqual(sorted(name for name, _, _ in CASES), sorted(FINDINGS))
        for name, text, expect in CASES:
            with self.subTest(case=name):
                report = run(text, expect)
                self.assertEqual(report[:6], COUNTS[name])
                self.assertEqual([tuple(f) for f in report.findings], FINDINGS[name])

    def test_every_code_is_covered(self):
        seen = set(f[1] for findings in FINDINGS.values() for f in findings)
        self.assertEqual(seen, set(CODES))

    def test_rfc_presentation(self):
        report = run(text_of("rfc-presentation.txt"))
        self.assertEqual(report[:6], ("sd-jwt+kb", "sha-256", 4, 10, 4, 6))
        self.assertEqual(codes(report), [("info", "unmatched-digests", "part 1 payload")])
        report = run(rfc_sd_jwt(), "sd-jwt")
        self.assertEqual(report[:6], ("sd-jwt", "sha-256", 4, 10, 4, 6))
        self.assertEqual(codes(report), [("info", "unmatched-digests", "part 1 payload")])

    def test_rfc_sd_hash(self):
        text = text_of("rfc-presentation.txt")
        sd_part = text[: text.rindex("~") + 1]
        self.assertEqual(codec.digest("sha-256", sd_part), "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY")
        report = run(dropped())
        self.assertEqual(report[:6], ("sd-jwt+kb", "sha-256", 3, 10, 3, 7))
        self.assertEqual(codes(report), [
            ("error", "sd-hash-mismatch", "part 5 payload"),
            ("info", "unmatched-digests", "part 1 payload"),
        ])
        self.assertEqual(report.findings[0].message, 'sd_hash is "0_Af-2B-EhLWX5ydh_w2xzwmO6iM66B_2QCEanI4fUY", but '
                         "the sha-256 hash of the SD-JWT before the Key Binding JWT is "
                         "iZUVeLaooEXH2uR8oma70nLc7kaFrbbrM1KuYoDF56s (RFC 9901 Section 4.3.1)")

    def test_decoded_json_hash_never_matches(self):
        report = run(text_of("decoded-hash.txt"))
        self.assertEqual(report[:6], ("sd-jwt", "sha-256", 1, 1, 0, 1))
        self.assertEqual(codes(report), [
            ("error", "unreferenced-disclosure", "part 2"),
            ("info", "unmatched-digests", "part 1 payload"),
        ])

    def test_sort_order(self):
        parts = [disclosure('["salt-%02d-aaaaaaaaaaaaaaaaaaaa", "c%d", 1]' % (i, i)) for i in range(11)]
        report = run(sd_jwt('{"iss": "https://issuer.example.com"}', parts), None)
        wheres = [f.where for f in report.findings]
        self.assertEqual(wheres[:3], ["part 2", "part 3", "part 4"])
        self.assertEqual(wheres[-1], "part 12")
        self.assertTrue(all(f.code == "unreferenced-disclosure" for f in report.findings[:11]))
        self.assertTrue(all(f.code == "salt-format" for f in report.findings[11:]))
        self.assertEqual(rules.sort_findings([
            rules.Finding("info", "b", "part 10", "m"),
            rules.Finding("warning", "a", "part 2", "m"),
            rules.Finding("error", "z", "part 10", "m"),
            rules.Finding("error", "a", "part 9", "m"),
            rules.Finding("error", "a", "input", "m"),
        ]), [
            rules.Finding("error", "a", "input", "m"),
            rules.Finding("error", "a", "part 9", "m"),
            rules.Finding("error", "z", "part 10", "m"),
            rules.Finding("warning", "a", "part 2", "m"),
            rules.Finding("info", "b", "part 10", "m"),
        ])

    def test_values_never_printed(self):
        secret_salt = "SALTMARKER7q"
        secret_value = "VALUEMARKER9z"
        texts = []
        for name in ("member_level", "iss"):
            item = disclosure('["%s", "%s", "%s"]' % (secret_salt, name, secret_value))
            texts.append(sd_jwt('{"iss": "x", "_sd": ["%s", "%s"]}' % (sha(item), sha(item)), [item]))
            texts.append(sd_jwt('{"iss": "x"}', [item, item]))
            texts.append(sd_jwt('{"a": [{"...": "%s"}]}' % sha(item), [item]))
        texts.append(sd_jwt("{}", [disclosure('["%s", "%s"]' % (secret_salt, secret_value))] * 1))
        for text in texts:
            for f in run(text).findings:
                self.assertNotIn(secret_salt, f.message + f.where)
                self.assertNotIn(secret_value, f.message + f.where)


if __name__ == "__main__":
    unittest.main()
