import json
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple
from sd_jwt_check import codec


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str


class Report(NamedTuple):
    kind: str
    sd_alg: str
    disclosures: int
    digests: int
    matched: int
    unmatched: int
    findings: List[Finding]


def quote(text: str) -> str:
    return json.dumps(text[:64])


def sort_findings(findings: List[Finding]) -> List[Finding]:
    def key(f: Finding) -> Tuple[int, int, str, str, str]:
        part = int(f.where.split()[1]) if f.where.startswith('part ') else 0
        return ({'error': 0, 'warning': 1, 'info': 2}[f.severity], part, f.where, f.code, f.message)
    return sorted(findings, key=key)


def check(text: str, expect: Optional[str] = None) -> Report:
    findings = []
    def add(code: str, where: str, message: str, severity: str = 'error') -> None:
        findings.append(Finding(severity, code, where, message))
    if '~' not in text:
        add('no-tilde', 'input', 'the input has no ~ separator, so it is a plain JWT, not an SD-JWT (RFC 9901 Section 4)')
        return Report('unknown', 'unknown', 0, 0, 0, 0, findings)
    parts = text.split('~')
    last = len(parts)
    kind = 'sd-jwt' if not parts[-1] else 'sd-jwt+kb'
    if expect and expect != kind:
        msg = ('expected an SD-JWT, whose last part is empty, but the last part is not empty' if expect == 'sd-jwt' else 'expected an SD-JWT+KB, but the last part is empty, so there is no Key Binding JWT')
        add('expect-mismatch', 'part %d' % last, msg + ' (RFC 9901 Section 4)')

    def jwt(text: str, n: int) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        where = 'part %d' % n
        segments = text.split('.')
        if len(segments) != 3:
            add('jwt-shape', where, 'splits into %d segments at "."; a JWT has 3 (RFC 9901 Section 4)' % len(segments))
            return None, None
        values = []
        for label, segment in zip(('header', 'payload', 'signature'), segments):
            loc = where + ' ' + label
            value = None
            if not segment:
                add('jwt-shape', loc, 'the %s segment is empty (RFC 9901 Section 4)' % label)
            else:
                problem = codec.b64_problem(segment)
                if problem: add('base64url', loc, 'the %s %s' % (label, problem))
                elif label != 'signature':
                    value, problem = codec.load(codec.decode(segment))
                    if problem: add('json', loc, 'the %s %s' % (label, problem))
                    elif not isinstance(value, dict):
                        add('json', loc, 'the %s is a JSON %s, not an object' % (label, codec.type_name(value)))
                        value = None
            values.append(value)
        return values[0], values[1]

    def alg_header(header: Optional[Dict[str, Any]], where: str, code: str, section: str) -> None:
        if header is None: return
        if 'alg' not in header: msg = 'the header has no alg'
        elif not isinstance(header['alg'], str): msg = 'alg is a JSON %s, not a string' % codec.type_name(header['alg'])
        elif header['alg'] == 'none': msg = 'alg is "none"; this JWT MUST be signed'
        else: return
        add(code, where, msg + ' (RFC 9901 Section %s)' % section)

    header, payload = jwt(parts[0], 1)
    alg_header(header, 'part 1 header', 'issuer-alg', '4.1')
    items = []
    seen = {}
    salts = {}
    for n, text_part in enumerate(parts[1:-1], 2):
        where = 'part %d' % n
        if not text_part:
            add('empty-part', where, 'the Disclosure is empty (two ~ in a row) (RFC 9901 Section 4)')
            continue
        if text_part in seen:
            add('duplicate-disclosure', where, 'the same Disclosure was already sent as part %d (RFC 9901 Section 4)' % seen[text_part])
            continue
        seen[text_part] = n
        value = None
        problem = codec.b64_problem(text_part)
        if problem: add('base64url', where, 'the Disclosure ' + problem)
        else:
            value, problem = codec.load(codec.decode(text_part))
            if problem: add('json', where, 'the Disclosure ' + problem)
            elif not isinstance(value, list):
                add('disclosure-shape', where, 'the Disclosure is a JSON %s, not an array (RFC 9901 Section 4.2)' % codec.type_name(value))
                problem = True
            elif len(value) not in (2, 3):
                add('disclosure-shape', where, 'the Disclosure array has %d elements; it needs 3 (salt, name, value) or 2 (salt, value) (RFC 9901 Sections 4.2.1, 4.2.2)' % len(value))
                problem = True
            elif not isinstance(value[0], str):
                add('disclosure-shape', where, 'the salt is a JSON %s, not a string (RFC 9901 Section 4.2.1)' % codec.type_name(value[0]))
                problem = True
            elif len(value) == 3 and not isinstance(value[1], str):
                add('disclosure-shape', where, 'the claim name is a JSON %s, not a string (RFC 9901 Section 4.2.1)' % codec.type_name(value[1]))
                problem = True
            elif len(value) == 3 and value[1] in ('_sd', '...'):
                add('reserved-name', where, 'the claim name %s is reserved (RFC 9901 Section 4.2.1)' % quote(value[1]))
                problem = True
        if problem: value = None
        items.append((text_part, n, value))
        if value is not None:
            salt = value[0]
            if salt in salts:
                add('duplicate-salt', where, 'the salt is the same as in part %d; every claim needs a new salt (RFC 9901 Section 9.3)' % salts[salt])
            else:
                salts[salt] = n
                if salt and all(c in codec.ALPHABET for c in salt) and len(salt) % 4 != 1:
                    size = len(salt) * 3 // 4
                    if size < 16: add('short-salt', where, 'the salt decodes to %d bytes; RFC 9901 Section 9.3 recommends at least 128 bits (16 bytes) of randomness' % size, 'warning')
                else: add('salt-format', where, 'the salt is not base64url, so its length in bytes is not checked', 'info')
    alg = 'unknown'
    if payload is not None:
        alg = payload.get('_sd_alg', 'sha-256')
        if not isinstance(alg, str): msg = '_sd_alg is a JSON %s, not a string (RFC 9901 Section 4.1.1)' % codec.type_name(alg)
        elif alg in ('sha-256-32', 'sha-256-64', 'sha-256-120', 'sha-256-128'): msg = '_sd_alg %s is a truncated hash that is unfit for security (RFC 9901 Section 9.4)' % quote(alg)
        elif alg not in codec.HASHES: msg = '_sd_alg %s is not supported; this tool supports sha-256, sha-384 and sha-512 (RFC 9901 Section 4.1.1)' % quote(alg)
        else: msg = None
        if msg:
            add('sd-alg-unsupported', 'part 1 payload $["_sd_alg"]', msg)
            alg = 'unsupported'
    counts = [0, 0, 0]
    referenced = set()
    if alg in codec.HASHES:
        mapping = {codec.digest(alg, t): (n, value) for t, n, value in items}
        seen_digests = {}
        def digest(value: str, where: str, keys: Optional[Set[str]], depth: int) -> None:
            if codec.b64_problem(value) or len(codec.decode(value)) != codec.DIGEST_BYTES[alg]:
                add('digest-shape', where, 'the digest is not the base64url encoding of a %d-byte %s hash (RFC 9901 Sections 4.2.3, 4.2.5)' % (codec.DIGEST_BYTES[alg], alg))
                return
            counts[0] += 1
            if value in seen_digests:
                add('duplicate-digest', where, 'the digest also appears at %s (RFC 9901 Sections 4.1, 7.1 step 4)' % seen_digests[value])
                return
            seen_digests[value] = where
            if value not in mapping:
                counts[2] += 1
                return
            counts[1] += 1
            n, disclosure = mapping[value]
            referenced.add(n)
            if disclosure is None: return
            if keys is not None:
                if len(disclosure) != 3:
                    add('disclosure-kind', where, 'the digest is in _sd, but the Disclosure in part %d has 2 elements; _sd needs a 3-element Disclosure (RFC 9901 Section 7.1 step 3.c.ii.1)' % n)
                    return
                name = disclosure[1]
                if name in keys:
                    add('name-exists', where, 'the Disclosure in part %d names %s, which already exists in this object (RFC 9901 Section 7.1 step 3.c.ii.3)' % (n, quote(name)))
                keys.add(name)
                index = 2
            else:
                if len(disclosure) != 2:
                    add('disclosure-kind', where, 'the digest is an array element, but the Disclosure in part %d has 3 elements; an array element needs a 2-element Disclosure (RFC 9901 Section 7.1 step 3.c.iii.1)' % n)
                    return
                index = 1
            walk(disclosure[index], 'part %d $[%d]' % (n, index), depth + 1)
        def walk(value: Any, where: str, depth: int) -> None:
            if depth > 100:
                add('nesting-depth', where, 'the processed payload nests deeper than 100 levels; deeper values are not checked')
                return
            if isinstance(value, dict):
                if depth and '_sd_alg' in value:
                    add('sd-alg-nested', where + '["_sd_alg"]', '_sd_alg is only allowed at the top level of the payload (RFC 9901 Section 4.1.1)')
                if '_sd' in value:
                    sd = value['_sd']
                    loc = where + '["_sd"]'
                    if not isinstance(sd, list): add('sd-shape', loc, '_sd is a JSON %s, not an array of strings (RFC 9901 Section 4.2.4.1)' % codec.type_name(sd))
                    else:
                        keys = set(value) - {'_sd'}
                        for i, item in enumerate(sd):
                            pos = loc + '[%d]' % i
                            if not isinstance(item, str): add('sd-shape', pos, 'the _sd entry is a JSON %s, not a string (RFC 9901 Section 4.2.4.1)' % codec.type_name(item))
                            else: digest(item, pos, keys, depth)
                for key, item in value.items():
                    if key == '_sd': continue
                    loc = where + '[' + quote(key) + ']'
                    if key == '...': add('ellipsis-shape', loc, 'the key "..." is only allowed alone in an array element (RFC 9901 Sections 4.1, 4.2.4.2)')
                    walk(item, loc, depth + 1)
            elif isinstance(value, list):
                for i, item in enumerate(value):
                    loc = where + '[%d]' % i
                    if isinstance(item, dict) and '...' in item:
                        if depth + 1 > 100:
                            add('nesting-depth', loc, 'the processed payload nests deeper than 100 levels; deeper values are not checked')
                        elif len(item) != 1: add('ellipsis-shape', loc, 'the object with "..." has %d keys; it must have only "..." (RFC 9901 Section 4.2.4.2)' % len(item))
                        elif not isinstance(item['...'], str): add('ellipsis-shape', loc, 'the "..." value is a JSON %s, not a string (RFC 9901 Section 4.2.4.2)' % codec.type_name(item['...']))
                        else: digest(item['...'], loc, None, depth + 1)
                    else: walk(item, loc, depth + 1)
        walk(payload, 'part 1 payload $', 0)
        for _, n, _ in items:
            if n not in referenced: add('unreferenced-disclosure', 'part %d' % n, 'no digest in the payload or in another referenced Disclosure matches this Disclosure (RFC 9901 Section 7.1 step 5)')
        if counts[2]: add('unmatched-digests', 'part 1 payload', '%d of %d digests have no Disclosure; they are hidden claims or decoys, which is allowed (RFC 9901 Section 7.1 step 3.c.i)' % (counts[2], counts[0]), 'info')
    if kind == 'sd-jwt+kb':
        kh, kp = jwt(parts[-1], last)
        hw, pw = 'part %d header' % last, 'part %d payload' % last
        if kh is not None:
            if 'typ' not in kh: msg = 'typ is missing'
            elif not isinstance(kh['typ'], str): msg = 'typ is a JSON %s' % codec.type_name(kh['typ'])
            elif kh['typ'] != 'kb+jwt': msg = 'typ is %s' % quote(kh['typ'])
            else: msg = None
            if msg: add('kb-typ', hw, msg + '; it must be "kb+jwt" (RFC 9901 Section 4.3)')
            alg_header(kh, hw, 'kb-alg', '4.3')
        if kp is not None:
            for name in ('iat', 'aud', 'nonce', 'sd_hash'):
                if name not in kp: msg = '%s is missing' % name
                elif name == 'iat' and (not isinstance(kp[name], (int, float)) or isinstance(kp[name], bool)): msg = 'iat is a JSON %s, not a number' % codec.type_name(kp[name])
                elif name != 'iat' and not isinstance(kp[name], str): msg = '%s is a JSON %s, not a %sstring' % (name, codec.type_name(kp[name]), 'single ' if name == 'aud' else '')
                else: msg = None
                if msg: add('kb-claim', pw, msg + ' (RFC 9901 Section 4.3)')
            if alg in codec.HASHES and isinstance(kp.get('sd_hash'), str):
                actual = codec.digest(alg, text[:text.rindex('~') + 1])
                if kp['sd_hash'] != actual: add('sd-hash-mismatch', pw, 'sd_hash is %s, but the %s hash of the SD-JWT before the Key Binding JWT is %s (RFC 9901 Section 4.3.1)' % (quote(kp['sd_hash']), alg, actual))
    return Report(kind, alg, len(parts) - 2, *counts, sort_findings(findings))
