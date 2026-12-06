import base64
import hashlib
import json
from typing import Any, Callable, Dict, List, NoReturn, Optional, Tuple, Union

ALPHABET = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_')
HASHES = {'sha-256': 'sha256', 'sha-384': 'sha384', 'sha-512': 'sha512'}
DIGEST_BYTES = {'sha-256': 32, 'sha-384': 48, 'sha-512': 64}
MAX_DEPTH = 64
MAX_NUMBER = 400


def decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def digest(alg: str, text: str) -> str:
    return encode(hashlib.new(HASHES[alg], text.encode('ascii')).digest())


def b64_problem(text: str) -> Optional[str]:
    for i, ch in enumerate(text):
        if ch not in ALPHABET:
            return 'has character %s at offset %d, which is not base64url (RFC 9901 Section 4)' % (json.dumps(ch), i)
    if len(text) % 4 == 1:
        return 'has length %d, which no base64url encoding has (RFC 4648 Section 5)' % len(text)
    if encode(decode(text)) != text:
        return 'has non-zero unused bits in its last character, so it is not canonical base64url (RFC 4648 Section 3.5)'
    return None


def type_name(value: Any) -> str:
    if isinstance(value, bool): return 'boolean'
    if value is None: return 'null'
    if isinstance(value, dict): return 'object'
    if isinstance(value, list): return 'array'
    if isinstance(value, str): return 'string'
    return 'number'


class _Problem(Exception):
    pass


def load(data: bytes) -> Tuple[Any, Optional[str]]:
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        return None, 'is not valid UTF-8'
    depth = 0
    string = False
    escape = False
    for ch in text:
        if string:
            if escape: escape = False
            elif ch == '\\': escape = True
            elif ch == '"': string = False
        elif ch == '"': string = True
        elif ch in '[{':
            depth += 1
            if depth > MAX_DEPTH: return None, 'nests deeper than 64 levels'
        elif ch in ']}': depth -= 1
    def pairs(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
        result = {}
        for key, value in items:
            if key in result: raise _Problem('repeats a member name')
            result[key] = value
        return result
    def number(token: str, convert: Callable[[str], Union[int, float]]) -> Union[int, float]:
        if len(token) > MAX_NUMBER: raise _Problem('has a number longer than 400 characters')
        value = convert(token)
        if isinstance(value, float) and abs(value) == float('inf'):
            raise _Problem('has a number too large for a double')
        return value
    def constant(token: str) -> NoReturn:
        raise _Problem('has %s, which JSON does not allow' % token)
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_int=lambda s: number(s, int),
                          parse_float=lambda s: number(s, float), parse_constant=constant), None
    except _Problem as exc:
        return None, str(exc)
    except (ValueError, RecursionError):
        return None, 'is not valid JSON'
