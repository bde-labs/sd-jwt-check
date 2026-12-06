import base64
import hashlib
import unittest

from sd_jwt_check import codec
from tests.helpers import D421, D421_DIGEST, b64

VARIANTS = [
    "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNXHUwMGY2Yml1cyJd",
    "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsImZhbWlseV9uYW1lIiwiTcO2Yml1cyJd",
    "WwoiXzI2YmM0TFQtYWM2cTJLSTZjQlc1ZXMiLAoiZmFtaWx5X25hbWUiLAoiTcO2Yml1cyIKXQ",
]


class CodecTests(unittest.TestCase):
    def test_rfc_disclosure_digest(self):
        self.assertEqual(codec.digest("sha-256", D421), D421_DIGEST)
        decoded = codec.decode(D421)
        wrong = b64(hashlib.sha256(decoded).digest())
        self.assertEqual(wrong, "uWwtXQ9_D3uy-ayoYe6ygcSlnqOS8-DQhek7B42ZXSo")
        self.assertNotEqual(wrong, D421_DIGEST)
        self.assertEqual(codec.digest("sha-384", "abc"), b64(hashlib.sha384(b"abc").digest()))
        self.assertEqual(codec.digest("sha-512", "abc"), b64(hashlib.sha512(b"abc").digest()))

    def test_rfc_encoding_variants(self):
        values = []
        digests = set()
        for text in [D421] + VARIANTS:
            self.assertIsNone(codec.b64_problem(text))
            value, reason = codec.load(codec.decode(text))
            self.assertIsNone(reason)
            values.append(value)
            digests.add(codec.digest("sha-256", text))
        self.assertEqual(values, [["_26bc4LT-ac6q2KI6cBW5es", "family_name", "M\u00f6bius"]] * 4)
        self.assertEqual(len(digests), 4)

    def test_b64_problem_table(self):
        table = [
            ("", None),
            ("QQ", None),
            ("QUI", None),
            ("QUJD", None),
            ("Q", "has length 1, which no base64url encoding has (RFC 4648 Section 5)"),
            ("QUJDR", "has length 5, which no base64url encoding has (RFC 4648 Section 5)"),
            ("QR", "has non-zero unused bits in its last character, so it is not canonical base64url (RFC 4648 Section 3.5)"),
            ("QUJ", "has non-zero unused bits in its last character, so it is not canonical base64url (RFC 4648 Section 3.5)"),
            ("ab.c", 'has character "." at offset 2, which is not base64url (RFC 9901 Section 4)'),
            ("ab+c", 'has character "+" at offset 2, which is not base64url (RFC 9901 Section 4)'),
            ("abc=", 'has character "=" at offset 3, which is not base64url (RFC 9901 Section 4)'),
        ]
        for text, expected in table:
            with self.subTest(text=text):
                self.assertEqual(codec.b64_problem(text), expected)
        for size in range(0, 70):
            data = bytes((i * 37 + 11) % 256 for i in range(size))
            text = base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
            self.assertIsNone(codec.b64_problem(text))
            self.assertEqual(codec.decode(text), data)
            self.assertEqual(codec.encode(data), text)

    def test_load_table(self):
        table = [
            (b'["a", 1, 2.5, true, null, {"b": []}]', ["a", 1, 2.5, True, None, {"b": []}], None),
            (b"\xff", None, "is not valid UTF-8"),
            (b"[1,", None, "is not valid JSON"),
            (b"", None, "is not valid JSON"),
            (b'{"a": 1, "a": 2}', None, "repeats a member name"),
            (b"[NaN]", None, "has NaN, which JSON does not allow"),
            (b"[-Infinity]", None, "has -Infinity, which JSON does not allow"),
            (b"[1e999]", None, "has a number too large for a double"),
            (b"[" + b"1" * 401 + b"]", None, "has a number longer than 400 characters"),
            (b"[" + b"1" * 400 + b"]", [int("1" * 400)], None),
            (b"[" * 64 + b"]" * 64, None, None),
            (b"[" * 65 + b"]" * 65, None, "nests deeper than 64 levels"),
            (b'["[[[[", "\\"{"]', ["[[[[", '"{'], None),
        ]
        for data, value, reason in table:
            with self.subTest(data=data[:20]):
                got_value, got_reason = codec.load(data)
                self.assertEqual(got_reason, reason)
                if reason is None and value is not None:
                    self.assertEqual(got_value, value)

    def test_type_names(self):
        table = [({}, "object"), ([], "array"), ("", "string"), (0, "number"), (0.5, "number"),
                 (True, "boolean"), (False, "boolean"), (None, "null")]
        for value, name in table:
            self.assertEqual(codec.type_name(value), name)


if __name__ == "__main__":
    unittest.main()
