import unittest

from sd_jwt_check import reader
from tests.helpers import sample


class ReaderTests(unittest.TestCase):
    def test_whitespace_removed(self):
        self.assertEqual(reader.read_text(b" a.b.c~\r\n d \t~\n"), "a.b.c~d~")
        text = reader.read_text(sample("rfc-presentation.txt"))
        self.assertEqual(len(text), 1859)
        self.assertEqual(text.count("~"), 5)

    def test_input_errors_table(self):
        allowed = "A-Z a-z 0-9 - _ . ~"
        table = [
            (b"", "the input is empty"),
            (b" \r\n\t ", "the input is empty"),
            (b"abc=~", "byte 0x3d at offset 3 is not allowed; an SD-JWT uses only %s; base64url in an SD-JWT has no = padding" % allowed),
            (b"a b+c", "byte 0x2b at offset 3 is not allowed; an SD-JWT uses only %s" % allowed),
            (b"ab\xc3\xb6", "byte 0xc3 at offset 2 is not allowed; an SD-JWT uses only %s" % allowed),
            (b"ab\x00", "byte 0x00 at offset 2 is not allowed; an SD-JWT uses only %s" % allowed),
            (b"a\x0bb", "byte 0x0b at offset 1 is not allowed; an SD-JWT uses only %s" % allowed),
            (b"a.b.c" + b"~" * 1002, "the input has more than 1000 Disclosures"),
        ]
        for data, reason in table:
            with self.subTest(data=data[:12]):
                with self.assertRaises(reader.InputError) as caught:
                    reader.read_text(data)
                self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(reader.read_text(b"a.b.c" + b"~" * 1001), "a.b.c" + "~" * 1001)
        self.assertFalse(issubclass(reader.InputError, ValueError))


if __name__ == "__main__":
    unittest.main()
