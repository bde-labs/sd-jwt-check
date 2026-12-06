import io
import json
import os
import subprocess
import sys
import unittest

from sd_jwt_check import cli
from tests.helpers import SAMPLES, dropped, sample

ROOT = os.path.dirname(SAMPLES)
NOTE = "signatures were not verified"
UNMATCHED = ("info: unmatched-digests: part 1 payload: %d of 10 digests have no Disclosure; they are hidden "
             "claims or decoys, which is allowed (RFC 9901 Section 7.1 step 3.c.i)")
OUTPUTS = {
    "rfc-presentation.txt": (0, [
        UNMATCHED % 6,
        "summary: type=sd-jwt+kb sd_alg=sha-256 disclosures=4 digests=10 matched=4 unmatched=6",
        "check: PASS (0 errors, 0 warnings, 1 info); " + NOTE,
    ]),
    "decoded-hash.txt": (1, [
        "error: unreferenced-disclosure: part 2: no digest in the payload or in another referenced Disclosure "
        "matches this Disclosure (RFC 9901 Section 7.1 step 5)",
        "info: unmatched-digests: part 1 payload: 1 of 1 digests have no Disclosure; they are hidden claims or "
        "decoys, which is allowed (RFC 9901 Section 7.1 step 3.c.i)",
        "summary: type=sd-jwt sd_alg=sha-256 disclosures=1 digests=1 matched=0 unmatched=1",
        "check: FAIL (1 errors, 0 warnings, 1 info); " + NOTE,
    ]),
    "bad-disclosures.txt": (1, [
        'error: duplicate-digest: part 1 payload $["_sd"][3]: the digest also appears at part 1 payload '
        '$["_sd"][0] (RFC 9901 Sections 4.1, 7.1 step 4)',
        "error: duplicate-salt: part 4: the salt is the same as in part 3; every claim needs a new salt "
        "(RFC 9901 Section 9.3)",
        'error: reserved-name: part 5: the claim name "_sd" is reserved (RFC 9901 Section 4.2.1)',
        "error: unreferenced-disclosure: part 5: no digest in the payload or in another referenced Disclosure "
        "matches this Disclosure (RFC 9901 Section 7.1 step 5)",
        "warning: short-salt: part 3: the salt decodes to 4 bytes; RFC 9901 Section 9.3 recommends at least "
        "128 bits (16 bytes) of randomness",
        "summary: type=sd-jwt sd_alg=sha-256 disclosures=4 digests=4 matched=3 unmatched=0",
        "check: FAIL (4 errors, 1 warnings, 0 info); " + NOTE,
    ]),
}


class MemoryOpener:
    def __init__(self, files):
        self.files = files

    def __call__(self, path, mode="r"):
        if path not in self.files:
            raise OSError("no such file")
        data = self.files[path]
        if isinstance(data, Exception):
            raise data
        return io.BytesIO(data)


def call(argv, files=None):
    out = io.StringIO()
    err = io.StringIO()
    opener = MemoryOpener(files) if files is not None else open
    code = cli.main(argv, stdout=out, stderr=err, opener=opener)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_sample_outputs(self):
        self.assertEqual(sorted(os.listdir(SAMPLES)), sorted(OUTPUTS))
        for name, (code, lines) in OUTPUTS.items():
            with self.subTest(sample=name):
                got = call(["check", os.path.join(SAMPLES, name)])
                self.assertEqual(got, (code, "\n".join(lines) + "\n", ""))
                data = sample(name)
                self.assertTrue(data.endswith(b"\n"))
                self.assertTrue(all(0x20 <= b <= 0x7E or b == 0x0A for b in data))

    def test_expect_flag(self):
        files = {"sd.txt": sample("rfc-presentation.txt").rsplit(b"~", 1)[0] + b"~\n"}
        self.assertEqual(call(["check", "sd.txt", "--expect", "sd-jwt"], files)[0], 0)
        code, out, err = call(["check", "sd.txt", "--expect", "sd-jwt+kb"], files)
        self.assertEqual((code, err), (1, ""))
        self.assertIn("error: expect-mismatch: part 6: expected an SD-JWT+KB, but the last part is empty, "
                      "so there is no Key Binding JWT (RFC 9901 Section 4)\n", out)
        path = os.path.join(SAMPLES, "rfc-presentation.txt")
        self.assertEqual(call(["check", path, "--expect", "sd-jwt+kb"])[0], 0)
        self.assertEqual(call(["check", path, "--expect", "sd-jwt"])[0], 1)

    def test_json_report(self):
        code, out, err = call(["check", "--json", "samples/dropped.txt"], {"samples/dropped.txt": dropped().encode()})
        self.assertEqual((code, err), (1, ""))
        self.assertTrue(out.endswith("}\n"))
        report = json.loads(out)
        self.assertEqual(out, json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2) + "\n")
        findings = report.pop("findings")
        self.assertEqual(report, {
            "command": "check", "digests": 10, "disclosures": 3, "errors": 1,
            "file": "samples/dropped.txt", "infos": 1, "matched": 3, "result": "FAIL",
            "sd_alg": "sha-256", "signatures_verified": False, "type": "sd-jwt+kb", "unmatched": 7,
            "warnings": 0,
        })
        self.assertEqual([(f["severity"], f["code"], f["where"]) for f in findings], [
            ("error", "sd-hash-mismatch", "part 5 payload"),
            ("info", "unmatched-digests", "part 1 payload"),
        ])
        self.assertEqual(sorted(findings[0]), ["code", "message", "severity", "where"])
        code, out, _ = call(["check", "x", "--json"], {"x": b"a.b.c"})
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["type"], "unknown")
        self.assertEqual(json.loads(out)["sd_alg"], "unknown")

    def test_input_errors(self):
        allowed = "A-Z a-z 0-9 - _ . ~"
        table = [
            ({}, 'cannot read the file "in.txt"'),
            ({"in.txt": IsADirectoryError("dir")}, 'cannot read the file "in.txt"'),
            ({"in.txt": ValueError("bad")}, 'cannot read the file "in.txt"'),
            ({"in.txt": b"a" * 262145}, 'the file "in.txt" is larger than 262144 bytes'),
            ({"in.txt": b"\n \n"}, '"in.txt": the input is empty'),
            ({"in.txt": b"a.b.c~\xef\xbb\xbf"}, '"in.txt": byte 0xef at offset 6 is not allowed; an SD-JWT uses only %s' % allowed),
            ({"in.txt": b"abc=~"}, '"in.txt": byte 0x3d at offset 3 is not allowed; an SD-JWT uses only %s; base64url in an SD-JWT has no = padding' % allowed),
        ]
        for files, reason in table:
            with self.subTest(reason=reason):
                self.assertEqual(call(["check", "in.txt"], files), (2, "", "sd-jwt-check: error: %s\n" % reason))
        code, out, _ = call(["check", "in.txt"], {"in.txt": b"a.b.c~" + b"A" * 262138})
        self.assertEqual(code, 1)
        self.assertIn("check: FAIL", out)

    def test_usage_errors(self):
        for argv in ([], ["scan", "x"], ["check"], ["check", "a", "b"], ["check", "x", "--expect", "jwt"],
                     ["check", "x", "--exp", "sd-jwt"], ["check", "x", "--js"], ["--json"]):
            with self.subTest(argv=argv):
                code, out, err = call(argv, {"x": b"a.b.c~"})
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("usage: sd-jwt-check"))
        code, out, err = call(["--help"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Signatures are never verified.", " ".join(out.split()))
        code, out, err = call(["check", "--help"])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("usage: sd-jwt-check check"))

    def test_readme_quickstart(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            readme = handle.read()
        for line in (
            "uvx --from git+https://github.com/bde-labs/sd-jwt-check sd-jwt-check check samples/bad-disclosures.txt",
            "pipx install git+https://github.com/bde-labs/sd-jwt-check",
            "python3 -B -m sd_jwt_check check samples/bad-disclosures.txt",
            "$ python3 -B -m sd_jwt_check check samples/rfc-presentation.txt",
            "It does not verify the Issuer or Holder signature, check expiry, or trust anything.",
            "A clean result does not mean the credential is valid.",
        ):
            self.assertIn(line + "\n", readme)
        self.assertIn("```text\n" + "\n".join(OUTPUTS["bad-disclosures.txt"][1]) + "\n```\n", readme)
        self.assertIn("rfc-presentation.txt\n" + "\n".join(OUTPUTS["rfc-presentation.txt"][1]) + "\n```\n", readme)
        for heading in ("## Quickstart", "## Usage", "## What it checks", "## Scope and non-goals", "## Contributing"):
            self.assertIn("\n" + heading + "\n", readme)
        self.assertTrue(readme.startswith("# sd-jwt-check\n\nCheck one saved SD-JWT"))

    def test_subprocess_module_entry(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        expected = "\n".join(OUTPUTS["rfc-presentation.txt"][1]) + "\n"
        for module in ("sd_jwt_check", "sd_jwt_check.cli"):
            with self.subTest(module=module):
                done = subprocess.run(
                    [sys.executable, "-B", "-m", module, "check", "samples/rfc-presentation.txt"],
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    universal_newlines=True, check=False,
                )
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, expected, ""))


if __name__ == "__main__":
    unittest.main()
