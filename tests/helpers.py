import base64
import hashlib
import os

from sd_jwt_check import rules

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")
HEADER = '{"alg": "ES256", "typ": "example+sd-jwt"}'
KB_HEADER = '{"alg": "ES256", "typ": "kb+jwt"}'
D421 = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
D421_DIGEST = "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"
SALT = "_26bc4LT-ac6q2KI6cBW5es"


def b64(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def sha(text, name="sha256"):
    return b64(hashlib.new(name, text.encode("ascii")).digest())


def jwt(payload, header=HEADER):
    return "%s.%s.%s" % (b64(header), b64(payload), b64(bytes(range(64))))


def disclosure(json_text):
    return b64(json_text)


def sd_jwt(payload, disclosures, header=HEADER):
    return jwt(payload, header) + "~" + "".join(d + "~" for d in disclosures)


def kb(sd_hash, payload=None, header=KB_HEADER):
    if payload is None:
        payload = '{"nonce": "n-0S6", "aud": "https://verifier.example.org", "iat": 1748537244, "sd_hash": "%s"}' % sd_hash
    return jwt(payload, header)


def sample(name):
    with open(os.path.join(SAMPLES, name), "rb") as handle:
        return handle.read()


def text_of(name):
    return "".join(sample(name).decode("ascii").split())


def rfc_sd_jwt():
    return text_of("rfc-presentation.txt").rsplit("~", 1)[0] + "~"


def dropped():
    parts = text_of("rfc-presentation.txt").split("~")
    return "~".join(parts[:-2] + parts[-1:])


def codes(report):
    return [(f.severity, f.code, f.where) for f in report.findings]


def run(text, expect=None):
    return rules.check(text, expect)
