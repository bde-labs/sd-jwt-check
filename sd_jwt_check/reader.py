MAX_BYTES = 262144
MAX_PARTS = 1002


class InputError(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def read_text(data: bytes) -> str:
    result = []
    for i, byte in enumerate(data):
        if byte in b' \t\r\n': continue
        if not (65 <= byte <= 90 or 97 <= byte <= 122 or 48 <= byte <= 57 or byte in b'-_.~'):
            reason = 'byte 0x%02x at offset %d is not allowed; an SD-JWT uses only A-Z a-z 0-9 - _ . ~' % (byte, i)
            if byte == 61: reason += '; base64url in an SD-JWT has no = padding'
            raise InputError(reason)
        result.append(chr(byte))
    text = ''.join(result)
    if not text: raise InputError('the input is empty')
    if text.count('~') + 1 > MAX_PARTS: raise InputError('the input has more than 1000 Disclosures')
    return text
