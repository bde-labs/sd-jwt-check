import argparse
import contextlib
import json
import sys
from typing import Any, Callable, List, Optional, TextIO
from sd_jwt_check import reader, rules


def main(argv: Optional[List[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, opener: Callable[..., Any] = open) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    parser = argparse.ArgumentParser(prog='sd-jwt-check', allow_abbrev=False, description='Check the structure and hashes of one saved SD-JWT or SD-JWT+KB (RFC 9901). Signatures are never verified.')
    sub = parser.add_subparsers(dest='command', required=True)
    check = sub.add_parser('check', allow_abbrev=False)
    check.add_argument('file')
    check.add_argument('--expect', choices=['sd-jwt', 'sd-jwt+kb'])
    check.add_argument('--json', action='store_true')
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        with opener(args.file, 'rb') as handle:
            data = handle.read(reader.MAX_BYTES + 1)
    except (OSError, ValueError):
        print('sd-jwt-check: error: cannot read the file %s' % json.dumps(args.file), file=stderr)
        return 2
    if len(data) > reader.MAX_BYTES:
        print('sd-jwt-check: error: the file %s is larger than 262144 bytes' % json.dumps(args.file), file=stderr)
        return 2
    try:
        text = reader.read_text(data)
    except reader.InputError as exc:
        print('sd-jwt-check: error: %s: %s' % (json.dumps(args.file), exc.reason), file=stderr)
        return 2
    report = rules.check(text, args.expect)
    counts = {s: sum(f.severity == s for f in report.findings) for s in ('error', 'warning', 'info')}
    result = 'FAIL' if counts['error'] else 'PASS'
    if args.json:
        obj = dict(command='check', file=args.file, type=report.kind, sd_alg=report.sd_alg,
                   disclosures=report.disclosures, digests=report.digests, matched=report.matched,
                   unmatched=report.unmatched, findings=[f._asdict() for f in report.findings],
                   errors=counts['error'], warnings=counts['warning'], infos=counts['info'],
                   result=result, signatures_verified=False)
        print(json.dumps(obj, sort_keys=True, ensure_ascii=True, indent=2), file=stdout)
    else:
        for f in report.findings:
            print('%s: %s: %s: %s' % f, file=stdout)
        print('summary: type=%s sd_alg=%s disclosures=%d digests=%d matched=%d unmatched=%d' % report[:6], file=stdout)
        print('check: %s (%d errors, %d warnings, %d info); signatures were not verified' % (result, counts['error'], counts['warning'], counts['info']), file=stdout)
    return 1 if counts['error'] else 0


if __name__ == '__main__':
    sys.exit(main())
