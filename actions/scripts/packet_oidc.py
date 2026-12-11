#!/usr/bin/env python3
"""Sign and verify a run-bound packet proof in private GitHub repositories."""
import argparse
import base64
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from github_identity import identity
from oci_registry import digest, unique_object
from release_packet import read


HOST = 'token.actions.githubusercontent.com'
ISSUER = 'https://' + HOST
AUDIENCE = 'komizo-packet:'
MAX_TOKEN = 24 << 10
MAX_KEYS = 64 << 10


def decoded(text):
    if not isinstance(text, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', text):
        raise ValueError('invalid OIDC encoding')
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def keys():
    connection = http.client.HTTPSConnection(HOST, timeout=10)
    try:
        connection.request('GET', '/.well-known/jwks')
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError('GitHub OIDC key lookup failed')
        body = response.read(MAX_KEYS + 1)
        if len(body) > MAX_KEYS:
            raise ValueError('GitHub OIDC key set is oversized')
        return json.loads(body, object_pairs_hook=unique_object)['keys']
    finally:
        connection.close()


def der(tag, data):
    size = len(data)
    if size < 128:
        length = bytes([size])
    else:
        encoded = size.to_bytes((size.bit_length() + 7) // 8, 'big')
        length = bytes([0x80 | len(encoded)]) + encoded
    return bytes([tag]) + length + data


def public_key(key):
    modulus, exponent = decoded(key['n']), decoded(key['e'])
    if not 256 <= len(modulus) <= 512 or exponent != b'\x01\x00\x01':
        raise ValueError('unsupported GitHub signing key')
    modulus = b'\x00' + modulus if modulus[0] & 0x80 else modulus
    rsa = der(0x30, der(0x02, modulus) + der(0x02, exponent))
    rsa_encryption = bytes.fromhex('300d06092a864886f70d0101010500')
    return der(0x30, rsa_encryption + der(0x03, b'\x00' + rsa))


def claims(token, key_lookup=keys):
    if not 0 < len(token) <= MAX_TOKEN or token.count('.') != 2:
        raise ValueError('bounded OIDC packet proof required')
    header, body, signature = token.split('.')
    envelope = json.loads(decoded(header), object_pairs_hook=unique_object)
    if envelope.get('alg') != 'RS256' or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', envelope.get('kid', '')):
        raise ValueError('unrecognized GitHub OIDC signature algorithm or key')
    selected = [key for key in key_lookup() if key.get('kid') == envelope['kid'] and key.get('kty') == 'RSA'
                and key.get('use') == 'sig' and key.get('alg') in (None, 'RS256')]
    if len(selected) != 1:
        raise ValueError('OIDC signature does not select exactly one trusted GitHub key')
    with tempfile.TemporaryDirectory(prefix='komizo-oidc-') as name:
        directory = Path(name)
        (directory / 'key.der').write_bytes(public_key(selected[0]))
        (directory / 'signature').write_bytes(decoded(signature))
        verified = subprocess.run(['openssl', 'dgst', '-sha256', '-keyform', 'DER', '-verify',
                                   str(directory / 'key.der'), '-signature', str(directory / 'signature')],
                                  input=(header + '.' + body).encode('ascii'), stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=10)
    if verified.returncode:
        raise ValueError('invalid GitHub OIDC packet signature')
    return json.loads(decoded(body), object_pairs_hook=unique_object)


def admit(token, inventory, environment, provider, check_run, artifact_time, *, verify=claims, now=None):
    now = datetime.now(timezone.utc) if now is None else now
    timestamp = datetime.fromisoformat(artifact_time.replace('Z', '+00:00'))
    age = (now - timestamp).total_seconds()
    if not -5 <= age <= 3 * 3600:
        raise ValueError('packet proof artifact is outside the current delivery window')
    verified = verify(token)
    expected = {'iss': ISSUER, 'aud': AUDIENCE + digest(inventory),
                'repository': environment['GITHUB_REPOSITORY'], 'repository_id': environment['GITHUB_REPOSITORY_ID'],
                'repository_visibility': 'private', 'ref': 'refs/heads/main',
                'sha': environment['GITHUB_SHA'], 'workflow_sha': environment['GITHUB_WORKFLOW_SHA'],
                'workflow_ref': environment['GITHUB_WORKFLOW_REF'], 'event_name': environment['GITHUB_EVENT_NAME'],
                'run_id': environment['GITHUB_RUN_ID'], 'run_attempt': environment['GITHUB_RUN_ATTEMPT'],
                'job_workflow_ref': f'nicodes/komizo/.github/workflows/attest-packet-private.yml@{provider}',
                'job_workflow_sha': provider, 'runner_environment': 'github-hosted'}
    if (any(verified.get(name) != value for name, value in expected.items())
            or str(verified.get('check_run_id')) != check_run):
        raise ValueError('packet proof differs from the accepted runner, source or inventory')
    issued, start, expires = (verified.get(name) for name in ('iat', 'nbf', 'exp'))
    captured = int(timestamp.timestamp())
    if (any(type(value) is not int for value in (issued, start, expires))
            or not 0 < expires - issued <= 600 or not max(issued, start) - 5 <= captured <= expires):
        raise ValueError('GitHub stored the packet proof outside its signed validity window')


def main():
    from packet_publication import require_context
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', type=Path)
    parser.add_argument('proof', type=Path)
    parser.add_argument('--preview', action='store_true')
    args = parser.parse_args()
    require_context(os.environ, preview=args.preview)
    inventory = read(args.inventory)
    token = identity(os.environ, AUDIENCE + digest(inventory))
    fd = os.open(args.proof, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='ascii') as proof:
        proof.write(token)


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f'Private packet proof refused: {error}') from None
