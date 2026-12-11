import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import oci_registry
import packet_oidc


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


class PacketOidcTest(unittest.TestCase):
    def test_real_openssl_signature_binds_the_claims(self):
        with tempfile.TemporaryDirectory() as name:
            private = Path(name) / 'key.pem'
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
                            '-out', str(private)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            modulus = subprocess.check_output(['openssl', 'rsa', '-in', str(private), '-noout', '-modulus'])
            value = bytes.fromhex(modulus.decode('ascii').strip().split('=', 1)[1])
            key = {'kid': 'packet-test', 'alg': 'RS256', 'kty': 'RSA', 'use': 'sig', 'n': encoded(value), 'e': 'AQAB'}
            header = encoded(json.dumps({'alg': 'RS256', 'kid': key['kid']}).encode())
            body = encoded(json.dumps({'aud': 'signed-test-value'}).encode())
            signed = f'{header}.{body}'.encode()
            signature = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', str(private)], input=signed)
            token = f'{signed.decode()}.{encoded(signature)}'
            self.assertEqual(packet_oidc.claims(token, lambda: [key]), {'aud': 'signed-test-value'})
            wrong = encoded(b'{"aud":"different-value"}')
            with self.assertRaisesRegex(ValueError, 'invalid GitHub OIDC packet signature'):
                packet_oidc.claims(f'{header}.{wrong}.{encoded(signature)}', lambda: [key])

    def test_claims_and_artifact_creation_bind_private_invocation(self):
        timestamp = datetime(2026, 12, 6, 1, 0, tzinfo=timezone.utc)
        captured = int(timestamp.timestamp())
        provider, source = 'b' * 40, 'a' * 40
        environment = {'GITHUB_REPOSITORY': 'example/fixture', 'GITHUB_REPOSITORY_ID': '123',
                       'GITHUB_SHA': source, 'GITHUB_WORKFLOW_SHA': source, 'GITHUB_EVENT_NAME': 'workflow_dispatch',
                       'GITHUB_WORKFLOW_REF': 'example/fixture/.github/workflows/deploy.yml@refs/heads/main',
                       'GITHUB_RUN_ID': '8000', 'GITHUB_RUN_ATTEMPT': '2'}
        raw = b'{"version":1}'
        claims = {'iss': packet_oidc.ISSUER, 'aud': packet_oidc.AUDIENCE + oci_registry.digest(raw),
                  'repository': 'example/fixture', 'repository_id': '123', 'repository_visibility': 'private',
                  'ref': 'refs/heads/main', 'sha': source, 'workflow_ref': environment['GITHUB_WORKFLOW_REF'],
                  'workflow_sha': source, 'event_name': 'workflow_dispatch', 'run_id': '8000', 'run_attempt': '2',
                  'job_workflow_ref': f'nicodes/komizo/.github/workflows/attest-packet-private.yml@{provider}',
                  'job_workflow_sha': provider, 'runner_environment': 'github-hosted', 'check_run_id': '28',
                  'iat': captured - 4, 'nbf': captured - 4, 'exp': captured + 296}
        now = timestamp + timedelta(minutes=45)
        packet_oidc.admit('test', raw, environment, provider, '28', timestamp.isoformat(), verify=lambda _: claims, now=now)
        with self.assertRaisesRegex(ValueError, 'source or inventory'):
            packet_oidc.admit('test', b'other', environment, provider, '28', timestamp.isoformat(), verify=lambda _: claims, now=now)
        with self.assertRaisesRegex(ValueError, 'signed validity window'):
            packet_oidc.admit('test', raw, environment, provider, '28', (timestamp + timedelta(minutes=10)).isoformat(),
                              verify=lambda _: claims, now=now)
        with self.assertRaisesRegex(ValueError, 'delivery window'):
            packet_oidc.admit('test', raw, environment, provider, '28', timestamp.isoformat(),
                              verify=lambda _: claims, now=timestamp + timedelta(hours=4))
