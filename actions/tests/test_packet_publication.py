import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import oci_registry
from packet_deployment import admit as admit_publication
from packet_publication import accepted_attempt, admit


ENVIRONMENT = {
    'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_REPOSITORY': 'example/fixture',
    'GITHUB_REPOSITORY_ID': '123', 'GITHUB_REF': 'refs/heads/main',
    'GITHUB_WORKFLOW_REF': 'example/fixture/.github/workflows/deploy.yml@refs/heads/main',
    'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_RUN_ID': '1000', 'GITHUB_RUN_ATTEMPT': '2',
    'GITHUB_SHA': 'a' * 40, 'GITHUB_WORKFLOW_SHA': 'a' * 40,
}


def attestation(attempt='2', repository_id='123'):
    invocation = f'https://github.com/example/fixture/actions/runs/1000/attempts/{attempt}'
    return {'verificationResult': {
        'signature': {'certificate': {'sourceRepositoryIdentifier': repository_id}},
        'statement': {'predicate': {'runDetails': {'metadata': {'invocationId': invocation}}}},
    }}


def write(path, value):
    path.write_bytes(oci_registry.canonical(value))


def packet(path, *, legacy=False, validation_fields=None):
    payload = b'test static payload'
    (path / 'metadata').mkdir()
    (path / 'static').mkdir()
    (path / 'static/web.tar.gz').write_bytes(payload)
    payload_digest = oci_registry.digest(payload)
    manifest_digest = oci_registry.digest(oci_registry.artifact_manifest(payload_digest, len(payload)))
    descriptor = {'kind': 'komizo.release', 'version': 1, 'application': 'fixture',
                  'source': {'repository': 'example/fixture', 'repository_id': '123', 'revision': 'a' * 40},
                  'artifacts': {'web': {'kind': 'archive', 'reference': 'ghcr.io/example/fixture-web@' + manifest_digest,
                                        'digest': payload_digest, 'size_bytes': len(payload), 'media_type': oci_registry.STATIC_LAYER}},
                  'workload': {'assets': {'web': {'artifact': 'web'}}}}
    write(path / 'release.json', descriptor)
    release_digest = oci_registry.digest((path / 'release.json').read_bytes())
    if legacy:
        receipt = 'metadata/renderer.json'
        write(path / receipt, {'version': 1, 'release_digest': release_digest,
                               'renderer': {'repository': 'nicodes/komizo'}})
    else:
        receipt = 'metadata/validation.json'
        write(path / receipt, {'version': 1, 'release_digest': release_digest,
                               'komizo': {'repository': 'nicodes/komizo', 'version': '0.7.0'},
                               **(validation_fields or {})})
    files = {}
    for name, kind in [('release.json', 'release'), ('static/web.tar.gz', 'static'), (receipt, 'metadata')]:
        data = (path / name).read_bytes()
        files[name] = {'sha256': oci_registry.digest(data)[7:], 'size': len(data), 'type': kind}
    write(path / 'inventory.json', {'version': 1, 'files': files})
    return descriptor, release_digest


class PacketPublicationTest(unittest.TestCase):
    def test_attestation_must_bind_the_repository_and_current_attempt(self):
        accepted_attempt([attestation()], ENVIRONMENT)
        with self.assertRaisesRegex(ValueError, 'workflow run and attempt'):
            accepted_attempt([attestation(attempt='1'), attestation(repository_id='321')], ENVIRONMENT)
        with self.assertRaisesRegex(ValueError, 'trusted main deploy workflow'):
            accepted_attempt([attestation()], {**ENVIRONMENT, 'GITHUB_WORKFLOW_REF': 'other/workflow'})

    def test_admit_checks_bytes_before_attestation(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw)
            _, digest = packet(path)
            commands = []

            def capture(command, **_):
                commands.append(command)
                return json.dumps([attestation()]).encode()

            self.assertEqual(admit(path, 'fixture', ENVIRONMENT, capture).release_digest, digest)
            self.assertIn('example/fixture/.github/workflows/deploy.yml', commands[0])
            (path / 'static/web.tar.gz').write_bytes(b'tampered payload')
            with self.assertRaisesRegex(ValueError, 'inventory'):
                admit(path, 'fixture', ENVIRONMENT, capture)
            self.assertEqual(len(commands), 1)

    def test_admit_rejects_legacy_or_invalid_validation_receipts(self):
        broken = (
            {'legacy': True},
            {'validation_fields': {'version': True}},
            {'validation_fields': {'release_digest': 'sha256:' + '0' * 64}},
            {'validation_fields': {'komizo': {'repository': 'example/other', 'version': '1.0.0'}}},
            {'validation_fields': {'komizo': {'repository': 'nicodes/komizo', 'version': ''}}},
            {'validation_fields': {'renderer': {}}},
        )
        for options in broken:
            with self.subTest(options=options), tempfile.TemporaryDirectory() as raw:
                path = Path(raw)
                packet(path, **options)
                with self.assertRaisesRegex(ValueError, 'validation receipt'):
                    admit(path, 'fixture', ENVIRONMENT, self.fail)

    def test_deploy_receipt_must_name_all_published_artifacts(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw)
            descriptor, digest = packet(path)
            receipt = {'kind': 'komizo.packet-publication', 'version': 1, 'source': descriptor['source'],
                       'release_digest': digest, 'inventory_digest': oci_registry.digest((path / 'inventory.json').read_bytes()),
                       'run_id': '1000', 'run_attempt': '2', 'workflow_ref': ENVIRONMENT['GITHUB_WORKFLOW_REF'],
                       'published': {'web': descriptor['artifacts']['web']['reference']}}
            write(path / 'publication.json', receipt)
            self.assertEqual(admit_publication(path, 'fixture', ENVIRONMENT).release_digest, digest)
            write(path / 'publication.json', {**receipt, 'published': {}})
            with self.assertRaisesRegex(ValueError, 'exact accepted packet'):
                admit_publication(path, 'fixture', ENVIRONMENT)

    def test_activation_history_requires_the_current_pinned_adapter(self):
        import packet_activation

        sha = 'a' * 40
        old = 'nicodes/komizo-actions/.github/workflows/deploy-packet.yml@' + sha
        new = 'nicodes/komizo/.github/workflows/deploy-packet.yml@' + sha
        self.assertEqual(packet_activation.adapter({'referenced_workflows': [{'path': new, 'sha': sha}]}), sha)
        self.assertIsNone(packet_activation.adapter({'referenced_workflows': []}))
        self.assertIsNone(packet_activation.adapter({'referenced_workflows': [
            {'path': 'example/elsewhere/.github/workflows/other.yml@' + sha, 'sha': sha}]}))
        for rows in ([{'path': new, 'sha': sha}, {'path': new, 'sha': sha}],
                     [{'path': new, 'sha': 'b' * 40}], [{'path': new, 'sha': 'not-a-commit'}],
                     [{'path': 'example/elsewhere/.github/workflows/deploy-packet.yml@' + sha, 'sha': sha}],
                     [{'path': packet_activation.PROVIDER, 'sha': sha}]):
            with self.assertRaisesRegex(ValueError, 'one exact immutable delivery adapter'):
                packet_activation.adapter({'referenced_workflows': rows})
        for rows in ([{'path': old, 'sha': sha}], [{'path': old, 'sha': sha}, {'path': new, 'sha': sha}],
                     [{'path': 'nicodes/komizo-actions/.github/workflows/publish-packet.yml@' + sha, 'sha': sha}]):
            run = {'referenced_workflows': rows}
            with self.assertRaisesRegex(ValueError, 'retired Komizo workflow provider'):
                packet_activation.resolve({'repository': 'example/fixture'}, {'run_id': 1}, {}, self.fail,
                                          lambda _: run)

    def test_packet_history_requires_the_exact_ready_deploy_receipt(self):
        from shutil import copyfile
        from unittest.mock import patch
        import packet_activation

        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw)
            descriptor, release_digest = packet(path)
            receipt = {'kind': 'komizo.packet-publication', 'version': 1, 'source': descriptor['source'],
                       'release_digest': release_digest, 'inventory_digest': oci_registry.digest((path / 'inventory.json').read_bytes()),
                       'run_id': '1000', 'run_attempt': '2', 'workflow_ref': ENVIRONMENT['GITHUB_WORKFLOW_REF'],
                       'published': {'web': descriptor['artifacts']['web']['reference']}}
            write(path / 'publication.json', receipt)
            operation = {'kind': 'komizo.operation', 'version': 1, 'application': 'fixture', 'instance': 'production',
                         'operation_id': 'e' * 32, 'release_digest': release_digest, 'phase': 'ready',
                         'ok': True, 'reconciliation_required': False}
            write(path / 'komizo-operation.json', operation)
            repo = {'full_name': 'example/fixture', 'id': 123}
            source = ENVIRONMENT['GITHUB_SHA']
            provider = 'f' * 40
            workflow = '.github/workflows/deploy.yml'
            run = {'id': 1000, 'head_sha': source, 'head_branch': 'main', 'event': 'workflow_dispatch',
                   'path': workflow, 'repository': repo, 'head_repository': repo, 'run_attempt': 2,
                   'referenced_workflows': [{'path': packet_activation.PROVIDER + '@' + provider, 'sha': provider}]}
            job = {'id': 20, 'run_id': 1000, 'run_attempt': 2, 'head_sha': source, 'conclusion': 'success', 'name': 'Host / Deploy'}
            deployment = {'revision': source, 'run_id': 1000, 'job_id': 20, 'deployment_id': 30, 'state': 'success'}
            config = {'repository': 'example/fixture', 'application': 'fixture', 'workflow': workflow}

            def lookup(route):
                return run if route.endswith('/1000') else job

            def retrieve(repository, revision, run, attempt, destination, lookup, *, prefix, members):
                self.assertEqual((repository, revision, run, attempt), ('example/fixture', source, '1000', '2'))
                destination.mkdir()
                for name in members:
                    copyfile(path / name, destination / name)
                return destination

            with patch.object(packet_activation.authorize, 'retrieve', side_effect=retrieve):
                accepted = packet_activation.resolve(config, deployment, {}, self.fail, lookup)
                self.assertEqual(accepted['operation'], operation)
                self.assertEqual(accepted['current_state'], 'unobserved')
                write(path / 'komizo-operation.json', {**operation, 'phase': 'prepared_stopped'})
                with self.assertRaisesRegex(ValueError, 'successful exact ready operation'):
                    packet_activation.resolve(config, deployment, {}, self.fail, lookup)
