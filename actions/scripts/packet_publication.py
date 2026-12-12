#!/usr/bin/env python3
"""Admit an app-owned attested Komizo packet and publish its original bytes."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oci_registry
import publication
from release_packet import COMMIT, NUMBER, Packet, document, regular


MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
CONFIG = 'application/vnd.oci.image.config.v1+json'
LAYER_TYPES = {'application/vnd.oci.image.layer.v1.tar', 'application/vnd.oci.image.layer.v1.tar+gzip'}
MAX_METADATA = 1 << 20
MAX_IMAGE = 2 << 30
VALIDATION_RECEIPT = 'metadata/validation.json'


def require_context(environment, *, preview=False):
    repository = environment['GITHUB_REPOSITORY']
    controller = 'preview' if preview else 'deploy'
    events = {'issue_comment', 'workflow_dispatch'} if preview else {'push', 'workflow_dispatch'}
    workflow = f'{repository}/.github/workflows/{controller}.yml@refs/heads/main'
    if (environment.get('GITHUB_SERVER_URL') != 'https://github.com'
            or environment.get('GITHUB_REF') != 'refs/heads/main'
            or environment.get('GITHUB_WORKFLOW_REF') != workflow
            or environment.get('GITHUB_EVENT_NAME') not in events
            or not COMMIT.fullmatch(environment.get('GITHUB_SHA', ''))
            or environment.get('GITHUB_WORKFLOW_SHA') != environment['GITHUB_SHA']
            or any(not NUMBER.fullmatch(environment.get(key, '')) for key in
                   ['GITHUB_REPOSITORY_ID', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'])):
        raise ValueError(f'packet publication requires the exact trusted main {controller} workflow')
    return repository


def accepted_attempt(records, environment, *, preview=False):
    repository = require_context(environment, preview=preview)
    expected = (f'https://github.com/{repository}/actions/runs/{environment["GITHUB_RUN_ID"]}'
                f'/attempts/{environment["GITHUB_RUN_ATTEMPT"]}')
    for record in records:
        result = record['verificationResult']
        invocation = result['statement']['predicate']['runDetails']['metadata']['invocationId']
        certificate = result['signature']['certificate']
        if (invocation == expected
                and str(certificate.get('sourceRepositoryIdentifier')) == environment['GITHUB_REPOSITORY_ID']):
            return
    raise ValueError('packet attestation does not bind this workflow run and attempt')


def admit(path, application, environment, capture=subprocess.check_output, private_proof=None,
          *, preview=None, registry_paths=''):
    repository = require_context(environment, preview=preview is not None)
    packet_environment = environment
    if preview is not None:
        import packet_preview
        packet_preview.require_activation(preview, application, environment)
        packet_environment = dict(environment, GITHUB_SHA=preview['head'])
    packet = Packet(path, application=application, environment=packet_environment)
    if preview is not None:
        packet_preview.require_registry(packet.descriptor, registry_paths)
    if VALIDATION_RECEIPT not in packet.files or 'metadata/renderer.json' in packet.files:
        raise ValueError('packet requires its inventoried Komizo validation receipt')
    validation = document(packet.root / VALIDATION_RECEIPT)
    if (not isinstance(validation, dict) or set(validation) != {'version', 'release_digest', 'komizo'}
            or type(validation['version']) is not int or validation['version'] != 1
            or validation['release_digest'] != packet.release_digest):
        raise ValueError('Komizo validation receipt differs from the packet release')
    validator = validation['komizo']
    if (not isinstance(validator, dict) or set(validator) != {'repository', 'version'}
            or validator['repository'] != 'nicodes/komizo'
            or not isinstance(validator['version'], str) or not validator['version'].strip()):
        raise ValueError('Komizo validation receipt has an invalid validator identity')
    if private_proof is not None:
        admit_private(packet, environment, *private_proof)
    else:
        admit_attestation(packet, repository, environment, capture, preview=preview is not None)
    packet.unchanged()
    return packet


def admit_attestation(packet, repository, environment, capture, *, preview=False):
    controller = 'preview' if preview else 'deploy'
    output = capture(['gh', 'attestation', 'verify', str(packet.root / 'inventory.json'), '--repo', repository,
                      '--signer-workflow', f'{repository}/.github/workflows/{controller}.yml',
                      '--source-ref', 'refs/heads/main', '--source-digest', environment['GITHUB_SHA'],
                      '--deny-self-hosted-runners', '--format', 'json'], timeout=90)
    if len(output) > 4 << 20:
        raise ValueError('packet attestation response exceeds its bound')
    accepted_attempt(json.loads(output), environment, preview=preview)


def admit_private(packet, environment, artifact_id, provider, check_run):
    import authorize
    import packet_oidc
    from release_packet import read

    if not NUMBER.fullmatch(artifact_id) or not NUMBER.fullmatch(check_run) or not COMMIT.fullmatch(provider):
        raise ValueError('private packet proof requires an exact artifact, source and check run')
    repository = environment['GITHUB_REPOSITORY']
    source, run, attempt = (environment[name] for name in ('GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'))
    metadata = authorize.api(f'repos/{repository}/actions/artifacts/{artifact_id}')
    if (str(metadata.get('id')) != artifact_id or metadata.get('expired') is not False
            or str(metadata.get('workflow_run', {}).get('id')) != run
            or metadata.get('workflow_run', {}).get('head_sha') != source):
        raise ValueError('private packet proof artifact belongs to another execution')
    with tempfile.TemporaryDirectory(prefix='komizo-packet-proof-') as name:
        proof = Path(name) / 'proof'
        authorize.retrieve(repository, source, run, attempt, proof, prefix='komizo-packet-proof',
                           members={'packet-proof.jwt'}, artifact_id=artifact_id)
        token = read(proof / 'packet-proof.jwt', packet_oidc.MAX_TOKEN).decode('ascii')
        packet_oidc.admit(token, packet.inventory_raw, environment, provider, check_run, metadata['created_at'])


class ImageArchive:
    """Use the verified packet's OCI image bytes without loading a container."""

    def __init__(self, path, *, expected_reference, expected_config):
        self.path = path
        self.expected_manifest = expected_reference.rsplit('@', 1)[1]
        self.expected_config = expected_config
        self.files = {}

    def __enter__(self):
        from contextlib import ExitStack
        self.stack = ExitStack()
        try:
            stream, _ = self.stack.enter_context(regular(self.path, MAX_IMAGE))
            self.archive = self.stack.enter_context(tarfile.open(fileobj=stream, mode='r:'))
            self._inspect()
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exception):
        return self.stack.__exit__(*exception)

    def _inspect(self):
        for entry in self.archive:
            name = entry.name.removeprefix('./').rstrip('/')
            if entry.isdir() and name in {'', '.', 'blobs', 'blobs/sha256'} and entry.size == 0:
                continue
            if (not entry.isfile() or name in self.files or len(self.files) >= 132
                    or not (name in {'oci-layout', 'index.json'} or name.startswith('blobs/sha256/')
                            and oci_registry.DIGEST.fullmatch('sha256:' + name[13:]))):
                raise ValueError('invalid member in OCI image archive')
            self.files[name] = entry
        index = self._metadata('index.json')
        if self._metadata('oci-layout') != {'imageLayoutVersion': '1.0.0'}:
            raise ValueError('invalid OCI archive layout')
        manifests = index.get('manifests')
        if index.get('schemaVersion') != 2 or not isinstance(manifests, list) or len(manifests) != 1:
            raise ValueError('OCI index does not select exactly one manifest')
        manifest = manifests[0]
        if manifest.get('digest') != self.expected_manifest:
            raise ValueError('OCI image manifest differs from the release digest')
        self._check_blob(manifest, {MANIFEST})
        self.manifest_bytes = self._small(self._name(self.expected_manifest))
        value = json.loads(self.manifest_bytes, object_pairs_hook=oci_registry.unique_object)
        layers = value.get('layers')
        config = value.get('config')
        if (value.get('schemaVersion') != 2 or value.get('mediaType') != MANIFEST
                or not isinstance(layers, list) or len(layers) > 128
                or not isinstance(config, dict) or config.get('digest') != self.expected_config):
            raise ValueError('OCI image configuration differs from the release')
        self._check_blob(config, {CONFIG})
        config_data = self._metadata(self._name(self.expected_config))
        for layer in layers:
            self._check_blob(layer, LAYER_TYPES)
        blobs = [config, *layers]
        expected = {'oci-layout', 'index.json', *(self._name(blob['digest']) for blob in [manifest, *blobs])}
        if set(self.files) != expected or config_data['os'] != 'linux' or config_data['architecture'] not in {'amd64', 'arm64'}:
            raise ValueError('OCI image has an inconsistent closure or platform')
        self.metadata = {'config': config_data, 'config_digest': self.expected_config,
                         'manifest_digest': self.expected_manifest,
                         'platform': config_data['os'] + '/' + config_data['architecture'], 'blobs': blobs}

    @staticmethod
    def _name(digest):
        if not isinstance(digest, str) or not oci_registry.DIGEST.fullmatch(digest):
            raise ValueError('invalid OCI digest')
        return 'blobs/sha256/' + digest[7:]

    def _small(self, name):
        entry = self.files.get(name)
        if entry is None or not 1 <= entry.size <= MAX_METADATA:
            raise ValueError('absent or oversized OCI metadata')
        with self.archive.extractfile(entry) as stream:
            data = stream.read(MAX_METADATA + 1)
        if len(data) != entry.size:
            raise ValueError('truncated OCI metadata')
        return data

    def _metadata(self, name):
        return json.loads(self._small(name), object_pairs_hook=oci_registry.unique_object)

    def _check_blob(self, blob, media):
        entry = self.files.get(self._name(blob['digest']))
        if (blob.get('mediaType') not in media or type(blob.get('size')) is not int
                or entry is None or entry.size != blob['size']):
            raise ValueError('OCI blob differs from its manifest entry')
        with self.open_blob(blob['digest']) as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if 'sha256:' + digest != blob['digest']:
            raise ValueError('OCI blob bytes differ from their digest')

    @contextmanager
    def open_blob(self, digest):
        with self.archive.extractfile(self.files[self._name(digest)]) as stream:
            yield stream

    def unchanged(self):
        if self.path.is_symlink():
            raise ValueError('OCI archive changed after admission')


def main():
    import workflow_run

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('packet', type=Path)
    parser.add_argument('application')
    parser.add_argument('receipt', type=Path)
    parser.add_argument('--private-proof')
    parser.add_argument('--provider')
    parser.add_argument('--check-run')
    parser.add_argument('--preview-plan', default='')
    parser.add_argument('--preview-registry-paths', default='')
    args = parser.parse_args()
    event = workflow_run.read_event(os.environ)
    private = event.get('repository', {}).get('private')
    proof = (args.private_proof, args.provider, args.check_run)
    if (private is True and not all(proof)) or (private is False and any(proof)) or type(private) is not bool:
        raise ValueError('invocation needs the attestation mode for its actual repository visibility')
    preview = json.loads(args.preview_plan, object_pairs_hook=oci_registry.unique_object) if args.preview_plan else None
    packet = admit(args.packet, args.application, os.environ, private_proof=proof if private else None,
                   preview=preview, registry_paths=args.preview_registry_paths)
    published = publication.publish_with(packet, os.environ, ImageArchive)
    packet.unchanged()
    receipt = {'kind': 'komizo.packet-publication', 'version': 1, 'source': packet.descriptor['source'],
               'release_digest': packet.release_digest, 'inventory_digest': oci_registry.digest(packet.inventory_raw),
               'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
               'workflow_ref': os.environ['GITHUB_WORKFLOW_REF'], 'published': published}
    if preview is not None:
        import packet_preview
        packet_preview.require_activation(preview, args.application, os.environ)
        receipt['preview'] = preview
    with args.receipt.open('xb') as stream:
        stream.write(oci_registry.canonical(receipt))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f'Packet publication refused: {error}') from None
