#!/usr/bin/env python3
"""Re-admit exact same-attempt packet publication before native deployment."""
import argparse
import os
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authorize
import oci_registry
from packet_publication import require_context
import publication
from release_packet import COMMIT, NUMBER, document, read, release
import workflow_run


MEMBERS = {'release.json', 'inventory.json', 'publication.json'}


def admit(path, application, environment, *, preview=None):
    descriptor = document(path / 'release.json')
    raw = read(path / 'release.json')
    packet_environment = environment if preview is None else dict(environment, GITHUB_SHA=preview['head'])
    if release(descriptor, application, packet_environment) != raw:
        raise ValueError('published packet descriptor is not canonical')
    digest = oci_registry.digest(raw)
    expected = {'kind': 'komizo.packet-publication', 'version': 1, 'source': descriptor['source'],
                'release_digest': digest, 'inventory_digest': oci_registry.digest(read(path / 'inventory.json')),
                'run_id': environment['GITHUB_RUN_ID'], 'run_attempt': environment['GITHUB_RUN_ATTEMPT'],
                'workflow_ref': environment['GITHUB_WORKFLOW_REF'],
                'published': {name: artifact['reference'] for name, artifact in descriptor['artifacts'].items()}}
    if preview is not None:
        expected['preview'] = preview
    if document(path / 'publication.json') != expected:
        raise ValueError('publication does not match the exact accepted packet and invocation')
    return SimpleNamespace(descriptor=descriptor, release_digest=digest)


def require_publication(environment, provider, lookup=authorize.api):
    repository = require_context(environment)
    metadata, jobs, source = workflow_run.current(environment, lookup)
    expected = {f'nicodes/komizo/.github/workflows/{name}.yml@{provider}'
                for name in ('publish-packet', 'deploy-packet')}
    references = {entry['path']: entry['sha'] for entry in metadata.get('referenced_workflows', [])}
    if not COMMIT.fullmatch(provider) or any(references.get(path) != provider for path in expected):
        raise ValueError('delivery and publisher must use the exact same accepted provider')
    publishers = [job for job in jobs['jobs'] if job.get('name', '').split(' / ')[-1] == 'Publish packet']
    if (len(publishers) != 1 or publishers[0].get('head_sha') != source
            or publishers[0].get('status') != 'completed' or publishers[0].get('conclusion') != 'success'):
        raise ValueError('delivery requires the successful exact-source packet publisher')
    if lookup(f'repos/{repository}/git/ref/heads/main').get('object', {}).get('sha') != source:
        raise ValueError('delivery source is no longer protected main')
    return repository, source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('admit', 'prove'))
    parser.add_argument('application')
    parser.add_argument('provider')
    parser.add_argument('artifact_id')
    parser.add_argument('directory', type=Path)
    parser.add_argument('--release-digest')
    parser.add_argument('--backup', action='store_true')
    args = parser.parse_args()
    repository, source = require_publication(os.environ, args.provider)
    if not NUMBER.fullmatch(args.artifact_id):
        raise ValueError('delivery requires an exact publication artifact ID')
    if args.action == 'admit':
        authorize.retrieve(repository, source, os.environ['GITHUB_RUN_ID'], os.environ['GITHUB_RUN_ATTEMPT'],
                           args.directory, prefix='komizo-publication', members=MEMBERS, artifact_id=args.artifact_id)
    elif {path.name for path in args.directory.iterdir()} != MEMBERS:
        raise ValueError('admitted publication evidence changed before minting the release proof')
    accepted = admit(args.directory, args.application, os.environ)
    if 'stateful_contract' in accepted.descriptor and not args.backup:
        raise ValueError('stateful packet delivery must declare encrypted backup capture')
    if args.action == 'prove':
        if args.release_digest != accepted.release_digest:
            raise ValueError('release digest differs from the accepted publication')
        if args.backup:
            backup = Path('.artifacts/backup')
            expected = {'export', 'first-deployment.json', 'stopped.json'}
            if len({entry.name for entry in backup.iterdir()} & expected) != 1:
                raise ValueError('expected exactly one accepted backup outcome before deployment')
        descriptor = os.open(args.directory / 'proof.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(oci_registry.canonical(publication.release_proof(accepted, os.environ)))
    else:
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
            stream.write(f'release-digest={accepted.release_digest}\n')


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise SystemExit(f'Packet deployment refused: {error}') from None
