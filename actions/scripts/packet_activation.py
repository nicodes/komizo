"""Read exact packet publication and historical activation through authenticated Actions metadata."""
from pathlib import Path
import re
import tempfile

import authorize
import oci_registry
from packet_deployment import MEMBERS, admit
from release_packet import COMMIT, document, read


WORKFLOW = 'deploy-packet.yml'
PROVIDER_ROOT = 'nicodes/komizo/.github/workflows/'
PROVIDER = PROVIDER_ROOT + WORKFLOW
PACKET_WORKFLOWS = frozenset({WORKFLOW, 'attest-packet-private.yml', 'publish-packet.yml',
                             'dispatch-packet-preview.yml', 'operations-packet.yml',
                             'preview-packet-effects.yml', 'publish-preview-packet.yml'})


def adapter(metadata):
    workflows = metadata.get('referenced_workflows', [])
    if not isinstance(workflows, list):
        raise ValueError('activation has an invalid reusable workflow list')
    workflow_records = [row for row in workflows if isinstance(row, dict) and isinstance(row.get('path'), str)]
    for row in workflow_records:
        path = row['path'].partition('@')[0]
        if any(path.endswith('/.github/workflows/' + name) and path != PROVIDER_ROOT + name
               for name in PACKET_WORKFLOWS):
            raise ValueError('activation references an unapproved packet workflow provider')
    references = [row for row in workflow_records
                  if row['path'].partition('@')[0].endswith('/.github/workflows/' + WORKFLOW)]
    if not references:
        return None
    if (len(references) != 1 or not isinstance(references[0].get('sha'), str)
            or not COMMIT.fullmatch(references[0]['sha'])
            or references[0]['path'] != PROVIDER + '@' + references[0]['sha']):
        raise ValueError('packet activation requires one exact immutable delivery adapter')
    return references[0]['sha']


def resolve(config, deployment, environment, legacy, lookup=authorize.api):
    repository = config['repository']
    run = lookup(f'repos/{repository}/actions/runs/{deployment["run_id"]}')
    if adapter(run) is None:
        return legacy(config, deployment, environment)
    job = lookup(f'repos/{repository}/actions/jobs/{deployment["job_id"]}')
    source = deployment['revision']
    if (run.get('id') != deployment['run_id'] or run.get('head_sha') != source
            or run.get('head_branch') != 'main' or run.get('event') not in {'push', 'workflow_dispatch'}
            or run.get('path') != config['workflow'] or run['path'] != '.github/workflows/deploy.yml'
            or run.get('repository', {}).get('full_name') != repository
            or run.get('head_repository', {}).get('full_name') != repository
            or type(run.get('repository', {}).get('id')) is not int
            or run.get('head_repository', {}).get('id') != run['repository']['id']
            or type(run.get('run_attempt')) is not int or run['run_attempt'] < 1
            or job.get('id') != deployment['job_id'] or job.get('run_id') != run['id']
            or job.get('run_attempt') != run['run_attempt'] or job.get('head_sha') != source
            or job.get('conclusion') != 'success' or deployment.get('state') != 'success'
            or job.get('name', '').split(' / ')[-1] != 'Deploy'):
        raise ValueError('packet activation requires its exact source, protected run and successful delivery job')
    run_id, attempt = str(run['id']), str(run['run_attempt'])
    bound = {'GITHUB_REPOSITORY': repository, 'GITHUB_REPOSITORY_ID': str(run['repository']['id']),
             'GITHUB_SHA': source, 'GITHUB_RUN_ID': run_id, 'GITHUB_RUN_ATTEMPT': attempt,
             'GITHUB_WORKFLOW_REF': repository + '/' + run['path'] + '@refs/heads/main'}
    with tempfile.TemporaryDirectory(prefix='komizo-packet-activation-') as name:
        root = Path(name)
        publication = authorize.retrieve(repository, source, run_id, attempt, root / 'publication',
                                         lookup, prefix='komizo-publication', members=MEMBERS)
        accepted = admit(publication, config['application'], bound)
        evidence = authorize.retrieve(repository, source, run_id, attempt, root / 'activation',
                                      lookup, prefix='activation', members={'komizo-operation.json'})
        path = evidence / 'komizo-operation.json'
        raw = read(path, 64 << 10)
        operation = document(path, 64 << 10)
    required = {'kind', 'version', 'operation_id', 'application', 'instance', 'release_digest',
                'phase', 'ok', 'reconciliation_required'}
    previous = operation.get('previous_release_digest')
    if (not required <= set(operation) <= required | {'previous_release_digest'}
            or operation.get('kind') != 'komizo.operation' or type(operation.get('version')) is not int
            or operation['version'] != 1 or operation.get('application') != config['application']
            or operation.get('instance') != 'production' or operation.get('phase') != 'ready'
            or operation.get('release_digest') != accepted.release_digest or operation.get('ok') is not True
            or operation.get('reconciliation_required') is not False
            or not re.fullmatch('[a-f0-9]{32}', operation.get('operation_id', ''))
            or (previous is not None and (not isinstance(previous, str) or not oci_registry.DIGEST.fullmatch(previous)))
            or raw != oci_registry.canonical(operation)):
        raise ValueError('packet publication is not bound to a successful exact ready operation')
    return {'scope': 'activation_at_time', 'current_state': 'unobserved', 'descriptor': accepted.descriptor,
            'operation': operation, 'proof': {'deployment_id': deployment['deployment_id'],
              'run_id': run['id'], 'run_attempt': run['run_attempt'], 'job_id': job['id'],
              'operation_receipt_digest': oci_registry.digest(raw)}}
