"""Apply a currently authorized preview using original published packet evidence."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authorize
import oci_registry
import packet_deployment
import packet_preview
import publication
from preview import deployment_targets, verify_health
from release_packet import COMMIT, NUMBER
import submission
import workflow_run


def routes(plan, descriptor, domain, api_mode):
    if (len(domain) > 200
            or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+', domain)):
        raise ValueError('Preview domain must be the exact admitted hostname suffix')
    if api_mode not in {'none', 'same-origin', 'dedicated'}:
        raise ValueError('Preview API routing mode is invalid')
    app_host = f'pr-{plan["pr"]}.{domain}'
    api_host = f'pr-{plan["pr"]}-api.{domain}'
    allowed_hosts = {app_host, api_host} if api_mode == 'dedicated' else {app_host}
    declared = descriptor['workload'].get('routes', [])
    if set(route['host'] for route in declared) != allowed_hosts:
        raise ValueError('Preview packet routes differ from the admitted instance hostnames')
    return deployment_targets(
        {**plan, 'policy': {'backend': api_mode != 'none', 'public_same_origin_api': api_mode == 'same-origin'}},
        descriptor,
    )


def health_path(path):
    if (len(path) > 256 or not re.fullmatch(r'/[A-Za-z0-9_./-]*', path)
            or any(part in {'.', '..'} for part in path.split('/'))):
        raise ValueError('Preview health path must be a bounded absolute path on its admitted origin')
    return path


def require_provider(plan, provider, environment, lookup=authorize.api):
    repo = packet_preview.require_controller(environment)
    if not COMMIT.fullmatch(provider):
        raise ValueError('Preview effects require an immutable provider')
    metadata, jobs, _ = workflow_run.current(environment, lookup)
    references = {row['path']: row['sha'] for row in metadata.get('referenced_workflows', [])}
    expected = ['preview-packet-effects']
    if plan['action'] == 'up':
        expected.append('publish-preview-packet')
    for name in expected:
        ref = f'nicodes/komizo/.github/workflows/{name}.yml@{provider}'
        if references.get(ref) != provider:
            raise ValueError('Preview effects require the exact matched provider workflows')
    if plan['action'] == 'up':
        publisher = [job for job in jobs['jobs'] if job['name'].split(' / ')[-1] == 'Publish packet']
        if len(publisher) != 1 or publisher[0].get('conclusion') != 'success':
            raise ValueError('Preview activation requires the successful same-attempt packet publisher')
    return repo


def reason(message, receipt):
    explained = submission.failure(receipt)
    return message + '; ' + explained if explained else message


def apply(plan, environment, *, accepted=None, urls=None, ttl=3600, submit=submission.submit):
    application = plan['application']
    instance = 'pr-' + str(plan['pr'])
    config = environment['KOMIZO_SSH_CONFIG']
    request_context = environment
    if plan['action'] == 'up':
        if type(ttl) is not int or not 60 <= ttl <= 7 * 86400 or accepted is None or not urls:
            raise ValueError('Preview activation requires its packet, routes and bounded lifetime')
        request = submission.request(application, instance, 'deploy', request_context,
                                     descriptor=accepted.descriptor, release_proof=publication.release_proof(accepted, environment),
                                     ttl_seconds=ttl)
        receipt = submit(config, request)
        if not receipt['ok'] or receipt['phase'] != 'ready' or receipt['release_digest'] != accepted.release_digest:
            raise ValueError(reason('The exact Preview packet did not become ready', receipt))
        return receipt
    # Teardown neither reads registry credentials nor evaluates application source.
    request_context = {key: value for key, value in environment.items()
                       if key not in {'KOMIZO_REGISTRY_USER', 'KOMIZO_REGISTRY_TOKEN'}}
    inspect = submission.request(application, instance, 'inspect', request_context, release_digest='current')
    observed = submit(config, inspect)
    installed = observed['installed']
    if installed is None:
        return None
    remove = submission.request(application, instance, 'remove', request_context,
                                release_digest=installed['release_digest'])
    receipt = submit(config, remove)
    if not receipt['ok'] or receipt['phase'] != 'prepared_stopped':
        raise ValueError(reason('Preview removal did not complete', receipt))
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('provider')
    parser.add_argument('output', type=Path)
    parser.add_argument('--artifact-id', default='')
    parser.add_argument('--registry-paths', default='')
    parser.add_argument('--domain', required=True)
    parser.add_argument('--api-mode', choices=['none', 'same-origin', 'dedicated'], required=True)
    parser.add_argument('--ttl', type=int, required=True)
    parser.add_argument('--app-health-path', default='/')
    parser.add_argument('--api-health-path', default='/healthz')
    parser.add_argument('--authorize-only', action='store_true')
    args = parser.parse_args()
    environment = os.environ
    event = workflow_run.read_event(environment)
    plan = json.loads(environment['PREVIEW_PLAN'], object_pairs_hook=oci_registry.unique_object)
    packet_preview.recheck(plan, environment, event)
    repository = require_provider(plan, args.provider, environment)
    if args.authorize_only:
        return
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    accepted, urls = None, {}
    if plan['action'] == 'up':
        if not NUMBER.fullmatch(args.artifact_id):
            raise ValueError('Preview activation requires the exact publication artifact')
        evidence = authorize.retrieve(repository, plan['controller'], plan['run_id'], plan['run_attempt'],
                                      args.output / 'publication', prefix='komizo-publication',
                                      members=packet_deployment.MEMBERS, artifact_id=args.artifact_id)
        accepted = packet_deployment.admit(evidence, plan['application'], environment, preview=plan)
        packet_preview.require_registry(accepted.descriptor, args.registry_paths)
        urls = routes(plan, accepted.descriptor, args.domain, args.api_mode)
    elif args.artifact_id:
        raise ValueError('Preview removal accepts no publication artifact')
    packet_preview.recheck(plan, environment, event)
    receipt = apply(plan, environment, accepted=accepted, urls=urls, ttl=args.ttl)
    if plan['action'] == 'up':
        health = {'app': health_path(args.app_health_path)}
        if 'api' in urls:
            health['api'] = health_path(args.api_health_path)
        verify_health({**plan, 'policy': {'health_paths': health}}, urls)
    packet_preview.recheck(plan, environment, event)
    with (args.output / 'preview.json').open('xb') as output:
        output.write(oci_registry.canonical({
            'version': 1, 'plan': plan, 'urls': urls,
            'operation': receipt['operation_id'] if receipt else None,
            'release_digest': receipt['release_digest'] if receipt else None,
        }))
    with open(environment['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        for name in ('app', 'api'):
            output.write(f'{name}-url={urls.get(name, {}).get("url", "")}\n')


if __name__ == '__main__':
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError) as error:
        raise SystemExit(f'Preview effects refused: {error}') from None
