"""Resolve a preview from trusted main and recheck its exact PR before effects."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authorize
import oci_registry
from packet_preview_signal import CALLER, SHA, owned_request
from release_packet import NAME, NUMBER
import submission
import workflow_run


def request_resolver():
    path = Path(__file__).resolve().parents[1] / 'preview-request/request.py'
    spec = importlib.util.spec_from_file_location('preview_request', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require_controller(environment):
    submission.workflow(environment)
    repository = environment['GITHUB_REPOSITORY']
    if (environment['GITHUB_WORKFLOW_REF'] != f'{repository}/{CALLER}@refs/heads/main'
            or environment.get('GITHUB_WORKFLOW_SHA') != environment['GITHUB_SHA']
            or environment['GITHUB_EVENT_NAME'] not in {'issue_comment', 'workflow_dispatch'}):
        raise ValueError('Preview admission requires the trusted main controller')
    return repository


def select(application, environment, event, lookup=authorize.api):
    repository = require_controller(environment)
    source = environment['GITHUB_SHA']
    repository_id = environment['GITHUB_REPOSITORY_ID']
    if not NAME.fullmatch(application):
        raise ValueError('Preview application requires a protected name')
    resolver = request_resolver()
    pulls = {}

    def fetch(repo, number):
        if repo != repository or type(number) is not int or not NUMBER.fullmatch(str(number)):
            raise ValueError('Preview selection requires an exact owning pull request')
        pull = lookup(f'repos/{repository}/pulls/{number}')
        pulls[number] = pull
        return pull

    kind = environment['GITHUB_EVENT_NAME']
    try:
        decision = resolver.resolve(event, kind, repository, 'preview', fetch)
    except resolver.Refused as error:
        if kind == 'issue_comment':
            return None
        raise ValueError(f'Preview selection refused: {error}') from None
    number, head, action = int(decision['pr']), decision['sha'], decision['action']
    pull = pulls.get(number)
    if (pull is None or pull.get('number') != number or not owned_request(pull, repository_id)
            or not SHA.fullmatch(head)):
        raise ValueError('Preview source is outside the owning repository and main base')
    base = pull['base'].get('sha')
    if not isinstance(base, str) or not SHA.fullmatch(base):
        raise ValueError('Preview request lacks an exact base source')
    metadata, _, _ = workflow_run.current(environment, lookup, event=event)
    actor = metadata.get('actor', {}).get('login')
    if not actor or actor != environment.get('GITHUB_ACTOR'):
        raise ValueError('Preview actor differs from the authenticated workflow run')
    if kind == 'workflow_dispatch':
        inputs = workflow_run.dispatch_inputs(event)
        expected = inputs.get('expected-head')
        if expected and expected != head:
            raise ValueError('Preview dispatch names a stale pull request head')
        if actor == 'github-actions[bot]':
            if expected != head or (action == 'up' and 'preview' not in resolver.label_names(pull)):
                raise ValueError('Automatic preview activation requires the exact opted-in head')
            if action == 'down' and pull.get('state') != 'closed':
                raise ValueError('Automatic preview removal requires a closed pull request')
    if action == 'up' and (base != source or pull.get('draft') is not False):
        raise ValueError('Preview activation requires the exact ready head on current main')
    if lookup(f'repos/{repository}/git/ref/heads/main').get('object', {}).get('sha') != source:
        raise ValueError('Preview controller source is no longer main')
    return {
        'version': 1, 'application': application, 'repository': repository,
        'repository_id': repository_id, 'controller': source, 'pr': number,
        'base': base, 'head': head, 'action': action,
        'trigger': 'pull_request' if actor == 'github-actions[bot]' else kind,
        'run_id': environment['GITHUB_RUN_ID'], 'run_attempt': environment['GITHUB_RUN_ATTEMPT'],
    }


def recheck(plan, environment, event, lookup=authorize.api):
    if not isinstance(plan, dict) or not isinstance(plan.get('application'), str):
        raise ValueError('Missing typed preview plan')
    if plan != select(plan['application'], environment, event, lookup):
        raise ValueError('Preview plan differs from its current authenticated request')
    return plan


def require_activation(plan, application, environment):
    recheck(plan, environment, workflow_run.read_event(environment))
    if plan['action'] != 'up' or plan['application'] != application:
        raise ValueError('Preview publication requires its selected application activation')


def require_registry(descriptor, paths):
    approved = paths.split(',')
    if (len(approved) > 16 or len(approved) != len(set(approved))
            or any(not re.fullmatch(r'ghcr\.io/[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*', name)
                   for name in approved)):
        raise ValueError('Preview publication requires exact owning registry paths')
    used = {artifact['reference'].rsplit('@', 1)[0] for artifact in descriptor['artifacts'].values()}
    if used != set(approved):
        raise ValueError('Preview packet artifact paths differ from the trusted controller')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('application')
    args = parser.parse_args()
    environment = os.environ
    plan = select(args.application, environment, workflow_run.read_event(environment))
    with open(environment['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        if plan is None:
            output.write('enabled=false\n')
        else:
            output.write('enabled=true\n')
            for name in ('pr', 'head', 'base', 'action'):
                output.write(f'{name}={plan[name]}\n')
            output.write('plan=' + oci_registry.canonical(plan).decode('utf-8') + '\n')


if __name__ == '__main__':
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f'Preview admission refused: {error}') from None
