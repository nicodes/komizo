"""Translate GitHub's read-only preview signal into a trusted main dispatch."""

import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from preview import api, read_event


SHA = re.compile(r'[a-f0-9]{40}')
REPOSITORY = re.compile(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+')
TRUSTED = {'OWNER', 'MEMBER', 'COLLABORATOR'}
SIGNAL = '.github/workflows/preview-signal.yml'
CALLER = '.github/workflows/preview.yml'


def owned_request(pull, repository_id):
    return (
        str((pull.get('head', {}).get('repo') or {}).get('id')) == repository_id
        and str((pull.get('base', {}).get('repo') or {}).get('id')) == repository_id
        and pull.get('base', {}).get('ref') == 'main'
        and pull.get('user', {}).get('login') != 'dependabot[bot]'
    )


def closed_reference(current, repository, repository_id, lookup):
    # GitHub can omit pull_requests when the associated pull request closes.
    head = current.get('head_sha')
    branch = current.get('head_branch')
    if not isinstance(head, str) or not SHA.fullmatch(head) or not isinstance(branch, str) or not branch:
        return None
    query = urlencode({'state': 'closed', 'head': f'{repository.split("/")[0]}:{branch}',
                       'base': 'main', 'per_page': 100})
    candidates = lookup(f'repos/{repository}/pulls?{query}')
    if not isinstance(candidates, list) or len(candidates) >= 100:
        return None
    exact = [pull for pull in candidates if pull.get('state') == 'closed'
             and owned_request(pull, repository_id) and pull['head'].get('sha') == head
             and pull['head'].get('ref') == branch]
    return exact[0] if len(exact) == 1 else None


def dispatch_input(event, environment, lookup):
    repository = environment['GITHUB_REPOSITORY']
    repository_id = environment['GITHUB_REPOSITORY_ID']
    source = environment['GITHUB_SHA']
    if (
        not REPOSITORY.fullmatch(repository)
        or not SHA.fullmatch(source)
        or environment.get('GITHUB_SERVER_URL') != 'https://github.com'
        or environment.get('GITHUB_REF') != 'refs/heads/main'
        or environment.get('GITHUB_WORKFLOW_REF') != f'{repository}/{CALLER}@refs/heads/main'
        or environment.get('GITHUB_WORKFLOW_SHA') != source
        or environment.get('GITHUB_EVENT_NAME') != 'workflow_run'
        or event.get('action') != 'completed'
    ):
        raise ValueError('Preview dispatch requires the trusted main workflow and a completed signal')

    signalled = event.get('workflow_run', {})
    run, attempt = signalled.get('id'), signalled.get('run_attempt')
    if type(run) is not int or type(attempt) is not int or run < 1 or attempt < 1:
        raise ValueError('Preview signal lacks an exact GitHub run and attempt')
    route = f'repos/{repository}'
    current = lookup(f'{route}/actions/runs/{run}/attempts/{attempt}')
    if (
        current.get('id') != run
        or current.get('run_attempt') != attempt
        or current.get('path') != SIGNAL
        or current.get('event') != 'pull_request'
        or current.get('status') != 'completed'
        or current.get('conclusion') != 'success'
        or str(current.get('repository', {}).get('id')) != repository_id
        or str(current.get('head_repository', {}).get('id')) != repository_id
    ):
        return None

    references = current.get('pull_requests', [])
    if not isinstance(references, list) or len(references) > 1:
        return None
    closed_only = not references
    reference = references[0] if references else closed_reference(current, repository, repository_id, lookup)
    if reference is None:
        return None
    number = reference.get('number')
    head = reference.get('head', {}).get('sha')
    if type(number) is not int or not 1 <= number <= 9999999999 or not isinstance(head, str) or not SHA.fullmatch(head):
        return None

    pull = lookup(f'{route}/pulls/{number}')
    if pull.get('number') != number or not owned_request(pull, repository_id) or pull['head'].get('sha') != head:
        return None
    if closed_only and pull.get('state') != 'closed':
        return None
    if pull['state'] == 'closed':
        action = 'down'
    elif (
        pull['state'] == 'open'
        and pull.get('draft') is False
        and pull.get('author_association') in TRUSTED
        and pull['base'].get('sha') == source
        and any(label.get('name') == 'preview' for label in pull.get('labels', []) if isinstance(label, dict))
    ):
        action = 'up'
    else:
        return None

    main = lookup(f'{route}/git/ref/heads/main')
    if main.get('object', {}).get('sha') != source:
        raise ValueError('Preview dispatch source is no longer main')
    return {'ref': 'main', 'inputs': {'action': action, 'pr': str(number), 'expected-head': head}}


def main():
    environment = os.environ
    try:
        dispatch = dispatch_input(read_event(environment), environment, api)
        if dispatch is not None:
            workflow = Path(CALLER).name
            repo = environment['GITHUB_REPOSITORY']
            api(f'repos/{repo}/actions/workflows/{workflow}/dispatches', 'POST', dispatch)
            print(f"Dispatched preview {dispatch['inputs']['action']} for pull request {dispatch['inputs']['pr']}")
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as error:
        print(f'Preview signal rejected: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
