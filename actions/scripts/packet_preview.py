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
from release_packet import COMMIT, NAME, NUMBER
import submission
import workflow_run


def request_resolver():
    path = Path(__file__).resolve().parents[1] / 'preview-request/request.py'
    spec = importlib.util.spec_from_file_location('preview_request', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Refusals print only these renderings of a value, so a workflow log line can
# never receive a newline, a workflow command or unbounded text from an event
# payload or API answer. Each rendering is fixed-vocabulary or at most 40 characters.
INVALID = '<invalid>'
MISSING = '<missing>'
ABSENT = object()
TRIGGERS = ('pull_request', 'issue_comment', 'workflow_dispatch')
ACTIONS = ('up', 'down')
STATES = ('open', 'closed')
EVENT_NAME = re.compile(r'[a-z_]{1,32}\Z')


def commit(value):
    """A commit SHA as 40 lowercase hex characters, or a fixed placeholder."""
    if value is ABSENT or value is None or value == '':
        return MISSING
    return value if isinstance(value, str) and COMMIT.fullmatch(value) else INVALID


def number(value):
    """A pull request number (an int in the plan) as at most 20 digits, or a fixed placeholder."""
    if value is ABSENT or value is None:
        return MISSING
    return str(value) if type(value) is int and 0 < value < 10 ** 20 else INVALID


def digits(value):
    """A run id or attempt (a string in the plan) as at most 20 digits, or a fixed placeholder."""
    if value is ABSENT or value is None:
        return MISSING
    return value if isinstance(value, str) and NUMBER.fullmatch(value) else INVALID


def choice(allowed):
    def render(value):
        if value is ABSENT or value is None:
            return MISSING
        return value if isinstance(value, str) and value in allowed else INVALID
    return render


# How a changed plan field is shown: values print only through their renderer;
# the others are owned by the workflow and print by field name only.
CHANGES = {
    'head': ('moved', commit), 'base': ('moved', commit), 'controller': ('moved', commit),
    'action': ('changed', choice(ACTIONS)), 'pr': ('changed', number),
    'trigger': ('changed', choice(TRIGGERS)),
    'run_id': ('changed', digits), 'run_attempt': ('changed', digits),
    'application': None, 'repository': None, 'repository_id': None, 'version': None,
}


def controller_mismatch(environment):
    """Which trusted-controller condition failed; computed without raising."""
    repository = environment.get('GITHUB_REPOSITORY')
    facts = []
    if environment.get('GITHUB_WORKFLOW_REF') != f'{repository}/{CALLER}@refs/heads/main':
        facts.append(f'GITHUB_WORKFLOW_REF is not {CALLER} on refs/heads/main')
    if environment.get('GITHUB_WORKFLOW_SHA') != environment.get('GITHUB_SHA'):
        facts.append(f"GITHUB_WORKFLOW_SHA {commit(environment.get('GITHUB_WORKFLOW_SHA'))} "
                     f"is not GITHUB_SHA {commit(environment.get('GITHUB_SHA'))}")
    event = environment.get('GITHUB_EVENT_NAME')
    if event not in {'issue_comment', 'workflow_dispatch'}:
        shown = event if isinstance(event, str) and EVENT_NAME.fullmatch(event) else commit(event)
        facts.append(f'event {shown} is not issue_comment or workflow_dispatch')
    return '; '.join(facts) or 'the controller identity is incomplete'


def require_controller(environment):
    submission.workflow(environment)
    repository = environment['GITHUB_REPOSITORY']
    if (environment['GITHUB_WORKFLOW_REF'] != f'{repository}/{CALLER}@refs/heads/main'
            or environment.get('GITHUB_WORKFLOW_SHA') != environment['GITHUB_SHA']
            or environment['GITHUB_EVENT_NAME'] not in {'issue_comment', 'workflow_dispatch'}):
        raise ValueError('Preview admission requires the trusted main controller: '
                         + controller_mismatch(environment))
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
            raise ValueError('Preview dispatch names a stale pull request head: expected-head '
                             f'{commit(expected)} is not the current head {commit(head)}; '
                             'dispatch again with the current head')
        if actor == 'github-actions[bot]':
            if expected != head or (action == 'up' and 'preview' not in resolver.label_names(pull)):
                # The head check runs first, so a matching head means the label is missing.
                fact = (f'expected-head {commit(expected)} is not the current head {commit(head)}'
                        if expected != head else 'the pull request lacks the preview label')
                raise ValueError(f'Automatic preview activation requires the exact opted-in head: {fact}')
            if action == 'down' and pull.get('state') != 'closed':
                raise ValueError('Automatic preview removal requires a closed pull request: '
                                 f"the pull request is {choice(STATES)(pull.get('state'))}")
    if action == 'up' and (base != source or pull.get('draft') is not False):
        raise ValueError('Preview activation requires the exact ready head on current main: '
                         + activation_mismatch(pull, base, source))
    current = lookup(f'repos/{repository}/git/ref/heads/main').get('object', {}).get('sha')
    if current != source:
        raise ValueError(f'Preview controller source is no longer main: main is now {commit(current)}, '
                         f'not the controller commit {commit(source)}; request the preview again')
    return {
        'version': 1, 'application': application, 'repository': repository,
        'repository_id': repository_id, 'controller': source, 'pr': number,
        'base': base, 'head': head, 'action': action,
        'trigger': 'pull_request' if actor == 'github-actions[bot]' else kind,
        'run_id': environment['GITHUB_RUN_ID'], 'run_attempt': environment['GITHUB_RUN_ATTEMPT'],
    }


def activation_mismatch(pull, base, source):
    """Which activation condition failed, with its facts; computed without raising."""
    facts, steps = [], []
    if pull.get('draft') is True:
        facts.append('the pull request is a draft')
        steps.append('mark it ready for review')
    elif pull.get('draft') is not False:
        facts.append('the pull request reports no ready state')
    if base != source:
        # The controller commit is fixed when the run starts, so in a later job the
        # pull request may be newer than it rather than behind main.
        facts.append(f'its base {commit(base)} is not the controller commit {commit(source)}')
        steps.append('make sure it is up to date with main')
        steps.append('request the preview again (a new request runs from the current main)')
    else:
        steps.append('request the preview again')
    return '; '.join(facts) + '; ' + ', '.join(steps[:-1]) + (' and ' if len(steps) > 1 else '') + steps[-1]


def plan_mismatch(plan, current):
    """Which plan fields differ from the current request, as printable facts."""
    if not isinstance(current, dict):
        return 'the current request is no longer admitted; request the preview again'
    facts, changed = [], set()
    for key, shown in CHANGES.items():
        old, new = plan.get(key, ABSENT), current.get(key, ABSENT)
        if type(old) is type(new) and old == new:
            continue
        changed.add(key)
        if shown is None:
            facts.append(f'{key} differs')
        else:
            verb, render = shown
            facts.append(f'{key} {verb} from {render(old)} to {render(new)}')
    unknown = sum(1 for key in set(plan) | set(current)
                  if key not in CHANGES and plan.get(key, ABSENT) != current.get(key, ABSENT))
    if unknown:
        facts.append(f'{min(unknown, 99)} unexpected field(s) differ')
    if not unknown and changed == {'run_attempt'}:
        step = 'the plan came from an earlier attempt of this run; re-run all jobs or request the preview again'
    elif not unknown and changed and changed <= {'run_id', 'run_attempt'}:
        step = 'the plan came from another workflow run; request the preview again'
    else:
        step = 'request the preview again'
    return '; '.join(facts or ['a field differs']) + '; ' + step


def recheck(plan, environment, event, lookup=authorize.api):
    if not isinstance(plan, dict) or not isinstance(plan.get('application'), str):
        raise ValueError('Missing typed preview plan')
    current = select(plan['application'], environment, event, lookup)
    if plan != current:
        raise ValueError('Preview plan differs from its current authenticated request: '
                         + plan_mismatch(plan, current))
    return plan


def require_activation(plan, application, environment):
    recheck(plan, environment, workflow_run.read_event(environment))
    if plan['action'] != 'up' or plan['application'] != application:
        fact = (f"the plan action is {choice(ACTIONS)(plan['action'])}" if plan['action'] != 'up'
                else 'the plan selects another application')
        raise ValueError(f'Preview publication requires its selected application activation: {fact}')


def require_registry(descriptor, paths):
    approved = paths.split(',')
    if (len(approved) > 16 or len(approved) != len(set(approved))
            or any(not re.fullmatch(r'ghcr\.io/[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*', name)
                   for name in approved)):
        raise ValueError('Preview publication requires exact owning registry paths')
    used = {artifact['reference'].rsplit('@', 1)[0] for artifact in descriptor['artifacts'].values()}
    if used != set(approved):
        raise ValueError('Preview packet artifact paths differ from the trusted controller: '
                         f'{len(used - set(approved))} packet path(s) are not approved and '
                         f'{len(set(approved) - used)} approved path(s) are unused')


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
