"""Resolve a preview from trusted main and recheck its exact PR before effects."""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import unicodedata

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
COMPARISONS = ('ahead', 'behind', 'diverged', 'identical')
BOT = 'github-actions[bot]'

# A queued caller runs every manual dispatch of one pull request in a single concurrency group that
# never cancels a running build, so its runs never overlap and they apply in the order they started.
# Only such a caller may let a later push leave its pinned head behind, and the controller proves it
# by opening its workflow file with exactly these lines, read from the controller commit.
QUEUE = (
    'concurrency:',
    "  group: ${{ github.event_name == 'workflow_dispatch' && format('komizo-preview-pr-{0}', inputs.pr)"
    " || format('komizo-preview-run-{0}', github.run_id) }}",
    '  cancel-in-progress: false',
)
KEY = r'[A-Za-z][A-Za-z0-9_-]*'
# A top-level line: a simple key, optionally quoted, then nothing, an empty flow collection, or a plain
# scalar that starts with a letter or digit and so is no quote, tag, anchor, alias, block scalar,
# directive, flow collection or other indicator.
VALUE = r'(?:\{\}|\[\]|[A-Za-z0-9][^#]*?)'
TOP_LINE = re.compile(rf'''(?:({KEY})|'({KEY})'|"({KEY})"):(?:[ ]+{VALUE})?[ ]*(?:[ ]#.*)?\Z''')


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
    'queued': ('changed', lambda value: MISSING if value is ABSENT else str(value).lower() if type(value) is bool
               else INVALID),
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


def queue_mismatch(text):
    """Why a caller definition is not provably queued, or None; a line check that needs no YAML parser.

    Why the queue lines are certainly the workflow's concurrency, by construction:

    1. They open the file: only blank lines and comment lines may come before them. Nothing earlier
       can be open, so `concurrency:` at column 0 is a key of the top-level mapping and the next two
       lines, indented beneath it, are its whole value; anything else indented beneath it refuses.
       Lenient parsers (PyYAML, and go-yaml as actionlint uses it) accept a nested quoted scalar or
       flow collection that runs on at column 0, so a position later in the file proves nothing.
    2. A key of the top-level block mapping always starts at column 0. Every later line at column 0
       must therefore be a simple key spelled with letters, digits, `_` and `-`, at most quoted, so
       no escape, tag, alias, complex key or merge key can spell a second `concurrency`, and a line
       that does spell it refuses. Its value is empty (a nested block follows, more indented),
       exactly `{}` or `[]`, or a plain scalar starting with a letter or digit. A plain scalar
       continues only on lines indented more than its key, so it can never swallow a line at column
       0, and no tag, anchor, quote, block scalar or flow collection begins at the top level.
       A column 0 line that is really inside a lenient nested scalar is only checked more strictly.
    """
    if isinstance(text, bytes):
        try:
            text = text.decode('utf-8')  # strict: an invalid byte is refused, never replaced
        except UnicodeDecodeError as error:
            line = text[:error.start].count(b'\n') + 1
            return f'the caller definition is not valid UTF-8 (line {line}); save it as UTF-8'
    # YAML parsers also break lines at NEL, LS and PS, which a split on newlines does not see, and
    # treat other control characters in their own ways, so none of them may appear anywhere.
    for line, content in enumerate(text.split('\n'), start=1):
        for char in content:
            if char == '\ufeff':
                return f'the caller definition contains a byte-order mark (line {line}); save it without one'
            if char == '\r':
                return f'the caller definition contains carriage returns (line {line}); use newline line endings'
            if char == '\t':
                return f'the caller definition contains tabs (line {line}); indent with spaces'
            if unicodedata.category(char) in {'Cc', 'Zl', 'Zp'}:
                return (f'the caller definition contains the line or control character U+{ord(char):04X} '
                        f'(line {line}); remove it')
    lines = text.split('\n')
    start = next((index for index, line in enumerate(lines) if line and not line.startswith('#')), len(lines))
    if tuple(lines[start:start + len(QUEUE)]) != QUEUE:
        return (f'the caller definition does not open with the exact per-pull-request queue (line {start + 1}); '
                'put the concurrency block first, after only comments and blank lines, exactly as documented')
    for index in range(start + len(QUEUE), len(lines)):
        line = lines[index]
        if line and line[0] not in ' #':
            break
        if line.strip() and not line.lstrip().startswith('#'):
            return (f'the caller concurrency declares more than the exact per-pull-request queue (line {index + 1}); '
                    'remove what follows the documented block')
    for index in range(start + len(QUEUE), len(lines)):
        line = lines[index]
        if not line or line[0] in ' #':
            continue
        key = TOP_LINE.fullmatch(line)
        if key is None:
            return (f'a top-level line of the caller definition is not a simple key with a plain value '
                    f'(line {index + 1}); {top_level_advice(line)}')
        if next(name for name in key.groups() if name) == 'concurrency':
            return (f'the caller definition declares a second top-level concurrency key (line {index + 1}); '
                    'remove it')
    return None


def top_level_advice(line):
    """What to write instead of a refused top-level line; a fixed text chosen by its shape."""
    key, colon, value = line.partition(':')
    value = value.strip()
    if not colon or not re.fullmatch(rf'''{KEY}|'{KEY}'|"{KEY}"''', key):
        return 'write a simple key of letters, digits, _ and - followed directly by a colon'
    if value[:1] in {'"', "'"}:
        return 'write the value without quotes'
    if value[:1] in {'[', '{'}:
        return 'write the list or map in block form on the following indented lines'
    if value.startswith('$'):
        return 'put text before the expression'
    if '#' in value.split(' #', 1)[0]:
        return 'remove the # from the value'
    return 'start the value with a letter or digit, or move it to an indented block'


def require_queue(repository, source, lookup):
    """Prove from the controller commit itself that this caller queues its dispatched runs."""
    try:
        answer = lookup(f'repos/{repository}/contents/{CALLER}?ref={source}')
        if (not isinstance(answer, dict) or answer.get('type') != 'file' or answer.get('path') != CALLER
                or answer.get('encoding') != 'base64' or not isinstance(answer.get('content'), str)):
            raise ValueError
        text = base64.b64decode(answer['content'].replace('\n', ''), validate=True)
    except Exception:  # noqa: BLE001 -- a failed read or an unexpected answer refuses with a fixed text
        raise ValueError('Preview queue requires the exact caller definition: '
                         'the controller commit did not return it') from None
    mismatch = queue_mismatch(text)
    if mismatch:
        raise ValueError(f'Preview queue requires the exact caller definition: {mismatch}')


def contained(repository, pinned, current, lookup):
    """Whether the pinned commit is still part of a head that moved on; reads one bounded comparison.

    It compares the current head against the pinned commit, so when the pinned commit is an ancestor
    the answer lists no commits and no files whatever the pull request has gained since."""
    try:
        answer = lookup(f'repos/{repository}/compare/{current}...{pinned}?per_page=1')
        status = answer.get('status') if isinstance(answer, dict) else None
        if (status == 'behind' and answer.get('ahead_by') == 0
                and (answer.get('merge_base_commit') or {}).get('sha') == pinned):
            return
        shown = status if isinstance(status, str) and status in COMPARISONS else INVALID
        fact = f'GitHub compares it as {shown} to the current head {commit(current)}'
    except Exception:  # noqa: BLE001 -- any failed read refuses with a fixed text
        fact = f'GitHub could not compare it with the current head {commit(current)}'
    raise ValueError('Preview plan differs from its current authenticated request: the previewed commit '
                     f'{commit(pinned)} is no longer part of the pull request; {fact}; request the preview again')


def select(application, environment, event, lookup=authorize.api, *, queued=False, pinned=None, notices=None):
    """Admit the current request; `queued` and `pinned` (the plan's head, on a recheck) relax only a queued run.

    In a queued run a removal keeps its pinned head whatever was pushed since, a first attempt of an
    activation keeps its pinned head while that commit is still part of the pull request, and an
    automatic activation of a preview that is no longer wanted becomes its removal. Every other
    caller selects, and every recheck compares, the current head exactly as before."""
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
    if queued is not False and (queued is not True or kind != 'workflow_dispatch'):
        raise ValueError('Preview queue admits only a manual dispatch of the queued caller')
    request = event
    if queued and environment.get('GITHUB_ACTOR') == BOT:
        # GitHub keeps one pending run per group and a newer one replaces it, a removal included.
        # So an automatic activation that starts once its preview is no longer wanted (the label
        # is gone or the pull request is closed) becomes the removal it may have displaced. This
        # is decided before any head comparison, so a moved head cannot mask it, and every
        # recheck derives it again from the same state: if the label is back, the plan's removal
        # no longer matches and the run refuses; it never activates.
        inputs = workflow_run.dispatch_inputs(event)
        raw = inputs.get('pr')
        if inputs.get('action') == 'up' and isinstance(raw, str) and re.fullmatch('[1-9][0-9]{0,9}', raw):
            wanted = fetch(repository, int(raw))
            if (not isinstance(wanted, dict) or wanted.get('state') == 'closed'
                    or 'preview' not in resolver.label_names(wanted)):
                request = dict(event, inputs=dict(inputs, action='down'))
                if notices is not None:
                    why = ('the pull request is closed' if isinstance(wanted, dict) and wanted.get('state') == 'closed'
                           else 'the pull request no longer carries the preview label')
                    notices.append(f'Automatic preview activation of pull request {int(raw)} removes the preview '
                                   f'instead: {why}')
    try:
        decision = resolver.resolve(request, kind, repository, 'preview', fetch)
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
    # A re-run may not rejoin the queue, so only a first attempt follows a moved head; a removal
    # installs nothing and keeps its pinned head on every attempt.
    if queued and pinned is not None and pinned != head and (
            action == 'down' or environment.get('GITHUB_RUN_ATTEMPT') == '1'):
        if not isinstance(pinned, str) or not SHA.fullmatch(pinned):
            raise ValueError('Preview plan differs from its current authenticated request: '
                             f'its head {commit(pinned)} is not an exact commit; request the preview again')
        if action == 'up':
            contained(repository, pinned, head, lookup)
        head = pinned
    metadata, _, _ = workflow_run.current(environment, lookup, event=event)
    actor = metadata.get('actor', {}).get('login')
    if not actor or actor != environment.get('GITHUB_ACTOR'):
        raise ValueError('Preview actor differs from the authenticated workflow run')
    if kind == 'workflow_dispatch':
        inputs = workflow_run.dispatch_inputs(event)
        expected = inputs.get('expected-head')
        # A queued removal never waits on a head: a push between the request and its turn changes nothing.
        removal = queued and action == 'down'
        if expected and expected != head and not removal:
            raise ValueError('Preview dispatch names a stale pull request head: expected-head '
                             f'{commit(expected)} is not the current head {commit(head)}; '
                             'dispatch again with the current head')
        if actor == BOT:
            if (expected != head and not removal) or (action == 'up' and 'preview' not in resolver.label_names(pull)):
                # The head check runs first, so a matching head means the label is missing.
                fact = (f'expected-head {commit(expected)} is not the current head {commit(head)}'
                        if expected != head else 'the pull request lacks the preview label')
                raise ValueError(f'Automatic preview activation requires the exact opted-in head: {fact}')
            # A queued caller removes the label before it queues a requested removal, so an open
            # pull request without the label is one whose preview its owner asked to remove.
            if action == 'down' and pull.get('state') != 'closed' and not (
                    queued and 'preview' not in resolver.label_names(pull)):
                raise ValueError('Automatic preview removal requires a closed pull request: '
                                 f"the pull request is {choice(STATES)(pull.get('state'))}"
                                 + ('' if not queued else ' and still carries the preview label'))
    if action == 'up' and (base != source or pull.get('draft') is not False):
        raise ValueError('Preview activation requires the exact ready head on current main: '
                         + activation_mismatch(pull, base, source))
    current = lookup(f'repos/{repository}/git/ref/heads/main').get('object', {}).get('sha')
    if current != source:
        raise ValueError(f'Preview controller source is no longer main: main is now {commit(current)}, '
                         f'not the controller commit {commit(source)}; request the preview again')
    if queued:
        require_queue(repository, source, lookup)
    plan = {
        'version': 1, 'application': application, 'repository': repository,
        'repository_id': repository_id, 'controller': source, 'pr': number,
        'base': base, 'head': head, 'action': action,
        'trigger': 'pull_request' if actor == BOT else kind,
        'run_id': environment['GITHUB_RUN_ID'], 'run_attempt': environment['GITHUB_RUN_ATTEMPT'],
    }
    if queued:
        plan['queued'] = True
    return plan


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
    current = select(plan['application'], environment, event, lookup,
                     queued=plan.get('queued') is True, pinned=plan.get('head'))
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
    parser.add_argument('--queued', action='store_true',
                        help='the caller queues its dispatched runs; proved from its definition, never assumed')
    args = parser.parse_args()
    environment = os.environ
    notices = []
    plan = select(args.application, environment, workflow_run.read_event(environment), queued=args.queued,
                  notices=notices)
    for notice in notices:
        print(notice)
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
