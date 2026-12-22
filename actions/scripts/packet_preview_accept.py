"""Accept an owner's preview comment for a queued caller: keep the opt-in and queue the work.

A queued caller builds and applies only in manual dispatch runs that wait their turn per pull
request. A comment run therefore never builds. It admits the comment exactly as a comment
request is admitted, proves the caller is queued, and then either

  /preview       sets the preview label, so later heads follow after their signal, and queues
                 an activation of the head the pull request has once the label is set, or
  /preview down  removes the label first, so no later head is queued, and queues the removal.

Both writes use the run's own token. A label change made with it starts no workflow, so setting
the label does not also start a signal run for the same head; only the dispatch starts a run.
"""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authorize
import packet_preview
from packet_preview_signal import CALLER, SHA, owned_request
import workflow_run

LABEL = 'preview'


def accept(application, environment, event, lookup=authorize.api, write=None):
    """Return the dispatch this comment queues, or None when the comment is not a preview request."""
    if environment.get('GITHUB_EVENT_NAME') != 'issue_comment':
        raise ValueError('Preview acceptance requires a pull request comment')
    plan = packet_preview.select(application, environment, event, lookup)
    if plan is None:
        return None
    repository, number = plan['repository'], plan['pr']
    packet_preview.require_queue(repository, plan['controller'], lookup)
    issue = f'repos/{repository}/issues/{number}'
    if plan['action'] == 'down':
        if LABEL in labels(current(repository, number, environment, lookup)):
            write(f'{issue}/labels/{LABEL}', 'DELETE', None)
        head = plan['head']
    else:
        write(f'{issue}/labels', 'POST', {'labels': [LABEL]})
        # A push between the selection and the label started no signal run, because the label
        # was not there yet: queue the head the pull request has now that it is.
        pull = current(repository, number, environment, lookup)
        if pull.get('state') != 'open' or LABEL not in labels(pull):
            raise ValueError('Preview acceptance requires the open pull request to keep its preview label')
        head = pull['head']['sha']
    dispatch = {'ref': 'main', 'inputs': {'action': plan['action'], 'pr': str(number), 'expected-head': head}}
    write(f'repos/{repository}/actions/workflows/{Path(CALLER).name}/dispatches', 'POST', dispatch)
    return dispatch


def current(repository, number, environment, lookup):
    pull = lookup(f'repos/{repository}/pulls/{number}')
    if (not isinstance(pull, dict) or pull.get('number') != number
            or not owned_request(pull, environment['GITHUB_REPOSITORY_ID'])
            or not isinstance(pull['head'].get('sha'), str) or not SHA.fullmatch(pull['head']['sha'])):
        raise ValueError('Preview acceptance requires the same owned pull request')
    return pull


def labels(pull):
    return {label.get('name') for label in pull.get('labels') or [] if isinstance(label, dict)}


def write(path, method, body):
    from preview import api
    return api(path, method, body)


def main():
    environment = os.environ
    application = sys.argv[1] if len(sys.argv) == 2 else ''
    dispatch = accept(application, environment, workflow_run.read_event(environment), write=write)
    if dispatch is None:
        print('No preview request in this comment')
    else:
        inputs = dispatch['inputs']
        print(f"Queued preview {inputs['action']} of {inputs['expected-head']} "
              f"for pull request {inputs['pr']}")


if __name__ == '__main__':
    try:
        main()
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f'Preview acceptance refused: {error}') from None
    except Exception:  # noqa: BLE001 -- a failed write prints no command output
        raise SystemExit('Preview acceptance refused: a GitHub write failed') from None
