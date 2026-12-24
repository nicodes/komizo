#!/usr/bin/env python3
"""Read exact same-run GitHub evidence before granting host authority."""
import io
import json
import os
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oci_registry as registry
import submission

FILES = {'release.json', 'publication.json', 'validation.json', 'inventory.json', 'build.json', 'test.json'}
MAX_ARCHIVE = 24 << 20
ALL_JOBS = ('Run all jobs of this workflow again. A run of only the failed jobs has no packet of its own '
            '(on GitHub: "Re-run all jobs", not "Re-run failed jobs").')


def api(path):
    raw = submission.lookup(path)
    return json.loads(raw, object_pairs_hook=registry.unique_object)

def retrieve(repository, source, run, attempt, destination, lookup=api, *,
             prefix='host-release', members=FILES, artifact_id=None):
    metadata = lookup(f'repos/{repository}/actions/runs/{run}/artifacts?per_page=100')
    if metadata.get('total_count') != len(metadata.get('artifacts', [])):
        raise ValueError('release authority needs complete same-run artifact metadata')
    name = f'{prefix}-{source}-{run}-{attempt}'
    found = [entry for entry in metadata['artifacts'] if entry.get('name') == name]
    earlier = {f'{prefix}-{source}-{run}-{number}' for number in range(1, min(int(attempt), 1000))}
    if not found and any(entry.get('name') in earlier for entry in metadata['artifacts']):
        # The evidence must come from this attempt. Only a run of every job makes it again.
        raise ValueError(f'{ALL_JOBS} Attempt {attempt} has no {prefix} artifact; an earlier attempt has one.')
    if (len(found) != 1 or found[0].get('expired') is not False or type(found[0].get('id')) is not int
            or found[0]['id'] < 1 or type(found[0].get('size_in_bytes')) is not int
            or not 0 < found[0]['size_in_bytes'] <= MAX_ARCHIVE
            or not isinstance(found[0].get('digest'), str) or not registry.DIGEST.fullmatch(found[0]['digest'])):
        raise ValueError('release authority requires one exact immutable source/run/attempt artifact')
    selected = found[0]
    if artifact_id is not None and str(selected['id']) != artifact_id:
        raise ValueError('publication artifact differs from the accepted publisher output')
    # The signed GitHub artifact digest authenticates the whole ZIP before parsing.
    raw = submission.transport(['gh', 'api', '--method', 'GET', f"repos/{repository}/actions/artifacts/{selected['id']}/zip"],
                               input=b'', timeout=60, max_output=MAX_ARCHIVE)
    if len(raw) != selected['size_in_bytes'] or registry.digest(raw) != selected['digest']:
        raise ValueError('publication artifact bytes differ from GitHub immutable identity')
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if len(entries) != len(members) or {entry.filename for entry in entries} != members:
            raise ValueError('publication evidence artifact is not closed')
        for entry in entries:
            mode = entry.external_attr >> 16 & 0o170000
            if entry.is_dir() or mode not in {0, 0o100000} or not 0 < entry.file_size <= 4 << 20:
                raise ValueError('publication evidence contains unsafe or excessive metadata')
        for entry in entries:
            body = archive.read(entry)
            if len(body) != entry.file_size: raise ValueError('publication evidence size changed')
            with (destination / entry.filename).open('xb') as output:
                os.fchmod(output.fileno(), 0o600); output.write(body)
    return destination
