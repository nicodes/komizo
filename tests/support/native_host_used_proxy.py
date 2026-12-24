"""Read bounded proxy observations during the synthetic used-host trial."""

import hashlib
from http.client import HTTPException, HTTPResponse
import json
import math
import os
from pathlib import Path
import re
import select
import socket
import stat
import sys
import time


ROOT = Path('/root/native-host')
PROXY_FILES = {
    'staged': Path('/var/lib/komizo/proxy-staged.caddy'),
    'installed': Path('/etc/komizo-proxy/Caddyfile'),
}
ADMIN_SOCKET = Path('/run/komizo-proxy/admin.sock')
HOSTS = tuple(host + '.localhost' for host in (
    'staticbox', 'filesbox', 'pgbox', *(f'app-{number}' for number in range(1, 7)),
))
SITE = re.compile(rb'^([a-z0-9.-]+\.[a-z][a-z0-9.-]*) \{$', re.MULTILINE)
CATCHALL = re.compile(rb'^http:// \{$', re.MULTILINE)
METRIC = b'caddy_admin_http_requests_total'
ERROR_METRIC = b'caddy_admin_http_request_errors_total'
LABEL = re.compile(rb'(\w+)="([^"\\]*)"')
MAX_BODY = 1 << 20
MAX_SAMPLES = 128


def digest(body):
    return hashlib.sha256(body).hexdigest()


def configuration(body):
    """Normalize only the order of complete, recognized Core site blocks."""
    result = {'sha256': digest(body), 'state': 'unrecognized_config'}
    end = CATCHALL.search(body)
    if end is None:
        return result
    sites = list(SITE.finditer(body))
    names = [match.group(1).decode('ascii') for match in sites]
    if (len(names) != len(set(names)) or any(name not in HOSTS for name in names)
            or any(site.start() >= end.start() for site in sites)):
        return result
    offsets = [site.start() for site in sites] + [end.start()]
    blocks = [body[offsets[index]:offsets[index + 1]] for index in range(len(sites))]
    normalized = body[:offsets[0]] + b''.join(block for _, block in sorted(zip(names, blocks))) + body[end.start():]
    return {**result, 'state': 'observed', 'ordered': names, 'normalized': sorted(names),
            'normalized_sha256': digest(normalized)}


def file_signature(path):
    try:
        info = path.stat(follow_symlinks=False)
    except OSError:
        return None
    return info.st_ino, info.st_mtime_ns, info.st_size


def read_config(path):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BODY:
                return {'state': 'invalid_file'}
            body = stream.read(MAX_BODY + 1)
            if len(body) != info.st_size or os.fstat(stream.fileno()).st_mtime_ns != info.st_mtime_ns:
                return {'state': 'file_changed'}
    except OSError:
        return {'state': 'unavailable'}
    return {'mtime_ns': info.st_mtime_ns, **configuration(body)}


def admin_get(endpoint, path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(.35)
        conn.connect(str(endpoint))
        conn.sendall(f'GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n'.encode('ascii'))
        with HTTPResponse(conn) as response:
            response.begin()
            body = response.read(MAX_BODY + 1)
            if response.status != 200 or len(body) > MAX_BODY:
                raise ValueError('proxy admin response unavailable')
            return body


def active_routes(body, port=443):
    servers = json.loads(body)
    https = [server for server in servers.values()
             if any(address.endswith(f':{port}') for address in server.get('listen', []))]
    if len(https) != 1:
        return {'state': 'unrecognized_config'}
    names = [host for route in https[0].get('routes', []) for matcher in route.get('match', [])
             for host in matcher.get('host', []) if host in HOSTS]
    return {'state': 'observed', 'ordered': names, 'normalized': sorted(set(names)),
            'sha256': digest(json.dumps(https[0], sort_keys=True, separators=(',', ':')).encode())}


def reload_metrics(body):
    """Read only Caddy's POST /load response counters and process identity."""
    counts = {}
    errors = 0
    started = None
    gauge = None
    last_success = None
    available = False
    for line in body.splitlines():
        key, _, number = line.rpartition(b' ')
        name, _, attributes = key.partition(b'{')
        if name not in (METRIC, ERROR_METRIC, b'process_start_time_seconds', b'caddy_config_last_reload_successful',
                        b'caddy_config_last_reload_success_timestamp_seconds'):
            continue
        try:
            value = float(number)
        except ValueError:
            continue
        if not math.isfinite(value) or not 0 <= value < 2 ** 53:
            continue
        if name == b'process_start_time_seconds':
            started = value
        elif name == b'caddy_config_last_reload_success_timestamp_seconds':
            last_success = value
        elif name == b'caddy_config_last_reload_successful' and value in (0, 1):
            gauge = bool(value)
            available = True
        elif name in (METRIC, ERROR_METRIC):
            available = True
            labels = dict(LABEL.findall(attributes))
            if (labels.get(b'method'), labels.get(b'path')) != (b'POST', b'/load'):
                continue
            if not value.is_integer():
                continue
            if name == ERROR_METRIC:
                errors += int(value)
            elif re.fullmatch(rb'[1-5][0-9]{2}', labels.get(b'code', b'')):
                code = labels[b'code'].decode('ascii')
                counts[code] = counts.get(code, 0) + int(value)
    if not available or started is None:
        return {'state': 'unavailable'}
    return {'state': 'observed', 'process_started_at': started, 'responses': counts,
            'errors': errors, 'last_reload_successful': gauge, 'last_success_at': last_success}


def reload_delta(previous, current):
    if previous.get('state') != 'observed' or current.get('state') != 'observed':
        return {'state': 'unavailable'}
    old, new = previous['responses'], current['responses']
    if (previous['process_started_at'] != current['process_started_at']
            or current['errors'] < previous['errors'] or any(new.get(code, 0) < count for code, count in old.items())):
        return {'state': 'counter_reset'}
    return {'state': 'observed', 'responses': {code: count - old.get(code, 0) for code, count in new.items()
                                              if count > old.get(code, 0)},
            'errors': current['errors'] - previous['errors']}


def observe_admin(endpoint, port):
    sample = {'started_at': time.time()}
    for key, path, decode in (('active', '/config/apps/http/servers', lambda body: active_routes(body, port)),
                              ('reload', '/metrics', reload_metrics)):
        try:
            sample[key] = decode(admin_get(endpoint, path))
        except (AttributeError, HTTPException, OSError, TypeError, ValueError):
            sample[key] = {'state': 'unavailable'}
    sample['completed_at'] = time.time()
    return sample


def watch(files=PROXY_FILES, endpoint=ADMIN_SOCKET, port=443):
    report = {'version': 1, 'files': [], 'admin': [], 'dropped': {'files': 0, 'admin': 0}}

    def record(key, entry):
        if len(report[key]) < MAX_SAMPLES:
            report[key].append(entry)
        else:
            report['dropped'][key] += 1

    signatures = {}
    previous_admin = None
    next_admin = followup = 0.0
    deadline = time.monotonic() + 1840
    ready = False
    while time.monotonic() < deadline:
        changed = []
        for name, path in files.items():
            signature = file_signature(path)
            if name not in signatures or signature != signatures[name]:
                signatures[name] = signature
                changed.append(name)
                record('files', {'file': name, 'at': time.time(), **read_config(path)})
        now = time.monotonic()
        if changed or now >= min(next_admin, followup):
            admin = observe_admin(endpoint, port)
            identity = (admin['active'], admin['reload'])
            if changed or identity != previous_admin or now >= followup:
                admin['reload_delta'] = reload_delta(previous_admin[1] if previous_admin else {}, admin['reload'])
                record('admin', admin)
            previous_admin = identity
            next_admin = now + 1
            if now >= followup:
                followup = math.inf
            if 'installed' in changed:
                followup = now + .25
        if not ready:
            print('ready', flush=True)
            ready = True
        if select.select([sys.stdin], [], [], .05)[0]:
            break
    final = observe_admin(endpoint, port)
    final['reload_delta'] = reload_delta(previous_admin[1] if previous_admin else {}, final['reload'])
    record('admin', final)
    print(json.dumps(report))


if __name__ == '__main__':
    if Path(__file__).resolve().parent != ROOT or not (ROOT / 'baseline.json').is_file():
        raise SystemExit('proxy telemetry requires the disposable fixture')
    watch()
