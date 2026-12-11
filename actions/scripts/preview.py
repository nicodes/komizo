#!/usr/bin/env python3
"""Read trusted Preview metadata and validate its declared HTTPS routes."""
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit
import urllib.request


def api(path,method='GET',body=None):
    command=['gh','api','--method',method,path]
    if body is not None:command+=['--input','-']
    result=subprocess.run(command,input=json.dumps(body) if body is not None else None,
                          capture_output=True,text=True,check=True,timeout=30)
    return json.loads(result.stdout) if result.stdout.strip() else None

def read_event(environment):
    path=Path(environment['GITHUB_EVENT_PATH'])
    if path.is_symlink() or not path.is_file() or path.stat().st_size>4*1024*1024:
        raise ValueError('Preview event must be bounded runner metadata')
    return json.loads(path.read_text())

def targets(plan, app_url, api_url):
    values = {}
    for name, url in [('app', app_url), ('api', api_url)]:
        if name == 'api' and not plan['policy']['backend']:
            if url: raise ValueError('static preview must not acquire an API route')
            continue
        if not isinstance(url, str) or any(ord(char) < 33 or ord(char) == 127 for char in url):
            raise ValueError('preview targets must be bounded protected HTTPS routes')
        value = urlsplit(url)
        if (value.scheme != 'https' or not value.hostname or '.' not in value.hostname or value.username
                or value.password or value.port or value.query or value.fragment or len(url) > 2048
                or len(value.hostname) > 253
                or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value.hostname)
                or not re.fullmatch(r'(?:/[A-Za-z0-9_-]+)*', value.path.rstrip('/'))):
            raise ValueError('preview targets must be bounded protected HTTPS routes')
        expected = 'pr-' + str(plan['pr'])
        label = value.hostname.split('.')[0]
        if name == 'app' and (label != expected or value.path not in {'', '/'}):
            raise ValueError('preview application origin differs from its isolated instance')
        if name == 'api' and label not in {expected, expected + '-api'}:
            raise ValueError('preview API origin differs from its isolated instance')
        values[name] = {'url': url.rstrip('/'), 'origin': value.scheme + '://' + value.netloc}
    if 'api' in values:
        app = urlsplit(values['app']['url']); api = urlsplit(values['api']['url'])
        if plan['policy'].get('public_same_origin_api') and values['api']['url'] != values['app']['url'] + '/api':
            raise ValueError('public preview API requires its application origin and /api path')
        if api.hostname == app.hostname:
            if not api.path or api.path == '/': raise ValueError('same-origin preview API requires its protected path')
        elif api.hostname != app.hostname.split('.')[0] + '-api.' + app.hostname.split('.', 1)[1]:
            raise ValueError('preview API and app routes name different isolated targets')
    return values

def deployment_targets(plan, descriptor):
    # A route matcher is not a public URL. In particular, app-host /api/*
    # dispatch may precede the dedicated API route in the authored graph.
    routes = descriptor['workload'].get('routes', [])
    app_hosts = {route['host'] for route in routes
                 if route.get('target', {}).get('kind') == 'asset' and route.get('path', '/') == '/'}
    if len(app_hosts) != 1:
        raise ValueError('preview requires one declared application root origin')
    app_host = next(iter(app_hosts))
    app_url = 'https://' + app_host
    api_url = ''
    if plan['policy'].get('public_same_origin_api'):
        service_routes = [route for route in routes if route.get('target', {}).get('kind') == 'service']
        if (len(service_routes) != 1 or service_routes[0]['host'] != app_host
                or service_routes[0].get('path') != '/api/*' or service_routes[0].get('strip_prefix') is not True):
            raise ValueError('public preview API requires the accepted application-host /api route')
        api_url = app_url + '/api'
    elif plan['policy']['backend']:
        app = urlsplit(app_url)
        if not app.hostname or '.' not in app.hostname:
            raise ValueError('preview application origin is invalid')
        api_host = app.hostname.split('.', 1)[0] + '-api.' + app.hostname.split('.', 1)[1]
        dedicated = [route for route in routes
                     if route.get('target', {}).get('kind') == 'service'
                     and route['host'] == api_host and route.get('path', '/') == '/']
        if len(dedicated) != 1:
            raise ValueError('preview requires its declared dedicated API root origin')
        api_url = 'https://' + api_host
    return targets(plan, app_url, api_url)

def verify_health(plan,urls,opener=urllib.request.urlopen):
    for name,path in plan['policy']['health_paths'].items():
        request=urllib.request.Request(urls[name]['url']+path)
        with opener(request,timeout=30) as response:
            if response.status!=200:raise ValueError('Preview health did not pass')
            payload=response.read(1024*1024+1)
        if len(payload)>1024*1024:raise ValueError('Preview health response exceeded its bound')
        if name=='api':
            if json.loads(payload).get('revision')!=plan['head']:
                raise ValueError('Preview API readiness reports another source revision')
