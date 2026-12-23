#!/usr/bin/env python3
"""The CPU budget of an idle controller, with the history of a used host.

Core never deletes operations and unit intents, so the cost of the idle
controller must not grow with them. The added records are copies of real ones.
"""
import json
import os
from pathlib import Path
import secrets
import signal
import time

from acceptance import ROOT, run, write
import fixture_runtime as runtime

APPLICATIONS=10
OPERATIONS=1000
INTENTS=3000
SECONDS=60
BUDGET_PERCENT=2.0
RESTART_SECONDS=15
STATE=Path('/var/lib/komizo')
GROUP=Path('/sys/fs/cgroup/komizo/control/controller')


def controller_seconds():
    rows=dict(line.split() for line in (GROUP/'cpu.stat').read_text().splitlines())
    return int(rows['usage_usec'])/1e6


def percent(seconds):
    before,began=controller_seconds(),time.monotonic()
    time.sleep(seconds)
    return round(100*(controller_seconds()-before)/(time.monotonic()-began),2)


def running():
    names=[]
    for path in (STATE/'instances').glob('*.json'):
        value=json.loads(path.read_text())
        if value['desired_running'] and not value.get('removed') and value['resources']['containers']:names.append(value['application'])
    return names


def applications():
    """Fill up to ten running applications, with a usual health interval."""
    added=[]
    while len(running())<APPLICATIONS:
        app='idle-'+str(len(added)+1);added.append(app)
        with Path('/etc/hosts').open('a') as output:output.write('127.0.0.1 '+app+'.localhost\n')
        policy=runtime.host_policy(app);policy['limits']=runtime.limits(24,60,24);write('/etc/komizo/apps/'+app+'.json',policy)
        document=runtime.release(app,'a'*40,dynamic=True,graph=False)
        service=document['workload']['services']['api'];service['health']['interval_seconds']=30;service['limits']=runtime.limits(16,50,16)
        _,result=runtime.deploy(document)
        if not result.get('ok'):raise ValueError('idle application did not start: '+json.dumps([result,runtime.LAST_DIAGNOSTICS]))
        if len(added)>APPLICATIONS:raise ValueError('idle applications do not stay running')
    return added


def fill(folder,total,wanted,identity):
    """Copy a real finished record until the folder holds `total` records."""
    rows=[json.loads(path.read_text()) for path in sorted(folder.glob('*.json'))]
    samples=[row for row in rows if wanted(row)];added=[]
    for index in range(max(0,total-len(rows))):
        name=secrets.token_hex(16);path=folder/(name+'.json')
        write(path,{**samples[index%len(samples)],identity:name});added.append(path)
    if len(list(folder.glob('*.json')))<total:raise ValueError('idle history is incomplete')
    return added


def restart_time(app):
    """Kill a healthy service and wait until the controller started it again."""
    record=runtime.installed(app)['resources']['containers']['api'];before=runtime.container(record)
    began=time.monotonic();os.kill(before['State']['Pid'],signal.SIGKILL)
    while time.monotonic()-began<60:
        state=runtime.container(record)['State']
        if state['Running'] and state['StartedAt']!=before['State']['StartedAt']:return round(time.monotonic()-began,1)
        time.sleep(.2)
    raise ValueError('the controller did not start a killed service again')


def check(report):
    apps=applications();added=[]
    try:
        time.sleep(10)
        few=percent(SECONDS//2)
        added+=fill(STATE/'operations',OPERATIONS,lambda row:row['phase']=='ready' and row['ok'],'operation_id')
        added+=fill(STATE/'unit-intents',INTENTS,lambda row:row['phase']=='committed','identity')
        time.sleep(10)
        used=percent(SECONDS)
        restarted=restart_time(apps[-1])
    finally:
        for path in added:path.unlink()
        for app in apps:
            runtime.submit(runtime.request(app,'stop',runtime.installed(app)['release_digest']))
    observation={'applications':APPLICATIONS,'operations':OPERATIONS,'unit_intents':INTENTS,'seconds':SECONDS,
        'percent_with_few_records':few,'percent_of_one_core':used,'budget_percent':BUDGET_PERCENT,
        'restart_seconds_after_kill':restarted}
    write(ROOT/'idle-controller.json',observation);print('Idle controller '+json.dumps(observation,sort_keys=True),flush=True)
    if used>=BUDGET_PERCENT:raise ValueError('idle controller exceeds its CPU budget: '+json.dumps(observation))
    if restarted>RESTART_SECONDS:raise ValueError('a killed service waited too long: '+json.dumps(observation))
    report['idle_controller']=observation;report['checks']['idle_controller_cpu_budget']='passed'
