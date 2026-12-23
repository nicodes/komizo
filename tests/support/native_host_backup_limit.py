#!/usr/bin/env python3
"""A standalone backup that reaches its time limit, on a disposable host.

Core stops the program itself. If it then proves that nothing is left, the
operation ends as failed and the next backup is admitted. A proof that does
not hold still blocks the instance.
"""
import json
from pathlib import Path
import subprocess
import threading
import time

from acceptance import BINARY, ROOT, run, write
import fixture_backup as backup
import fixture_registry as registry
import fixture_runtime as runtime

STATE=Path('/var/lib/komizo')
SESSIONS="SELECT coalesce(string_agg(pid::text,','),'') FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()"
LOCK='BEGIN; LOCK TABLE evidence IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(120); COMMIT'

# Starts as a capture that leaves a helper lease and plaintext staging, and
# then never ends. Its cleanup is the one of the failing capture.
ENDLESS=backup.CLEANUP_BACKUP.replace(b"""sys.stderr.write('capture failing on purpose after its helper started\\n')
sys.exit(3)
""",b"""import os,signal,subprocess,time
signal.signal(signal.SIGTERM,signal.SIG_IGN)
subprocess.Popen([sys.executable,'-I','-c','import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(600)'],start_new_session=True)
mode='MODE'
(output/'snapshot.cms').write_bytes(b'partial');(output/'snapshot.cms').chmod(0o600)
if mode=='foreign':(output/'foreign').write_text('not from a backup')
pathlib.Path('/root/native-host/endless-entered').write_text(operation)
if mode=='full-disk':
    time.sleep(8)
    with (output/'snapshot.cms').open('ab') as stream:
        size=1<<30
        while size>=4096:
            try:os.posix_fallocate(stream.fileno(),os.fstat(stream.fileno()).st_size,size)
            except OSError:size//=2
    left=os.statvfs(output);pathlib.Path('/dev/shm/full-disk').write_text(str(left.f_bfree*left.f_frsize))
time.sleep(600)
""")
if ENDLESS==backup.CLEANUP_BACKUP:raise ValueError('endless capture fixture lost its source')
SLOW=(b"if request['kind']=='komizo.capture-reconcile':\n",b"if request['kind']=='komizo.capture-reconcile':\n    import time;time.sleep(20)\n")


def attempt(app,mode,*,program_seconds,request_seconds,slow=False,during=None):
    """One backup that never ends. Returns its receipt and its duration."""
    body=ENDLESS.replace(b"mode='MODE'",b"mode='"+mode.encode()+b"'")
    if slow:
        if body.count(SLOW[0])!=1:raise ValueError('slow cleanup fixture lost its source')
        body=body.replace(*SLOW)
    program=ROOT/('endless-'+mode+'.py');write(program,body,0o700)
    entered=ROOT/'endless-entered';entered.unlink(missing_ok=True)
    path=Path('/etc/komizo/apps/'+app+'.json');saved=path.read_bytes();policy=json.loads(saved)
    policy['backup']={'program':str(program),'sha256':registry.digest(body),'timeout_seconds':program_seconds,
        'max_export_bytes':1<<20,'services':['api']}
    worker=None;restore=[]
    if during:
        def change():
            runtime.until(entered.exists,seconds=20);restore.append(during())
        worker=threading.Thread(target=change)
    began=time.monotonic()
    try:
        write(path,policy)
        if worker:worker.start()
        receipt=runtime.submit(runtime.request(app,'backup',runtime.installed(app)['release_digest'],timeout_seconds=request_seconds))
    finally:
        write(path,saved)
        if worker:
            worker.join(timeout=30)
            for action in restore:action()
    return receipt,round(time.monotonic()-began,1)


def ended(receipt,phase,context):
    """The operation has this phase, and its record names the time limit."""
    operation=receipt.get('operation_id','')
    lines=[(d.get('operation_id'),d.get('phase'),d.get('reason')) for d in runtime.LAST_DIAGNOSTICS]
    recorded=json.loads((STATE/'journal'/operation/'failure.json').read_text())
    if (receipt.get('phase')!=phase or receipt.get('reconciliation_required') is not (phase=='needs_reconciliation')
            or lines!=[(operation,'jobs','deadline_exceeded')] or recorded.get('reason')!='deadline_exceeded'
            or context not in recorded.get('context','') or 'time limit of' not in recorded.get('context','')):
        raise ValueError('stopped backup did not end as '+phase+': '+json.dumps(
            {'phase':receipt.get('phase'),'lines':lines,'reason':recorded.get('reason'),'context':recorded.get('context')}))
    if (STATE/'journal'/operation/'cleanup-space').exists():raise ValueError('a stopped backup kept its reserved space')
    if (phase=='needs_reconciliation')!=(operation in backup.unresolved_operations(receipt['application'])):
        raise ValueError('stopped backup has the wrong state for its owner')
    return operation


def settled(receipt):
    operation=ended(receipt,'failed','left nothing behind')
    unit='komizo-backup-'+operation+'.service'
    if (Path('/sys/fs/cgroup/komizo/control')/unit).exists():raise ValueError('stopped backup kept its task group')
    if (STATE/'exports'/operation).exists():raise ValueError('stopped backup kept its export')
    confirmed=json.loads((STATE/'journal'/operation/'capture-reconciled.json').read_text())
    if confirmed.get('helpers_absent') is not True or confirmed.get('orphan_plaintext_removed') is not True:
        raise ValueError('stopped backup kept its helper or its plaintext')


def recover(app,operation):
    result=runtime.submit(runtime.request(app,'recover',runtime.installed(app)['release_digest'],operation=operation))
    if not result.get('ok') or backup.unresolved_operations(app):raise ValueError('owner recovery did not resolve a stopped backup')


def check(report):
    app='livebox';times={}
    before=(STATE/'instances'/(app+'--production.json')).read_bytes()
    # The limit of the policy ends first, and the program has filled the disk.
    receipt,times['policy_limit_and_full_disk']=attempt(app,'full-disk',program_seconds=20,request_seconds=180)
    free=Path('/dev/shm/full-disk');left=int(free.read_text());free.unlink();settled(receipt)
    if left>=1<<20:raise ValueError('the program did not fill the disk: '+str(left))
    # The time of the operation ends first, and the cleanup ends after it.
    receipt,times['operation_limit_and_slow_cleanup']=attempt(app,'plain',program_seconds=90,request_seconds=40,slow=True)
    settled(receipt)
    if times['operation_limit_and_slow_cleanup']<=40:raise ValueError('the slow cleanup did not use the time after the deadline')
    # A file that no backup writes: Core removes nothing and blocks.
    receipt,times['foreign_file']=attempt(app,'foreign',program_seconds=15,request_seconds=180)
    operation=ended(receipt,'needs_reconciliation','export not proven')
    directory=STATE/'exports'/operation
    if not (directory/'foreign').exists() or not (directory/'snapshot.cms').exists():
        raise ValueError('a refused cleanup removed a part of the export')
    (directory/'foreign').unlink();recover(app,operation)
    # An installed record that changed during the backup: Core blocks.
    record=STATE/'instances'/(app+'--production.json')
    def change():
        saved=record.read_bytes();value=json.loads(saved);value['expires_at']=int(time.time())+315360000
        write(record,value);return lambda:write(record,saved)
    receipt,times['changed_record']=attempt(app,'plain',program_seconds=15,request_seconds=180,during=change)
    recover(app,ended(receipt,'needs_reconciliation','installed not proven'))
    if json.loads(record.read_bytes())!=json.loads(before):raise ValueError('stopped backups changed the installed record')
    runtime.until(lambda:b'a'*40 in runtime.fetch(app,runtime.installed(app)['release_digest']),seconds=30)
    write(ROOT/'backup-limits.json',times);print('Stopped backups '+json.dumps(times,sort_keys=True),flush=True)
    report['checks'].update({'stopped_backup_settles':'passed','stopped_backup_settles_with_a_full_disk':'passed',
        'stopped_backup_cleanup_after_the_deadline':'passed','stopped_backup_foreign_file_blocks':'passed',
        'stopped_backup_changed_record_blocks':'passed'})


def stopped_dump(report):
    """Core kills the real capture while its dump waits for a table lock. No
    session of it may stay in the database of the application."""
    import fixture_postgres
    postgres=runtime.installed('pgbox')['resources']['containers']['postgres']['name']
    client=['podman','--remote=false','exec',postgres]
    psql=['psql','--host=127.0.0.1','--username=fixture','--dbname=postgres','--no-psqlrc','--command']
    def sessions():return set(filter(None,fixture_postgres.query(SESSIONS).decode().split(',')))
    rows=fixture_postgres.query('SELECT count(*) FROM evidence')
    known=sessions()
    holder=subprocess.Popen([*client,*psql,LOCK],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    result={}
    try:
        runtime.until(lambda:sessions()-known,seconds=15)
        held=sessions()
        # Without the check of the client, a killed client leaves its session.
        run(['podman','--remote=false','exec',postgres,'timeout','--signal=KILL','3',*psql,'SELECT * FROM evidence'],ok=False)
        time.sleep(5);left=sessions()-held;result['sessions_of_a_killed_client_without_check']=len(left)
        for pid in left:fixture_postgres.query('SELECT pg_terminate_backend('+str(int(pid))+')')
        runtime.until(lambda:not sessions()-held,seconds=10)
        path=Path('/etc/komizo/apps/pgbox.json');saved=path.read_bytes();policy=json.loads(saved)
        policy['backup']['timeout_seconds']=40
        answer=[]
        try:
            write(path,policy)
            body=runtime.request('pgbox','backup',runtime.installed('pgbox')['release_digest'])
            worker=threading.Thread(target=lambda:answer.append(runtime.submit(body)));worker.start()
            runtime.until(lambda:sessions()-held,seconds=38)
            seen=set()
            while worker.is_alive():
                seen|=sessions()-held;time.sleep(.5)
            worker.join()
        finally:write(path,saved)
        began=time.monotonic();result['capture_sessions']=len(seen);result['left_at_the_answer']=len(sessions()-held)
        settled_dump(answer[0])
        runtime.until(lambda:not sessions()-held,seconds=10)
        result['seconds_until_gone']=round(time.monotonic()-began,1)
        if holder.poll() is not None:raise ValueError('the table lock ended before the proof')
        if len(seen)<2:raise ValueError('the capture did not reach its dump: '+json.dumps(result))
    finally:
        holder.kill();holder.wait()
        for pid in sessions()-known:fixture_postgres.query('SELECT pg_terminate_backend('+str(int(pid))+')')
        write(ROOT/'stopped-dump.json',result);print('Stopped dump '+json.dumps(result,sort_keys=True),flush=True)
    backup.capture('pgbox',report,'postgresql-package-v2')
    if fixture_postgres.query('SELECT count(*) FROM evidence')!=rows:raise ValueError('a stopped dump changed the rows')
    report['checks'].update({'stopped_dump_leaves_no_session':'passed','backup_after_a_stopped_dump':'passed'})


def settled_dump(receipt):
    operation=ended(receipt,'failed','left nothing behind')
    if (STATE/'exports'/operation).exists():raise ValueError('stopped dump kept its export')
    if operation in run(['podman','--remote=false','container','ls','--all','--format={{.Names}} {{.Labels}}']).stdout.decode():
        raise ValueError('stopped dump kept its helper container')
