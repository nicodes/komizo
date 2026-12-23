#!/usr/bin/env python3
"""A standalone backup that does not end by itself, on a disposable host.

Core stops the program at its time limit. If Core or the host stops during a
backup, the next start repairs it. In both cases Core proves that nothing is
left, and the next backup is admitted. A proof that does not hold still
blocks the instance, and a finished export is never removed.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import threading
import time

from acceptance import BINARY, ROOT, restart_controller, run, write
import fixture_backup as backup
import fixture_registry as registry
import fixture_runtime as runtime

STATE=Path('/var/lib/komizo')
SESSIONS="SELECT coalesce(string_agg(pid::text,','),'') FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()"
LOCKED="SELECT count(*) FROM pg_locks WHERE relation='evidence'::regclass AND mode='AccessExclusiveLock' AND granted"
LOCK='BEGIN; LOCK TABLE evidence IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(120); COMMIT'

# Starts as a capture that leaves a helper lease and plaintext staging, and
# then never ends. Its cleanup is the one of the failing capture.
ENDLESS=backup.CLEANUP_BACKUP.replace(b"""sys.stderr.write('capture failing on purpose after its helper started\\n')
sys.exit(3)
""",b"""import os,signal,subprocess,time
signal.signal(signal.SIGTERM,signal.SIG_IGN)
mode='MODE'
if mode!='large':
    subprocess.Popen([sys.executable,'-I','-c','import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(600)'],start_new_session=True)
(output/'snapshot.cms').write_bytes(b'partial');(output/'snapshot.cms').chmod(0o600)
if mode=='foreign':(output/'foreign').write_text('not from a backup')
pathlib.Path('/root/native-host/endless-entered').write_text(operation)
if mode in ['finished','large']:
    import hashlib
    size=200<<20 if mode=='large' else 7
    with (output/'snapshot.cms').open('wb') as stream:os.posix_fallocate(stream.fileno(),0,size)
    with (output/'snapshot.cms').open('rb') as stream:sha256=hashlib.file_digest(stream,'sha256').hexdigest()
    release=json.loads((root/'releases'/(request['release_digest'][7:]+'.json')).read_text())
    receipt={'ciphertext_sha256':sha256,'deployment':{'application':request['application'],
        'release_digest':request['release_digest'],'source':release['source'],'provider':release.get('providers')}}
    (output/'receipt.json').write_text(json.dumps(receipt));(output/'receipt.json').chmod(0o600)
    shutil.rmtree(stage);marker.unlink();shutil.rmtree(helpers)
    pathlib.Path('/root/native-host/endless-exported').write_text(operation)
    if mode=='large':sys.exit(0)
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


def program(app,mode,slow=False,**limits):
    """Install the endless program. Returns the policy to restore."""
    body=ENDLESS.replace(b"mode='MODE'",b"mode='"+mode.encode()+b"'")
    if slow:
        if body.count(SLOW[0])!=1:raise ValueError('slow cleanup fixture lost its source')
        body=body.replace(*SLOW)
    selected=ROOT/('endless-'+mode+('-slow' if slow else '')+'.py');write(selected,body,0o700)
    for name in ['entered','exported']:(ROOT/('endless-'+name)).unlink(missing_ok=True)
    path=Path('/etc/komizo/apps/'+app+'.json');saved=path.read_bytes();policy=json.loads(saved)
    policy['backup']={'program':str(selected),'sha256':registry.digest(body),'max_export_bytes':1<<30,'services':['api'],**limits}
    write(path,policy)
    return path,saved


def attempt(app,mode,*,program_seconds,request_seconds,slow=False,during=None):
    """One backup that never ends. Returns its receipt and its duration."""
    path,saved=program(app,mode,slow,timeout_seconds=program_seconds)
    entered=ROOT/'endless-entered';worker=None;restore=[]
    if during:
        def change():
            runtime.until(entered.exists,seconds=20);restore.append(during())
        worker=threading.Thread(target=change)
    began=time.monotonic()
    try:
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


def begin(app,mode,ready,*,slow=False,program_seconds=300,request_seconds=600):
    """Start a backup and return its operation when `ready` holds."""
    path,saved=program(app,mode,slow,timeout_seconds=program_seconds);nonce=secrets.token_hex(16)
    operation=hashlib.sha256(('komizo-operation-v1\0'+app+'\0production\0'+nonce).encode()).hexdigest()[:32]
    body=runtime.request(app,'backup',runtime.installed(app)['release_digest'],timeout_seconds=request_seconds,nonce=nonce)
    child=subprocess.Popen([BINARY,'submit'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
    child.stdin.write(registry.canonical(body));child.stdin.close()
    deadline=time.monotonic()+60
    try:
        while not ready(operation):
            if time.monotonic()>deadline:raise ValueError('the backup to interrupt did not reach its point: '+mode)
            time.sleep(.01)
    finally:write(path,saved)
    return operation,child


def repairs(operation):
    """The internal operations that tried to repair this one."""
    found=[]
    for path in (STATE/'journal').glob('*/admission.json'):
        admission=json.loads(path.read_text())
        if admission.get('internal') is True and admission.get('target_operation')==operation:
            found.append(json.loads((STATE/'operations'/(path.parent.name+'.json')).read_text()))
    return found


def interrupt(app,mode,ready,**options):
    """Kill Core at one point of a backup. Returns after its repair ended."""
    operation,child=begin(app,mode,ready,**options);restart_controller();child.wait(timeout=30)
    runtime.until(lambda:any(row['phase'] in ['ready','failed'] for row in repairs(operation)),seconds=90)
    return operation


def repaired(app,operation):
    """The instance is free, and the interrupted operation kept its record."""
    if operation in backup.unresolved_operations(app):
        records=[(row['phase'],json.loads((STATE/'journal'/row['operation_id']/'failure.json').read_text()).get('context'))
            for row in repairs(operation) if row['phase']!='ready']
        raise ValueError('a start of Core did not repair an interrupted backup: '+json.dumps(records))
    record=json.loads((STATE/'operations'/(operation+'.json')).read_text())
    resolved=json.loads((STATE/'reconciliations'/(operation+'.json')).read_text())
    if (record['phase']!='needs_reconciliation' or record['ok'] is not False
            or resolved['resolved_by'] not in [row['operation_id'] for row in repairs(operation) if row['phase']=='ready']):
        raise ValueError('the repair of an interrupted backup changed or lost its record')
    unit=Path('/sys/fs/cgroup/komizo/control')/('komizo-backup-'+operation+'.service')
    if (unit.exists() or (STATE/'exports'/operation).exists() or (STATE/'journal'/operation/'capture-helpers').exists()
            or (STATE/'journal'/operation/'cleanup-space').exists()):
        raise ValueError('the repair of an interrupted backup left something behind')


def blocked(app,operation,files):
    """Nothing of the export changed, and its owner must decide."""
    rows=repairs(operation);directory=STATE/'exports'/operation
    if operation not in backup.unresolved_operations(app) or [row['phase'] for row in rows]!=['failed']:
        raise ValueError('an interrupted backup without its proofs did not wait for its owner: '+json.dumps(rows))
    if sorted(path.name for path in directory.iterdir())!=files:raise ValueError('a refused repair changed the export')
    return json.loads((STATE/'journal'/rows[0]['operation_id']/'failure.json').read_text()).get('context','')


def restarts(report):
    app='livebox';journal=STATE/'journal';entered=lambda operation:(ROOT/'endless-entered').exists()
    exported=lambda operation:(ROOT/'endless-exported').exists()
    before=(STATE/'instances'/(app+'--production.json')).read_bytes()
    # In the program, and in the cleanup of a program that Core stopped. The
    # limit of the program also bounds the cleanup, which needs 20 seconds.
    # Each next backup is admitted without an owner.
    repaired(app,interrupt(app,'plain',entered))
    repaired(app,interrupt(app,'plain',lambda operation:(journal/operation/'reconcile-task.json').exists(),slow=True,program_seconds=30))
    # A foreign file blocks after a restart too.
    operation=interrupt(app,'foreign',entered)
    if 'export not proven' not in blocked(app,operation,['foreign','snapshot.cms']):raise ValueError('a foreign file has another reason')
    (STATE/'exports'/operation/'foreign').unlink();recover(app,operation)
    # A complete export, while its program still runs and while Core checks it.
    for mode,ready in [('finished',exported),('large',lambda operation:(journal/operation/'backup-completed.json').exists())]:
        operation=interrupt(app,mode,ready)
        if 'finished its export' not in blocked(app,operation,['receipt.json','snapshot.cms']):raise ValueError('a finished export has another reason')
        with (STATE/'exports'/operation/'snapshot.cms').open('rb') as stream:snapshot=hashlib.file_digest(stream,'sha256').hexdigest()
        receipt=json.loads((STATE/'exports'/operation/'receipt.json').read_text())
        if snapshot!=receipt['ciphertext_sha256']:raise ValueError('a finished export changed')
        recover(app,operation)
    if json.loads((STATE/'instances'/(app+'--production.json')).read_bytes())!=json.loads(before):
        raise ValueError('interrupted backups changed the installed record')
    runtime.until(lambda:b'a'*40 in runtime.fetch(app,runtime.installed(app)['release_digest']),seconds=30)
    report['checks'].update({'interrupted_backup_repaired_after_restart':'passed',
        'interrupted_backup_foreign_file_blocks':'passed','interrupted_backup_keeps_a_finished_export':'passed'})


def before_reboot():
    """Leave a backup running for the real reboot that follows."""
    operation,_=begin('livebox','plain',lambda operation:(ROOT/'endless-entered').exists())
    write(ROOT/'backup-before-reboot.json',{'operation_id':operation})


def verify_reboot(report):
    operation=json.loads((ROOT/'backup-before-reboot.json').read_text())['operation_id']
    runtime.until(lambda:any(row['phase'] in ['ready','failed'] for row in repairs(operation)),seconds=90)
    repaired('livebox',operation);report['checks']['interrupted_backup_repaired_after_reboot']='passed'


def check(report):
    app='livebox';times={}
    before=(STATE/'instances'/(app+'--production.json')).read_bytes()
    # The limit of the policy ends first, and the program has filled the disk.
    receipt,times['policy_limit_and_full_disk']=attempt(app,'full-disk',program_seconds=20,request_seconds=180)
    free=Path('/dev/shm/full-disk');left=int(free.read_text());free.unlink();settled(receipt)
    # The last file of 4096 bytes was refused. The file system keeps some blocks
    # for itself, and root sees them as free.
    if left>=16<<20:raise ValueError('the program did not fill the disk: '+str(left))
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
    restarts(report)


def stopped_dump(report):
    """A real capture whose dump waits for a table lock reaches its limit: once
    it ends itself, and once it hangs, so that Core kills it. No session of it
    may stay in the database of the application."""
    import fixture_postgres
    postgres=runtime.installed('pgbox')['resources']['containers']['postgres']['name']
    client=['podman','--remote=false','exec',postgres]
    psql=['psql','--host=127.0.0.1','--username=fixture','--dbname=postgres','--no-psqlrc','--command']
    def sessions():return set(filter(None,fixture_postgres.query(SESSIONS).decode().split(',')))
    rows=fixture_postgres.query('SELECT count(*) FROM evidence')
    known=sessions()
    holder=subprocess.Popen([*client,*psql,LOCK],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    results=[]
    try:
        runtime.until(lambda:fixture_postgres.query(LOCKED)==b'1',seconds=15)
        held=sessions()
        for hangs in [False,True]:
            path=Path('/etc/komizo/apps/pgbox.json');saved=path.read_bytes();policy=json.loads(saved)
            policy['backup']['timeout_seconds']=20
            answer=[];result={'hangs':hangs,'frozen':0};results.append(result)
            try:
                write(path,policy)
                body=runtime.request('pgbox','backup',runtime.installed('pgbox')['release_digest'])
                worker=threading.Thread(target=lambda:answer.append(runtime.submit(body)));worker.start()
                # One session holds the snapshot, the other one is the dump.
                runtime.until(lambda:len(sessions()-held)>=2,seconds=18)
                result['capture_sessions']=len(sessions()-held)
                if hangs:result['frozen']=freeze(policy['backup']['program'])
                worker.join()
            finally:write(path,saved)
            began=time.monotonic();result['left_at_the_answer']=len(sessions()-held)
            settled_dump(answer[0],'deadline_exceeded' if hangs else 'task_failed')
            runtime.until(lambda:not sessions()-held,seconds=10)
            result['seconds_until_gone']=round(time.monotonic()-began,1)
            if hangs and not result['frozen']:raise ValueError('the capture program was not found')
            if holder.poll() is not None or fixture_postgres.query(LOCKED)!=b'1':raise ValueError('the table lock ended before the proof')
    finally:
        holder.kill();holder.wait()
        for pid in sessions()-known:fixture_postgres.query('SELECT pg_terminate_backend('+str(int(pid))+')')
        write(ROOT/'stopped-dump.json',results);print('Stopped dump '+json.dumps(results,sort_keys=True),flush=True)
    # The owner restores one export of each application, so this one is not in
    # the report.
    backup.capture('pgbox',{},'postgresql-package-v2')
    if fixture_postgres.query('SELECT count(*) FROM evidence')!=rows:raise ValueError('a stopped dump changed the rows')
    report['checks'].update({'stopped_dump_leaves_no_session':'passed','backup_after_a_stopped_dump':'passed'})


def freeze(selected):
    """A stopped program cannot end itself any more. Only Core can."""
    count=0
    for entry in Path('/proc').iterdir():
        try:
            if entry.name.isdigit() and selected.encode() in (entry/'cmdline').read_bytes().split(b'\0'):
                os.kill(int(entry.name),signal.SIGSTOP);count+=1
        except (FileNotFoundError,ProcessLookupError):continue
    return count


def settled_dump(receipt,reason):
    operation=receipt.get('operation_id','')
    recorded=json.loads((STATE/'journal'/operation/'failure.json').read_text())
    if (receipt.get('phase')!='failed' or receipt.get('reconciliation_required') is not False or recorded.get('reason')!=reason
            or 'left nothing behind' not in recorded.get('context','')):
        raise ValueError('stopped dump did not end by '+reason+': '+json.dumps([receipt,recorded]))
    if (STATE/'exports'/operation).exists():raise ValueError('stopped dump kept its export')
    if operation in run(['podman','--remote=false','container','ls','--all','--format={{.Names}} {{.Labels}}']).stdout.decode():
        raise ValueError('stopped dump kept its helper container')


if __name__=='__main__':
    {'before-reboot':before_reboot}[sys.argv[1]]()
