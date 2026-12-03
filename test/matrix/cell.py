#!/usr/bin/env python3
"""Bounded offline runtime probe. Run inside a disposable, built matrix container."""
import ctypes as c
import ctypes.util
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

PREFIX = Path(sys.argv[1])
OUT = Path(sys.argv[2])
BIN = PREFIX / 'bin'
DATA = OUT / 'data'
result = {'checks': {}, 'actions': [], 'status': 'running'}
start = time.monotonic()
children = []

def run(args, timeout=20, check=True, input=None, user=False):
    if user:
        import shlex
        args = ['su', '-s', '/bin/sh', 'nobody', '-c', shlex.join(map(str,args))]
    before=time.monotonic()
    r=subprocess.run(list(map(str,args)),input=input,text=True,capture_output=True,timeout=timeout)
    elapsed=time.monotonic()-before
    result['actions'].append({'program': str(args[0]),'elapsed':elapsed,'bound':timeout,'rc':r.returncode})
    assert elapsed < timeout
    if check and r.returncode: raise RuntimeError(r.stderr + r.stdout)
    return r

def wait(fn, bound=15):
    before=time.monotonic()
    while time.monotonic()-before<bound:
        value=fn()
        elapsed=time.monotonic()-before
        if elapsed>=bound:raise TimeoutError('condition completed outside bound')
        if value:
            result['actions'].append({'program':'wait','elapsed':elapsed,'bound':bound,'rc':0})
            return value
        time.sleep(.1)
    raise TimeoutError('condition exceeded bound')

def sql(q,tunnel=False,good=True,check=True):
    conn=f'host=matrix.local hostaddr=127.0.0.1 port=15432 user=nobody dbname=postgres sslmode=verify-full sslrootcert={OUT}/cert.pem channel_binding=require connect_timeout=3 password=' + ('matrix-only' if good else 'wrong') if tunnel else f'host={OUT} user=nobody dbname=postgres'
    return run([BIN/'psql','-XAt','-v','ON_ERROR_STOP=1',conn,'-c',q],check=check)

def helper():
    # Read proc identity with the target OS user's ptrace permissions, inside the
    # fixture's private PID namespace. Never search or signal host processes.
    import re
    logpath=OUT/'server.log'
    forks=re.findall(r'event=child_forked generation=\d+ pid=(\d+)',logpath.read_text() if logpath.exists() else '')
    if not forks:return None
    script=r'''import pathlib,os,json,hashlib,sys
expected=sys.argv[1];matches=[]
for path in pathlib.Path('/proc').glob('[0-9]*/cmdline'):
 try:
  argv=path.read_bytes().split(b'\0')
  if argv[0]!=expected.encode() or b'supervised-v3' not in argv:continue
  proc=path.parent;exe=os.readlink(proc/'exe')
  if exe!=expected:continue
  stat=(proc/'stat').read_text().rsplit(') ',1)[1].split()
  parent=int(stat[1]);parent_exe=os.readlink(f'/proc/{parent}/exe')
  uid=next(l.split()[1] for l in (proc/'status').read_text().splitlines() if l.startswith('Uid:'))
  matches.append(dict(pid=int(proc.name),parent_pid=parent,start_ticks=int(stat[19]),uid=int(uid),executable=exe,parent_executable=parent_exe,sha256=hashlib.sha256((proc/'exe').read_bytes()).hexdigest()))
 except (OSError,ProcessLookupError):pass
print(json.dumps(matches))'''
    candidates=json.loads(run(['python3','-c',script,str(BIN/'pg-iroh')],user=True).stdout)
    if not candidates:return None
    assert len(candidates)==1,candidates
    identity=candidates[0]
    snapshot=logpath.read_text()
    forks=re.findall(r'event=child_forked generation=\d+ pid=(\d+)',snapshot)
    # A restart can happen while su reads proc. Require a consistent log/proc
    # view, retrying inside the caller's existing deadline if they raced.
    if not forks or identity['pid']!=int(forks[-1]):return None
    assert identity['parent_executable']==str(BIN/'postgres'),identity
    assert identity['uid']==65534 and identity['sha256']==result['helper_sha256'],identity
    # Supervisor's own postgres log prefix provides its namespace PID.
    parent_lines=[line for line in snapshot.splitlines() if f'event=child_forked ' in line and f'pid={identity["pid"]}' in line]
    assert parent_lines and f'[{identity["parent_pid"]}]' in parent_lines[-1],identity
    identities=result.setdefault('helper_identities',[])
    if identity not in identities:identities.append(identity)
    return identity['pid']

try:
    OUT.mkdir(exist_ok=True)
    os.chmod(OUT,0o777)
    result['os_release']=Path('/etc/os-release').read_text()
    result['postgres']=run([BIN/'postgres','--version']).stdout.strip()
    result['libc']=run(['ldd','--version'],check=False).stdout+run(['ldd','--version'],check=False).stderr
    result['helper_sha256']=hashlib.sha256((BIN/'pg-iroh').read_bytes()).hexdigest()
    result['shim_sha256']=hashlib.sha256((PREFIX/'lib/postgresql/pg_iroh.so').read_bytes()).hexdigest()
    run([BIN/'initdb','-D',DATA,'--no-locale','--auth=trust'],timeout=30,user=True)
    run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=matrix.local','-addext','subjectAltName=DNS:matrix.local','-keyout',OUT/'key.pem','-out',OUT/'cert.pem'])
    os.chown(OUT/'key.pem',65534,65534);os.chmod(OUT/'key.pem',0o600)
    (DATA/'postgresql.conf').write_text(f"unix_socket_directories='{OUT}'\nlisten_addresses='127.0.0.1'\nssl=on\nssl_cert_file='{OUT}/cert.pem'\nssl_key_file='{OUT}/key.pem'\npassword_encryption='scram-sha-256'\n")
    def pgstart():
        run([BIN/'pg_ctl','-D',DATA,'-l',OUT/'server.log','-w','-t','15','start'],user=True)
        postmaster_pid=int((DATA/'postmaster.pid').read_text().splitlines()[0])
        ticks=int(Path(f'/proc/{postmaster_pid}/stat').read_text().rsplit(') ',1)[1].split()[19])
        result.setdefault('postmaster_identities',[]).append({'pid':postmaster_pid,'start_ticks':ticks})
    def pgstop(): run([BIN/'pg_ctl','-D',DATA,'-m','fast','-w','-t','15','stop'],user=True)
    pgstart()
    sql('CREATE EXTENSION pg_iroh'); assert sql('SELECT pg_iroh_version()').stdout.strip()=='0.1.0'
    result['checks']['fresh_no_preload']=True
    pgstop()
    with (DATA/'postgresql.conf').open('a') as f:f.write("shared_preload_libraries='pg_iroh'\n")
    pgstart(); assert sql('SHOW pg_iroh.enabled').stdout.strip()=='off';assert helper() is None
    result['checks']['preload_default_off']=True
    sql("DROP EXTENSION pg_iroh; CREATE EXTENSION pg_iroh VERSION '0.1.1'; ALTER EXTENSION pg_iroh UPDATE TO '0.1.2'; CREATE ROLE reader")
    assert sql("SELECT extversion FROM pg_extension WHERE extname='pg_iroh'").stdout.strip()=='0.1.2'
    # SQL owns the statistics/grant oracle, distinct from helper readiness.
    denied=sql('SET ROLE reader; SELECT * FROM pg_iroh_stats()',check=False)
    assert denied.returncode and 'permission denied' in denied.stderr
    sql('GRANT EXECUTE ON FUNCTION pg_iroh_stats() TO reader; SET ROLE reader; SELECT * FROM pg_iroh_stats(); RESET ROLE')
    result['checks']['extension_upgrade_and_grant']=True
    pgstop()
    server=run([BIN/'pg-iroh','keygen',OUT/'server.key']).stdout.strip()
    client=run([BIN/'pg-iroh','keygen',OUT/'client.key']).stdout.strip()
    os.chown(OUT/'server.key',65534,65534)
    (OUT/'peers').write_text(client+'\n')
    with (DATA/'postgresql.conf').open('a') as f:
        for k,v in {'enabled':'on','helper_path':str(BIN/'pg-iroh'),'key_file':str(OUT/'server.key'),'peer_policy_file':str(OUT/'peers'),'udp_address':'127.0.0.1:15433','backend_address':'127.0.0.1:5432','backend_source':'127.0.0.2','relay_urls':'direct'}.items(): f.write(f"pg_iroh.{k}='{v}'\n")
    (DATA/'pg_hba.conf').write_text('local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\n')
    pgstart(); sql("ALTER ROLE nobody PASSWORD 'matrix-only'")
    wait(lambda: sql('SELECT pg_iroh_ready()').stdout.strip()=='t')
    wait(lambda: sql('SELECT available AND NOT stale AND endpoint_open FROM pg_iroh_stats()').stdout.strip()=='t')
    assert sql("SELECT count(*) FROM pg_settings WHERE name LIKE 'pg_iroh.%' AND pending_restart").stdout.strip()=='0'
    result['checks']['fresh_statistics_no_pending_restart']=True
    log=open(OUT/'forward.log','w')
    forward=subprocess.Popen([str(BIN/'pg-iroh'),'forward',str(OUT/'client.key'),'127.0.0.1:15432',server,'127.0.0.1:15433','--relay-urls','direct'],stdout=log,stderr=log);children.append(forward)
    wait(lambda: sql('SELECT 1',True,check=False).returncode==0)
    assert sql("SELECT host(inet_client_addr())||'|'||ssl::text FROM pg_stat_ssl WHERE pid=pg_backend_pid()",True).stdout.strip()=='127.0.0.2|true'
    bad=sql('SELECT 1',True,False,False);assert bad.returncode and 'password authentication failed' in bad.stderr
    assert sql("SELECT rolpassword LIKE 'SCRAM-SHA-256$%' FROM pg_authid WHERE rolname='nobody'").stdout.strip()=='t'
    result['checks']['tls_scram_channel_binding_bad_auth']=True
    sql('CREATE TABLE copy_probe (id int, payload text)',True)
    payload='1\talpha\n2\tbeta\\tbyte\n'
    conn=f'host=matrix.local hostaddr=127.0.0.1 port=15432 user=nobody dbname=postgres sslmode=verify-full sslrootcert={OUT}/cert.pem channel_binding=require password=matrix-only connect_timeout=3'
    run([BIN/'psql','-XAt',conn,'-c','COPY copy_probe FROM STDIN'],input=payload)
    copied=sql('COPY (SELECT * FROM copy_probe ORDER BY id) TO STDOUT',True).stdout
    assert copied==payload,(copied,payload)
    result['checks']['copy_exact_bytes']=hashlib.sha256(payload.encode()).hexdigest()
    pq=c.CDLL(str(PREFIX/'lib/libpq.so.5'))
    def bind(n,restype,args):
        f=getattr(pq,n);f.restype=restype;f.argtypes=args;return f
    ptr=c.c_void_p;char=c.c_char_p;integer=c.c_int
    connect=bind('PQconnectdb',ptr,[char]);execute=bind('PQexec',ptr,[ptr,char]);status=bind('PQresultStatus',integer,[ptr]);clear=bind('PQclear',None,[ptr]);get=bind('PQgetvalue',char,[ptr,integer,integer]);field=bind('PQresultErrorField',char,[ptr,integer]);finish=bind('PQfinish',None,[ptr]);getcancel=bind('PQgetCancel',ptr,[ptr]);cancel=bind('PQcancel',integer,[ptr,char,integer]);freecancel=bind('PQfreeCancel',None,[ptr]);pidfn=bind('PQbackendPID',integer,[ptr]);libver=bind('PQlibVersion',integer,[])
    session=connect(conn.encode());sibling=connect(conn.encode());pid=pidfn(session)
    r=execute(session,b"CREATE TEMP TABLE marker AS SELECT 7; SET statement_timeout='12s'");clear(r)
    outcome={}
    def query():
        r=execute(session,b'SELECT pg_sleep(20)');outcome.update(state=field(r,ord('C')).decode(),message=field(r,ord('M')).decode());clear(r)
    worker=threading.Thread(target=query,daemon=True);worker.start()
    wait(lambda: sql(f"SELECT state='active' AND wait_event='PgSleep' FROM pg_stat_activity WHERE pid={pid}").stdout.strip()=='t',5)
    t=time.monotonic(); token=getcancel(session);err=c.create_string_buffer(256);assert cancel(token,err,256)==1,err.value;freecancel(token);worker.join(5)
    assert not worker.is_alive() and outcome=={'state':'57014','message':'canceling statement due to user request'},outcome
    assert time.monotonic()-t<5
    r=execute(session,b'SELECT pg_backend_pid(), * FROM marker');assert status(r)==2 and int(get(r,0,0))==pid and get(r,0,1)==b'7';clear(r)
    result['checks']['native_cancel']={'client_libpq':libver(),'api':'PQcancel (legacy native API; secure cancel not qualified)','sqlstate':outcome,'same_session':True,'elapsed':time.monotonic()-t,'bound':5}
    r=execute(sibling,b'SELECT 42');assert status(r)==2 and get(r,0,0)==b'42';clear(r)
    finish(session);finish(sibling)
    result['checks']['sibling_survives_cancellation']=True
    local_session=connect(f'host={OUT} user=nobody dbname=postgres'.encode())
    local_pid=pidfn(local_session)
    r=execute(local_session,b'CREATE TEMP TABLE local_marker AS SELECT 42');assert status(r)==1;clear(r)
    before=wait(helper)
    start_ticks=int(Path(f'/proc/{before}/stat').read_text().rsplit(') ',1)[1].split()[19])
    assert start_ticks==result['helper_identities'][-1]['start_ticks']
    os.kill(before,signal.SIGKILL)
    wait(lambda: (h:=helper()) and h!=before,15)
    wait(lambda: sql('SELECT 1',True,check=False).returncode==0,15)
    assert sql('SELECT 1').stdout.strip()=='1'
    r=execute(local_session,b'SELECT pg_backend_pid(), * FROM local_marker')
    assert status(r)==2 and int(get(r,0,0))==local_pid and get(r,0,1)==b'42';clear(r);finish(local_session)
    result['checks']['local_same_backend_across_helper_death']=True
    result['checks']['helper_restart_fresh_tunnel_and_local_survival']=True
    result['status']='passed'
except BaseException as e:
    result.update(status='failed',error=repr(e))
finally:
    for child in children:
        child.terminate()
        try:child.wait(5)
        except subprocess.TimeoutExpired: child.kill();child.wait(5)
    def identity_alive(identity):
        try:
            fields=Path(f'/proc/{identity["pid"]}/stat').read_text().rsplit(') ',1)[1].split()
            return fields[0]!='Z' and int(fields[19])==identity['start_ticks']
        except FileNotFoundError:return False
    try:
        stopped=None
        if (DATA/'postmaster.pid').exists():
            stopped=run([BIN/'pg_ctl','-D',DATA,'-m','immediate','-w','-t','15','stop'],user=True,check=False).returncode
        result['cleanup_pg_ctl_rc']=stopped
        result['cleanup_postmasters_gone']=all(not identity_alive(i) for i in result.get('postmaster_identities',[]))
        result['cleanup_pidfile_absent']=not (DATA/'postmaster.pid').exists()
        result['cleanup_no_helper']=helper() is None and all(not identity_alive(i) for i in result.get('helper_identities',[]))
        result['cleanup_confirmed']=stopped in (None,0) and result['cleanup_postmasters_gone'] and result['cleanup_pidfile_absent'] and result['cleanup_no_helper']
        if not result['cleanup_confirmed']:result.update(status='cleanup-failed',error='owned database/helper cleanup incomplete')
    except BaseException as error:
        result.update(status='cleanup-failed',cleanup_confirmed=False,error=repr(error))
    result['elapsed']=time.monotonic()-start;result['total_bound']=240
    if result['elapsed']>=240:result.update(status='failed',error='total deadline exceeded')
    (OUT/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
    sys.exit(0 if result['status']=='passed' and result.get('cleanup_confirmed',False) else 1)
