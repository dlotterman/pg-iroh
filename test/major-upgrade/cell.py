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

PREFIX = Path('/matrix/ubuntu/18.7/pg')
ROOT = Path(sys.argv[1])
OUT = ROOT / 'old'
BIN = PREFIX / 'bin'
DATA = OUT / 'data'
result = {'checks': {}, 'actions': [], 'status': 'running'}
postmasters=[]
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


def startdb():
    run([BIN/'pg_ctl','-D',DATA,'-l',OUT/'server.log','-w','-t','15','start'],user=True)
    pid=int((DATA/'postmaster.pid').read_text().splitlines()[0])
    postmasters.append({'pid':pid,'start_ticks':int(Path(f'/proc/{pid}/stat').read_text().rsplit(') ',1)[1].split()[19])})

def stopdb():
    run([BIN/'pg_ctl','-D',DATA,'-m','fast','-w','-t','15','stop'],user=True)

def configure(enabled=False):
    # pg_upgrade deliberately does not copy postgresql.conf. No pg_iroh.enabled
    # assignment in the destination until the explicit enablement step.
    with (DATA/'postgresql.conf').open('a') as f:
        f.write(f"\nunix_socket_directories='{OUT}'\nlisten_addresses='127.0.0.1'\nshared_preload_libraries='pg_iroh'\nssl=on\nssl_cert_file='{ROOT}/cert.pem'\nssl_key_file='{ROOT}/key.pem'\npassword_encryption='scram-sha-256'\n")
        for k,v in {'helper_path':str(BIN/'pg-iroh'),'key_file':str(ROOT/'server.key'),'peer_policy_file':str(ROOT/'peers'),'udp_address':'127.0.0.1:15433','backend_address':'127.0.0.1:5432','backend_source':'127.0.0.2','relay_urls':'direct'}.items():
            f.write(f"pg_iroh.{k}='{v}'\n")
        if enabled:f.write("pg_iroh.enabled=on\n")
    (DATA/'pg_hba.conf').write_text('local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 0.0.0.0/0 reject\n')

def snapshot():
    return sql("""SELECT json_build_object(
'rows',(SELECT json_agg(t ORDER BY id) FROM durable t),
'owner',(SELECT tableowner FROM pg_tables WHERE tablename='durable'),
'role',(SELECT json_build_array(rolcanlogin,rolsuper,rolpassword) FROM pg_authid WHERE rolname='upgrade_reader'),
'member',pg_has_role('upgrade_reader','upgrade_group','member'),
'ext',(SELECT extversion FROM pg_extension WHERE extname='pg_iroh'),
'stats_grant',has_function_privilege('upgrade_reader','pg_iroh_stats()','execute'),
'version_grant',has_function_privilege('upgrade_reader','pg_iroh_version()','execute'),
'select',has_table_privilege('upgrade_reader','durable','select'),
'insert',has_table_privilege('upgrade_reader','durable','insert'),
'update',has_table_privilege('upgrade_reader','durable','update'))""").stdout.strip()

def tunnel(server):
    log=open(OUT/'forward.log','w')
    child=subprocess.Popen([str(BIN/'pg-iroh'),'forward',str(ROOT/'client.key'),'127.0.0.1:15432',server,'127.0.0.1:15433','--relay-urls','direct'],stdout=log,stderr=log)
    children.append(child)
    conn=f'host=matrix.local hostaddr=127.0.0.1 port=15432 user=upgrade_reader dbname=postgres sslmode=verify-full sslrootcert={ROOT}/cert.pem channel_binding=require connect_timeout=3 password=upgrade-only'
    def query(q,connection=conn,check=True):return run([BIN/'psql','-XAt','-v','ON_ERROR_STOP=1',connection,'-c',q],check=check)
    wait(lambda:query('SELECT 1',check=False).returncode==0)
    assert query("SELECT current_user||'|'||host(inet_client_addr())||'|'||ssl::text FROM pg_stat_ssl WHERE pid=pg_backend_pid()").stdout.strip()=='upgrade_reader|127.0.0.2|true'
    assert query('SELECT count(*) FROM durable').stdout.strip()=='3'
    assert query("SELECT available AND NOT stale AND endpoint_open FROM pg_iroh_stats()").stdout.strip()=='t'
    denied=query("UPDATE durable SET payload='bad'",check=False);assert denied.returncode and 'permission denied' in denied.stderr
    bad=query('SELECT 1',connection=conn.replace('password=upgrade-only','password=wrong'),check=False);assert bad.returncode and 'password authentication failed' in bad.stderr
    bad=query('SELECT 1',connection=conn.replace('host=matrix.local','host=wrong.local'),check=False);assert bad.returncode and 'does not match host name' in bad.stderr
    bad=query('SELECT 1',connection=conn.replace(str(ROOT/'cert.pem'),str(ROOT/'wrong-cert.pem')),check=False);assert bad.returncode and 'certificate verify failed' in bad.stderr
    child.terminate();child.wait(5);children.remove(child)
    return query,conn

try:
    ROOT.mkdir(exist_ok=True);os.chmod(ROOT,0o777)
    for name in ('old','new'):
        (ROOT/name).mkdir();os.chmod(ROOT/name,0o777)
    result['os_release']=Path('/etc/os-release').read_text()
    result['libc']=run(['ldd','--version']).stdout
    result['artifacts']={}
    for v in ('18.7','19.0'):
        p=Path('/matrix/ubuntu')/v/'pg'
        result['artifacts'][v]={str(x.relative_to(p)):hashlib.sha256(x.read_bytes()).hexdigest() for x in [p/'bin/postgres',p/'bin/pg_upgrade',p/'bin/pg-iroh',p/'lib/postgresql/pg_iroh.so',p/'lib/libpq.so.5']}
    assert result['artifacts']['18.7']['bin/pg-iroh']==result['artifacts']['19.0']['bin/pg-iroh']
    result['helper_sha256']=result['artifacts']['18.7']['bin/pg-iroh']
    for stem in ('','wrong-'):
        run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=matrix.local','-addext','subjectAltName=DNS:matrix.local','-keyout',ROOT/(stem+'key.pem'),'-out',ROOT/(stem+'cert.pem')])
    os.chown(ROOT/'key.pem',65534,65534);os.chmod(ROOT/'key.pem',0o600)
    server=run([BIN/'pg-iroh','keygen',ROOT/'server.key']).stdout.strip()
    client=run([BIN/'pg-iroh','keygen',ROOT/'client.key']).stdout.strip()
    os.chown(ROOT/'server.key',65534,65534);(ROOT/'peers').write_text(client+'\n')
    run([BIN/'initdb','-D',DATA,'--no-locale','--auth=trust'],30,user=True)
    configure(True);startdb()
    sql("CREATE EXTENSION pg_iroh VERSION '0.1.2'; CREATE ROLE upgrade_group; CREATE ROLE upgrade_reader LOGIN PASSWORD 'upgrade-only'; GRANT upgrade_group TO upgrade_reader; CREATE TABLE durable(id int PRIMARY KEY,payload text); INSERT INTO durable VALUES (1,'before'),(2,'unicode-λ'),(3,repeat('x',4096)); GRANT SELECT, INSERT ON durable TO upgrade_group; GRANT EXECUTE ON FUNCTION pg_iroh_stats() TO upgrade_reader")
    wait(lambda:sql('SELECT pg_iroh_ready()').stdout.strip()=='t');wait(helper)
    assert sql('SHOW server_version_num').stdout.strip()=='180007'
    before=snapshot();result['before']=json.loads(before)
    assert result['before']['ext']=='0.1.2' and result['before']['owner']=='nobody'
    assert result['before']['role'][:2]==[True,False] and result['before']['role'][2].startswith('SCRAM-SHA-256$')
    assert all(result['before'][k] for k in ('member','stats_grant','select','insert')) and not result['before']['update']
    maps=run(['python3','-c',f"from pathlib import Path;print(Path('/proc/{postmasters[-1]['pid']}/maps').read_text())"],user=True).stdout
    assert str(PREFIX/'lib/postgresql/pg_iroh.so') in maps
    (OUT/'postmaster-maps.txt').write_text(maps)
    tunnel(server);result['checks']['pg18_enabled_tunnel']=True
    stopdb();assert helper() is None
    olddata=DATA;oldbin=BIN
    PREFIX=Path('/matrix/ubuntu/19.0/pg');BIN=PREFIX/'bin';OUT=ROOT/'new';DATA=OUT/'data'
    run([BIN/'initdb','-D',DATA,'--no-locale','--auth=trust'],30,user=True)
    # Work directory and socket path must be owned by the database OS user.
    upgrade=ROOT/'upgrade';upgrade.mkdir();os.chown(upgrade,65534,65534)
    args=[BIN/'pg_upgrade','--old-bindir',oldbin,'--new-bindir',BIN,'--old-datadir',olddata,'--new-datadir',DATA,'--socketdir',upgrade,'--jobs=1','--retain']
    import shlex
    for label,extra in [('check',['--check']),('upgrade',[])]:
        r=run(['su','-s','/bin/sh','nobody','-c',f'cd {shlex.quote(str(upgrade))} && '+shlex.join(map(str,args+extra))],120)
        (ROOT/(label+'.stdout')).write_text(r.stdout);(ROOT/(label+'.stderr')).write_text(r.stderr)
    result['checks']['real_pg_upgrade_check_and_copy']=True
    configure();startdb()
    assert sql('SHOW server_version_num').stdout.strip()=='190000'
    assert (DATA/'PG_VERSION').read_text().strip()=='19'
    assert sql('SHOW pg_iroh.enabled').stdout.strip()=='off';assert helper() is None
    assert sql('SELECT pg_iroh_ready()').stdout.strip()=='f'
    assert sql("SELECT count(*) FROM pg_settings WHERE name LIKE 'pg_iroh.%' AND pending_restart").stdout.strip()=='0'
    result['after']=json.loads(snapshot());assert result['after']==result['before']
    result['checks']['catalog_rows_roles_scram_grants_sql012_preserved']=True
    # Record the actual mapped per-major shared object, with proc permissions.
    maps=run(['python3','-c',f"from pathlib import Path;print(Path('/proc/{postmasters[-1]['pid']}/maps').read_text())"],user=True).stdout
    assert str(PREFIX/'lib/postgresql/pg_iroh.so') in maps
    (OUT/'postmaster-maps.txt').write_text(maps)
    result['checks']['pg19_shim_mapped_default_off_no_helper']=True
    stopdb()
    with (DATA/'postgresql.conf').open('a') as f:f.write('\npg_iroh.enabled=on\n')
    startdb();wait(lambda:sql('SELECT pg_iroh_ready()').stdout.strip()=='t');wait(helper)
    assert sql("SELECT count(*) FROM pg_settings WHERE name LIKE 'pg_iroh.%' AND pending_restart").stdout.strip()=='0'
    _,conn=tunnel(server)
    # Reopen forward for a persistent-role write, then verify locally.
    log=open(OUT/'write-forward.log','w');child=subprocess.Popen([str(BIN/'pg-iroh'),'forward',str(ROOT/'client.key'),'127.0.0.1:15432',server,'127.0.0.1:15433','--relay-urls','direct'],stdout=log,stderr=log);children.append(child)
    wait(lambda:run([BIN/'psql','-XAt',conn,'-c','SELECT 1'],check=False).returncode==0)
    run([BIN/'psql','-XAt','-v','ON_ERROR_STOP=1',conn,'-c',"INSERT INTO durable VALUES (4,'after-upgrade')"])
    assert sql("SELECT payload FROM durable WHERE id=4").stdout.strip()=='after-upgrade'
    result['checks']['pg19_enabled_verified_tls_scram_channel_binding_negatives_and_write']=True
    result['status']='passed'
except BaseException as error:
    result.update(status='failed',error=repr(error))
finally:
    for child in children:
        child.terminate()
        try:child.wait(5)
        except subprocess.TimeoutExpired:child.kill();child.wait(5)
    def alive(i):
        try:
            stat=Path(f'/proc/{i["pid"]}/stat').read_text().rsplit(') ',1)[1].split()
            return stat[0]!='Z' and int(stat[19])==i['start_ticks']
        except FileNotFoundError:return False
    try:
        for version,name in [('18.7','old'),('19.0','new')]:
            d=ROOT/name/'data'
            if (d/'postmaster.pid').exists():run([Path('/matrix/ubuntu')/version/'pg/bin/pg_ctl','-D',d,'-m','fast','-w','-t','15','stop'],user=True)
        result['cleanup']={'postmasters_gone':all(not alive(i) for i in postmasters),'helpers_gone':all(not alive(i) for i in result.get('helper_identities',[])),'pidfiles_absent':all(not (ROOT/n/'data/postmaster.pid').exists() for n in ('old','new')),'forwarders_reaped':all(c.poll() is not None for c in children)}
        assert all(result['cleanup'].values())
    except BaseException as error:result.update(status='cleanup-failed',cleanup_error=repr(error))
    result['elapsed']=time.monotonic()-start;result['total_bound']=360
    if result['elapsed']>=360:result.update(status='failed',error='total deadline exceeded')
    # Exclude password/verifier and volatile generated keys from committed evidence.
    for key in ('before','after'):
        if key in result:result[key]['role'][2]=hashlib.sha256(result[key]['role'][2].encode()).hexdigest()
    (ROOT/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2));sys.exit(0 if result['status']=='passed' else 1)
