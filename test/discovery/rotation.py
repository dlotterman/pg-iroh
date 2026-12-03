#!/usr/bin/env python3
"""Run under flock /tmp/pg-iroh-heavy-build.lock. Disposable single-host fixture.
PG_IROH_TEST_BINARY must name built helper. PG_IROH_TEST_RELAY=direct|default.
No edits to running fixtures, shared images or historical evidence.
"""
import hashlib, json, os, re, subprocess, time, uuid
if not __debug__:
 raise SystemExit("run without python -O: acceptance assertions are required")
from pathlib import Path
NAME='discovery40-'+uuid.uuid4().hex[:10]
OUT=Path(os.environ.get('PG_IROH_DISCOVERY_OUT','/tmp'))/NAME
OUT.mkdir(parents=True)
P=os.environ.get('PODMAN','podman')
BIN=Path(os.environ['PG_IROH_TEST_BINARY']).resolve()
MODE=os.environ.get('PG_IROH_TEST_RELAY','direct')
children=[]
def run(*a,check=True):
 r=subprocess.run([P,*a],capture_output=True,timeout=60)
 if check and r.returncode: raise RuntimeError((a,r.stdout.decode(),r.stderr.decode()))
 return r
def exe(*a,**kw):return run('exec',NAME,*a,**kw)
def start(label,*a):
 f=(OUT/(label+'.log')).open('wb'); p=subprocess.Popen([P,'exec',NAME,'sh','-ec','echo $$ > /tmp/'+label+'.pid; exec "$@"','discovery40',*a],stdout=f,stderr=subprocess.STDOUT);f.close();children.append(p);return p
def wait(label,needle):
 for _ in range(300):
  if needle in (OUT/(label+'.log')).read_text():return
  if 'panicked' in (OUT/(label+'.log')).read_text():raise RuntimeError('helper panic '+label)
  time.sleep(.2)
 raise RuntimeError('not ready '+label)
def sh(text):return exe('sh','-ec',text)
def publish(gen,entries):
 now=int(time.time()); expiry=retire if entries==['a'] else now+(95 if gen==3 else 180); text=f'pg-iroh-service-v1\ndb.example\n{ids["signer"]}\n{gen}\n{now}\n{now}\n{expiry}\n{len(entries)}\n'
 for e in entries:text+=f'{ids[e]}\n{now}\n{retire if e=="a" else expiry}\n{hints[e]}\n'
 (OUT/'payload').write_text(text);run('cp',str(OUT/'payload'),NAME+':/tmp/payload')
 signed=exe('pg-iroh','manifest-sign','/tmp/signer','/tmp/payload').stdout
 (OUT/f'manifest-{gen}').write_bytes(signed);run('cp',str(OUT/f'manifest-{gen}'),NAME+':/tmp/pub/manifest')
 return expiry
def sql(port=6432,host='db.example',query='select ssl from pg_stat_ssl where pid=pg_backend_pid(); select 40'):
 return exe('env','PGPASSWORD=discovery-fixture','psql','-XAt','-v','ON_ERROR_STOP=1',f'host={host} hostaddr=127.0.0.1 port={port} user=postgres sslmode=verify-full sslrootcert=/tmp/tls/ca channel_binding=require connect_timeout=8','-c',query,check=False)
def observer(query):
 return exe('env','PGOPTIONS=-c statement_timeout=2000','psql','-XAt','-U','postgres','-v','ON_ERROR_STOP=1','-c',query).stdout.decode().strip()
def path_for(endpoint,port):
 expected=('ip:127.0.0.1:'+('7432' if endpoint=='a' else '7433')) if MODE=='direct' else 'relay:'+hints[endpoint]
 log=(OUT/'client.log').read_text()
 paths=re.findall(r'connected peer='+re.escape(ids[endpoint])+r' connection=\S+ path=(\S+)',log)
 assert paths and all(path==expected for path in paths),(endpoint,expected,paths)
 # stable connection IDs are local to each endpoint: join server-side records.
 lines=(OUT/(endpoint+'.log')).read_text().splitlines()
 opened=[(i,re.search(r' connection=(\S+) ',line).group(1)) for i,line in enumerate(lines) if line.startswith('backend_open ') and f'local=127.0.0.2:{port} remote=127.0.0.1:5432' in line]
 assert len(opened)==1,(endpoint,port,opened)
 index,connection=opened[0]
 samples=[re.search(r' path=(\S+) ',line).group(1) for line in lines[:index] if line.startswith(f'path_sample connection={connection} ')]
 expected_kind='direct' if MODE=='direct' else 'relay'
 assert samples and samples[-1]==expected_kind,(endpoint,connection,samples)
 return {'selected_path':expected,'server_connection':connection,'server_path_before_backend_open':samples[-1]}
def attributed_sql(endpoint,label):
 r=sql(query='select ssl,40,pg_backend_pid(),inet_client_port() from pg_stat_ssl where pid=pg_backend_pid()')
 (OUT/(label+'.log')).write_bytes(r.stdout+r.stderr)
 assert r.returncode==0,(r.stdout,r.stderr)
 fields=r.stdout.decode().strip().split('|')
 assert len(fields)==4 and fields[:2]==['t','40'],fields
 pid,port=map(int,fields[2:])
 assert f'local=127.0.0.2:{port} remote=127.0.0.1:5432' in (OUT/(endpoint+'.log')).read_text(),(endpoint,pid,port)
 return {'endpoint':endpoint,'backend_pid':pid,'client_port':port,**path_for(endpoint,port)}
try:
 rejected=subprocess.run([str(BIN),'forward-service','/missing-key','127.0.0.1:6432','/missing-bootstrap','/missing-state','--grant-file','/missing-grant'],capture_output=True,timeout=10)
 assert rejected.returncode!=0 and b'--grant-file is not supported by forward-service' in rejected.stderr,rejected.stderr
 (OUT/'grant-option-rejected.stderr').write_bytes(rejected.stderr)
 source=Path(__file__).resolve().parents[2]
 image=os.environ.get('PG_IROH_TRANSPORT_IMAGE','localhost/pg-iroh-transport:pg18')
 provenance={'source_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip(),'source_status':subprocess.check_output(['git','status','--porcelain'],cwd=source,text=True),'binary_sha256':hashlib.file_digest(BIN.open('rb'),'sha256').hexdigest(),'image':image,'image_id':run('image','inspect',image,'--format','{{.Id}}').stdout.decode().strip(),'mode':MODE,'started_unix':time.time()}
 (OUT/'provenance.json').write_text(json.dumps(provenance,indent=2))
 hosts=[]
 for line in Path('/etc/hosts').read_text().splitlines():
  a=line.split()
  if len(a)>1 and a[1]=='relay.example.test':hosts=['--add-host','relay.example.test:'+a[0]]
 run('run','-d','--name',NAME,'--network=slirp4netns',*hosts,'-v',str(BIN)+':/usr/local/bin/pg-iroh:ro','-v','/etc/ssl/certs/ca-certificates.crt:/tmp/host-roots.pem:ro','--entrypoint','sleep',os.environ.get('PG_IROH_TRANSPORT_IMAGE','localhost/pg-iroh-transport:pg18'),'infinity')
 sh('''mkdir -p /tmp/db /tmp/tls /tmp/pub /tmp/state; chmod 700 /tmp/state
chown postgres:postgres /tmp/db
gosu postgres initdb -D /tmp/db --auth-local=trust --auth-host=scram-sha-256 >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=discovery-fixture-root -keyout /tmp/tls/ca-key -out /tmp/tls/ca
openssl req -newkey rsa:2048 -nodes -subj /CN=db.example -keyout /tmp/tls/key -out /tmp/tls/csr
printf 'subjectAltName=DNS:db.example,DNS:localhost\\nbasicConstraints=CA:FALSE\\nextendedKeyUsage=serverAuth\\n' > /tmp/tls/ext
openssl x509 -req -in /tmp/tls/csr -CA /tmp/tls/ca -CAkey /tmp/tls/ca-key -CAcreateserial -days 1 -extfile /tmp/tls/ext -out /tmp/tls/cert
cat /tmp/host-roots.pem /tmp/tls/ca > /tmp/tls/roots
chown postgres:postgres /tmp/tls/key; chmod 600 /tmp/tls/key
printf 'local all all trust\\nhostssl all all 127.0.0.2/32 scram-sha-256\\nhost all all 127.0.0.0/8 reject\\n' > /tmp/db/pg_hba.conf
gosu postgres pg_ctl -D /tmp/db -l /tmp/db/log -o '-c listen_addresses=127.0.0.1 -c client_connection_check_interval=100ms -c ssl=on -c ssl_cert_file=/tmp/tls/cert -c ssl_key_file=/tmp/tls/key' start
psql -U postgres -c "ALTER USER postgres PASSWORD 'discovery-fixture'"
''')
 ids={k:exe('pg-iroh','keygen','/tmp/'+k).stdout.decode().strip() for k in ('a','b','client','signer')}
 for e,port in [('a',7432),('b',7433)]:
  start(e,'sh','-ec',f'echo $$ > /tmp/{e}.pid; exec env SSL_CERT_FILE=/tmp/tls/roots pg-iroh serve /tmp/{e} 127.0.0.1:{port} {ids["client"]} 127.0.0.1:5432 127.0.0.2 --relay-urls {MODE}')
  wait(e,'server_ready')
 hints={e:('127.0.0.1:'+str(port) if MODE=='direct' else (OUT/(e+'.log')).read_text().split('server_ready')[1].split('relay=')[1].split()[0]) for e,port in [('a',7432),('b',7433)]}
 start('https','sh','-ec','echo $$ > /tmp/https.pid; cd /tmp/pub; exec openssl s_server -quiet -accept 8443 -cert /tmp/tls/cert -key /tmp/tls/key -WWW')
 time.sleep(1)
 bootstrap=f'pg-iroh-bootstrap-v1\ndb.example\n{ids["signer"]}\n1\ndb.example\nhttps://localhost:8443/manifest\n'
 (OUT/'bootstrap').write_text(bootstrap);run('cp',str(OUT/'bootstrap'),NAME+':/tmp/bootstrap')
 exe('pg-iroh','discovery-init','/tmp/bootstrap','/tmp/state/state')
 retire=int(time.time())+85
 publish(1,['a'])
 sh("openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=untrusted-root -keyout /tmp/tls/untrusted-root-key -out /tmp/tls/untrusted-root; openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout /tmp/tls/untrusted-key -out /tmp/tls/untrusted-csr; openssl x509 -req -in /tmp/tls/untrusted-csr -CA /tmp/tls/untrusted-root -CAkey /tmp/tls/untrusted-root-key -CAcreateserial -days 1 -extfile /tmp/tls/ext -out /tmp/tls/untrusted-cert")
 start('untrusted-https','sh','-ec','cd /tmp/pub; exec openssl s_server -quiet -accept 8444 -cert /tmp/tls/untrusted-cert -key /tmp/tls/untrusted-key -WWW')
 time.sleep(1)
 for label,url in [('untrusted-ca','https://localhost:8444/manifest'),('https-hostname','https://127.0.0.1:8443/manifest')]:
  bad=bootstrap.replace('https://localhost:8443/manifest',url)
  (OUT/label).write_text(bad); run('cp',str(OUT/label),NAME+':/tmp/'+label)
  exe('pg-iroh','discovery-init','/tmp/'+label,'/tmp/state/'+label)
  negative=start(label,'env','NO_PROXY=localhost,127.0.0.1','SSL_CERT_FILE=/tmp/tls/roots','pg-iroh','forward-service','/tmp/client','127.0.0.1:6434','/tmp/'+label,'/tmp/state/'+label,'--relay-urls',MODE)
  wait(label,'client_ready'); result=sql(port=6434); assert result.returncode!=0
  (OUT/(label+'.stderr')).write_bytes(result.stderr)
  log=(OUT/(label+'.log')).read_text(); assert 'discovery_fetch_failed' in log and ('certificate' in log.lower() or 'cert' in log.lower()),log
  if label=='untrusted-ca':assert 'unknownissuer' in log.lower() or 'unknown issuer' in log.lower(),log
  sh('kill -TERM "$(cat /tmp/'+label+'.pid)"');negative.wait(timeout=15)
 service_client=start('client','env','NO_PROXY=localhost,127.0.0.1','SSL_CERT_FILE=/tmp/tls/roots','pg-iroh','forward-service','/tmp/client','127.0.0.1:6432','/tmp/bootstrap','/tmp/state/state','--relay-urls',MODE)
 wait('client','client_ready')
 attribution={'initial_a':attributed_sql('a','a-sql')}
 retained=start('retained','env','PGPASSWORD=discovery-fixture','psql','-XAt', 'host=db.example hostaddr=127.0.0.1 port=6432 user=postgres sslmode=verify-full sslrootcert=/tmp/tls/ca channel_binding=require connect_timeout=8 application_name=discovery_retained','-c','select pg_sleep(120)')
 retained_query="select pid,client_port from pg_stat_activity where application_name='discovery_retained' and state='active' and wait_event='PgSleep'"
 deadline=time.monotonic()+20
 retained_row=''
 while time.monotonic()<deadline:
  retained_row=observer(retained_query)
  if retained_row:break
  assert retained.poll() is None,'retained SQL exited before established session'
  time.sleep(.1)
 assert retained_row and time.monotonic()<deadline,'no established retained SQL session'
 retained_pid,retained_port=map(int,retained_row.split('|'))
 assert f'local=127.0.0.2:{retained_port} remote=127.0.0.1:5432' in (OUT/'a.log').read_text()
 attribution['retained_a']={'backend_pid':retained_pid,'client_port':retained_port,**path_for('a',retained_port)}
 publish(2,['b','a']);time.sleep(31)
 attribution['overlap_b']=attributed_sql('b','b-overlap-sql')
 assert observer(retained_query)==retained_row,'established A backend did not survive overlap'
 assert retained.poll() is None,'A session did not survive overlap'
 assert f'connected peer={ids["b"]}' in (OUT/'client.log').read_text()
 wrong=sql(host='wrong.example');assert wrong.returncode!=0 and b'does not match host name' in wrong.stderr
 (OUT/'wrong-host.stderr').write_bytes(wrong.stderr)
 # Actual retirement: this fixture owns both helper processes, no restart service.
 time.sleep(max(0,retire-time.time()))
 sh('kill -TERM "$(cat /tmp/a.pid)"');children[0].wait(timeout=15)
 retained.wait(timeout=20); assert retained.returncode!=0
 deadline=time.monotonic()+5
 while True:
  remaining=observer(f'select count(*) from pg_stat_activity where pid={retained_pid}')
  assert time.monotonic()<deadline,'retired A backend exceeded five-second observation bound'
  if remaining=='0':break
  time.sleep(.1)
 sh('rm /tmp/a')
 restart=exe('pg-iroh','serve','/tmp/a','127.0.0.1:7432',ids['client'],'127.0.0.1:5432','127.0.0.2','--relay-urls',MODE,check=False)
 assert restart.returncode!=0 and b'cannot open input file' in restart.stderr
 (OUT/'old-helper-restart.stderr').write_bytes(restart.stderr)
 expiry=publish(3,['b']);time.sleep(31);attribution['b_only']=attributed_sql('b','b-only-sql')
 sh('kill -TERM "$(cat /tmp/https.pid)"');time.sleep(31)
 cached=sql();(OUT/'cached-sql.log').write_bytes(cached.stdout);assert cached.returncode==0,'verified cache must survive fetch outage before expiry'
 assert 'discovery_fetch_failed' in (OUT/'client.log').read_text()
 time.sleep(max(0,expiry+1-time.time()))
 expired=sql();assert expired.returncode!=0,'expired cache must fail closed'
 (OUT/'expired.stderr').write_bytes(expired.stderr)
 # No concurrent owners of the client's endpoint key during fresh raw-pin tests.
 sh('kill -TERM "$(cat /tmp/client.pid)"');service_client.wait(timeout=15)
 for path,hint in [('direct','127.0.0.1:7432')]+([('default',hints['a'])] if MODE=='default' else []):
  options=['--relay-urls',path]+(['--remote-relay',hint] if path=='default' else [])
  old_client=start('old-'+path,'env','SSL_CERT_FILE=/tmp/tls/roots','pg-iroh','forward','/tmp/client','127.0.0.1:6433',ids['a'],'127.0.0.1:7432',*options)
  wait('old-'+path,'client_ready');r=sql(port=6433);assert r.returncode!=0
  (OUT/('old-'+path+'.stderr')).write_bytes(r.stderr)
  sh('kill -TERM "$(cat /tmp/old-'+path+'.pid)"');old_client.wait(timeout=15)
 (OUT/'result.json').write_text(json.dumps({'session_attribution':attribution,'channel_binding_required':True,'client_connection_check_interval':'100ms','mode':MODE,'ids':ids,'hints':hints,'rotation':True,'retained_a_terminated':True,'a_exit_status':children[0].returncode,'retained_exit_status':retained.returncode,'old_pin_refused':True,'fixture_restart_refused_after_key_removal':True,'wrong_hostname_refused':True,'bootstrap_unchanged':True,'verified_cache_outage':True,'expired_cache_refused':True,'https_untrusted_ca_refused':True,'https_hostname_refused':True},indent=2))
 print(OUT)
finally:
 run('rm','-f',NAME,check=False)
 for c in children:
  try:c.wait(timeout=5)
  except subprocess.TimeoutExpired:c.terminate()
