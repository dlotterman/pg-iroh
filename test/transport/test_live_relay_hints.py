#!/usr/bin/env python3
"""Bounded operator-authorized signed relay-hint recovery; no endpoint restart.
Run under flock /tmp/pg-iroh-heavy-build.lock. Observation is unsigned: only
this fixture's explicit operator step signs it with a separate offline key.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import signal
import time
from urllib.parse import urlsplit

from test_relay_failover import FailoverLab
from test_protocol import BIN, PODMAN
from test_faults import Client

HOME_BOUND = 60
OPERATOR_BOUND = 60


class LiveLab(FailoverLab):
    def __init__(self, args):
        super().__init__(args)
        if args.default_relay:
            self.relay = 'default'
        self.evidence['relay_selector'] = self.relay
        self.evidence['fixture_sha256'] = {name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in ('test_live_relay_hints.py','test_relay_failover.py','relay_route_gate.py','test_faults.py','test_protocol.py')}

    def publish(self, generation, home):
        assert home in self.relays
        now = int(time.time())
        payload = f'pg-iroh-service-v1\nrelay-fixture\n{self.signer}\n{generation}\n{now}\n{now}\n{now+180}\n1\n{self.keys["server"]}\n{now}\n{now+180}\n{home}\n'
        self.inside('sh', '-ec', 'cat > /tmp/payload', input=payload.encode())
        signed = self.inside(BIN, 'manifest-sign', '/tmp/signer.key', '/tmp/payload').stdout
        (self.logs/f'manifest-{generation}').write_bytes(signed)
        self.inside('sh', '-ec', 'cat > /tmp/pub/manifest.next; mv /tmp/pub/manifest.next /tmp/pub/manifest', input=signed)
        self.evidence.setdefault('operator_publications', []).append(dict(generation=generation, home=home, ns=time.monotonic_ns()))

    def pids(self):
        return {label:self.inside('cat', '/tmp/'+label+'.pid').stdout.decode().strip() for label in ('server','client','route','https')}

    def attributed(self, label):
        r = self.inside(*self.psql('-c', 'select inet_client_addr(),ssl,pg_backend_pid(),inet_client_port() from pg_stat_ssl where pid=pg_backend_pid()'), check=False, timeout=8)
        record = dict(exit=r.returncode, stdout=r.stdout.decode(), stderr=r.stderr.decode(), ns=time.monotonic_ns())
        self.evidence.setdefault('sql_probes', []).append(dict(label=label, **record))
        if r.returncode == 0:
            fields = r.stdout.decode().strip().split('|')
            assert fields[:2] == ['127.0.0.2','t'], fields
            assert f'local=127.0.0.2:{fields[3]} remote=127.0.0.1:5432' in (self.logs/'server.log').read_text()
        return r

    def experiment(self):
        self.evidence.update(home_observation_bound_seconds=HOME_BOUND, operator_bound_seconds=OPERATOR_BOUND,
            acceptance='failed', recovery_kind='explicit operator signing; no unattended failover', endpoint_restart=False)
        self.evidence.pop('automatic_bound_seconds', None)
        self.evidence.pop('automatic_fresh_hint_available', None)
        self.evidence.pop('outcome', None)
        self.setup()
        self.signer = self.inside(BIN,'keygen','/tmp/signer.key').stdout.decode().strip()
        assert self.signer != self.keys['server']
        self.inside('sh','-ec','mkdir /tmp/pub /tmp/state; chmod 700 /tmp/state; cat /etc/ssl/certs/ca-certificates.crt /tmp/transport/cert.pem > /tmp/roots')
        self.inside('sh','-ec',"openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout /tmp/https.key -out /tmp/https.csr; printf 'subjectAltName=IP:127.0.0.1\\nbasicConstraints=CA:FALSE\\nextendedKeyUsage=serverAuth\\n' > /tmp/https.ext; openssl x509 -req -in /tmp/https.csr -CA /tmp/transport/cert.pem -CAkey /tmp/transport/key.pem -CAcreateserial -days 1 -extfile /tmp/https.ext -out /tmp/https.cert")
        https, httpslog = self.start('https','sh','-ec','cd /tmp/pub; exec openssl s_server -quiet -accept 8443 -cert /tmp/https.cert -key /tmp/https.key -WWW')
        server, serverlog, home = self.server('server')
        self.evidence['initial_home'] = home
        actual_map=re.findall(r'^configured_relay .* url=(\S+)$',serverlog.read_text(),re.M)
        self.evidence['actual_configured_map']=sorted(actual_map)
        assert set(actual_map)==set(self.relays),(actual_map,self.relays)
        bootstrap = f'pg-iroh-bootstrap-v1\nrelay-fixture\n{self.signer}\n1\n127.0.0.1\nhttps://127.0.0.1:8443/manifest\n'
        self.inside('sh','-ec','cat > /tmp/bootstrap',input=bootstrap.encode())
        self.inside(BIN,'discovery-init','/tmp/bootstrap','/tmp/state/state')
        self.publish(1,home)
        client, clientlog = self.start('client','env','NO_PROXY=127.0.0.1','SSL_CERT_FILE=/tmp/roots', BIN,'forward-service','/tmp/allowed.key','127.0.0.1:6432','/tmp/bootstrap','/tmp/state/state','--relay-urls',self.relay,'--relay-timeout-ms','20000','--keepalive-interval-ms','1000')
        self.wait_for(lambda:'client_ready ' in clientlog.read_text(),client)
        assert self.attributed('baseline').returncode == 0
        assert 'path=relay:'+home in clientlog.read_text()
        assert self.sql("select rolpassword like 'SCRAM-SHA-256$%' from pg_authid where rolname='postgres'") == 't'
        self.evidence['pids_before'] = self.pids()
        tx = Client(self,'active',6432)
        try:
            tx.query("begin; select nextval('failover_attempt'); insert into failover_ops values ('active')")
            assert self.sql(f'select state from pg_stat_activity where pid={tx.pid}') == 'idle in transaction'
            offset = len(serverlog.read_text())
            target=urlsplit(home)
            outage=self.control(f'{target.hostname}:{target.port or 443}')
            self.evidence['outage']=outage
            start=outage['ns']/1e9
            tx.send('select 8675309','AFTER_LOSS') # once; no COMMIT or statement replay
            changed=None
            while time.monotonic()<start+HOME_BOUND:
                events=re.findall(r'^endpoint_home_observed endpoint='+re.escape(self.keys['server'])+r' relay=(\S+) authority=unsigned$',serverlog.read_text()[offset:],re.M)
                changed=next((x for x in events if x != home and x != 'none'),None)
                if changed and time.monotonic() <= start+HOME_BOUND:break
                changed=None
                assert server.poll() is None and client.poll() is None
                time.sleep(.2)
            self.evidence['changed_home']=changed
            self.evidence['home_observation_seconds']=time.monotonic()-start
            self.evidence['native_observed_events']=serverlog.read_text()[offset:]
            self.save() # preserve the bounded native observation before operator action
            if changed:
                assert changed in self.relays
                operator_start=time.monotonic()
                self.publish(2,changed)
                recovered=False
                while time.monotonic()<operator_start+OPERATOR_BOUND:
                    probe=self.attributed('fresh-independent-recovery')
                    if probe.returncode==0 and time.monotonic() <= operator_start+OPERATOR_BOUND:
                        recovered=True;break
                    time.sleep(min(2,max(0,operator_start+OPERATOR_BOUND-time.monotonic())))
                self.evidence['operator_recovery_seconds']=time.monotonic()-operator_start
                self.evidence['fresh_sql_recovered']=recovered
                if recovered:
                    assert 'path=relay:'+changed in clientlog.read_text()
            else:
                self.evidence['failure']='native endpoint did not advertise a changed home within 60 seconds; no guessed alternate or restart'
            self.evidence['transaction']=dict(pid=tx.pid,exit=tx.proc.poll(),output=tx.path.read_text(),backend_remaining=self.sql(f'select count(*) from pg_stat_activity where pid={tx.pid}'),rows=self.sql('select count(*) from failover_ops'),attempts=self.sql('select last_value from failover_attempt'))
            tr=self.evidence['transaction']
            assert 'AFTER_LOSS' not in tr['output'] and tr['backend_remaining']=='0' and tr['rows']=='0' and tr['attempts']=='1',tr
            assert tx.proc.poll() in (1,2),tr
            self.evidence['pids_after']=self.pids()
            assert self.evidence['pids_before']==self.evidence['pids_after']
            assert server.poll() is None and client.poll() is None and https.poll() is None
            logs=self.run(PODMAN,'logs',self.name)
            pgtext=(logs.stdout+logs.stderr).decode()
            counts=dict(insert_statements=sum('statement: insert into failover_ops values' in x for x in pgtext.splitlines()),commit_statements=sum('statement: COMMIT' in x for x in pgtext.splitlines()))
            self.evidence['sql_log_counts']=counts
            assert counts==dict(insert_statements=1,commit_statements=0),counts
            self.evidence['selected_paths']=[x for x in clientlog.read_text().splitlines() if x.startswith('connected ')]
            if changed and self.evidence.get('fresh_sql_recovered'):
                self.evidence['acceptance']='passed'
        finally:
            tx.close()


if __name__=='__main__':
    if not __debug__:raise SystemExit('assertions required')
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,required=True)
    p.add_argument('--binary-source',required=True)
    p.add_argument('--checkout',required=True)
    p.add_argument('--image',required=True)
    p.add_argument('--default-relay',action='store_true',help='Use native public default map; --relays must list its exact actual URLs')
    p.add_argument('--relays',nargs='+',default=[f'https://iroh-relay.{r}.datumconnect.net/' for r in ('us-west-1','us-east-1')])
    args=p.parse_args()
    for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,lambda n,_:signal.default_int_handler(n,None))
    lab=LiveLab(args)
    print(f'Bounds declared before runtime: changed home {HOME_BOUND}s; operator publication to fresh SQL {OPERATOR_BOUND}s. Logs: {lab.logs}',flush=True)
    try:
        lab.experiment()
    except BaseException as error:
        lab.evidence['error']=repr(error)
        raise
    finally:
        try:
            logs=lab.run(PODMAN,'logs',lab.name,check=False)
            (lab.logs/'postgres.log').write_bytes(logs.stdout+logs.stderr)
            text=(logs.stdout+logs.stderr).decode()
            lab.evidence['sql_log_counts']=dict(insert_statements=sum('statement: insert into failover_ops values' in x for x in text.splitlines()),commit_statements=sum('statement: COMMIT' in x for x in text.splitlines()))
            lab.save()
        finally:
            lab.cleanup()
        lab.evidence['cleanup']='owned disposable container removed'
        lab.save()
    raise SystemExit(0 if lab.evidence['acceptance']=='passed' else 1)
