#!/usr/bin/env python3
"""Test-only, single-event-loop opaque TCP/CONNECT gate. No TLS termination."""
import argparse
import json
import selectors
import socket
import time

LIMIT = 65536
CHUNK = 16384


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--port', type=int, required=True)
    p.add_argument('--upstream-host', default='127.0.0.1')
    p.add_argument('--upstream-port', type=int, required=True)
    p.add_argument('--control', required=True)
    args = p.parse_args()
    sel = selectors.DefaultSelector()
    pairs = []
    held = False
    outage = False
    blackholed = False
    serial = 0

    def emit(event, **fields):
        record = dict(event=event, ns=time.monotonic_ns(), **fields)
        print(json.dumps(record), flush=True)
        return record

    def snapshot():
        return [dict(id=x['id'], received=x['received'], delivered=x['delivered'],
                     queued=[len(b) for b in x['buffers']], closed=x['closed']) for x in pairs]

    def close(x, reason):
        if x['closed']:
            return
        x['closed'] = True
        for s in x['sockets']:
            try:
                sel.unregister(s)
            except KeyError:
                pass
            s.close()
        emit('closed', id=x['id'], reason=reason, snapshot=snapshot())

    listen = socket.socket()
    listen.bind(('127.0.0.1', args.port))
    listen.listen(8)
    listen.setblocking(False)
    control = socket.socket(socket.AF_UNIX)
    control.bind(args.control)
    control.listen(4)
    sel.register(listen, selectors.EVENT_READ, 'listen')
    sel.register(control, selectors.EVENT_READ, 'control')
    emit('ready', limit=LIMIT, chunk=CHUNK)
    while True:
        events = sel.select(.1)
        # Control always precedes payload events from the same select cycle.
        events.sort(key=lambda item: item[0].data != 'control')
        for key, mask in events:
            if key.data == 'control':
                c, _ = control.accept()
                c.settimeout(2)
                command = c.recv(100).decode().strip()
                if command == 'blackhole':
                    blackholed = True
                elif command == 'hold':
                    held = True
                elif command in ('sever', 'outage'):
                    if command == 'outage':
                        outage = True
                    for x in pairs:
                        close(x, command)
                elif command == 'restore':
                    outage = held = blackholed = False
                elif command != 'status':
                    raise ValueError(command)
                # Same thread performs sends and acknowledges the barrier. Once
                # held, no later backend->client send occurs until restore.
                reply = emit(command, held=held, outage=outage, blackholed=blackholed, snapshot=snapshot())
                c.sendall(json.dumps(reply).encode() + b'\n')
                c.close()
            elif key.data == 'listen':
                c, _ = listen.accept()
                if outage or len(pairs) >= 64:
                    c.sendall(b'HTTP/1.1 503 Test outage\r\nContent-Length: 0\r\n\r\n')
                    c.close()
                    emit('rejected_during_outage')
                    continue
                # Dial only the explicitly configured disposable/local upstream.
                b = socket.create_connection((args.upstream_host, args.upstream_port), timeout=5)
                for s in (c, b):
                    s.setblocking(False)
                serial += 1
                x = dict(id=serial, sockets=[c,b], buffers=[bytearray(),bytearray()],
                         received=[0,0], delivered=[0,0], eof=[False,False], shutdown=[False,False], closed=False)
                pairs.append(x)
                emit('accepted', id=serial)
                for side, s in enumerate(x['sockets']):
                    sel.register(s, selectors.EVENT_READ, (x, side))
            else:
                x, side = key.data
                if x['closed']:
                    continue
                # buffers[i] holds bytes received from side i, destined to 1-i.
                if mask & selectors.EVENT_READ and not x['eof'][side] and len(x['buffers'][side]) < LIMIT:
                    try:
                        data = key.fileobj.recv(min(CHUNK, LIMIT-len(x['buffers'][side])))
                        if not data:
                            x['eof'][side] = True
                            emit('half_close', id=x['id'], side=side)
                        if x['received'][side] == 0 and (data.startswith(b'CONNECT ') or data.startswith(b'HTTP/')):
                            emit('proxy_header', id=x['id'], side=side, first_line=data.split(b'\r\n',1)[0].decode('ascii', 'replace'))
                        x['received'][side] += len(data)
                        x['buffers'][side].extend(data)
                    except BlockingIOError:
                        pass
                    except ConnectionResetError:
                        close(x, 'read_reset')
                        continue
                source = 1-side
                if mask & selectors.EVENT_WRITE and x['buffers'][source] and not blackholed and not (held and side == 0):
                    try:
                        n = key.fileobj.send(x['buffers'][source])
                        del x['buffers'][source][:n]
                        x['delivered'][source] += n
                    except BlockingIOError:
                        pass
                    except (BrokenPipeError, ConnectionResetError):
                        close(x, 'write_reset')
        for x in pairs:
            if x['closed']:
                continue
            for source in (0,1):
                if not blackholed and x['eof'][source] and not x['buffers'][source] and not x['shutdown'][source]:
                    try:
                        x['sockets'][1-source].shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    x['shutdown'][source] = True
            if all(x['eof']) and not any(x['buffers']):
                close(x, 'eof_both_drained')
                continue
            for side, s in enumerate(x['sockets']):
                flags = selectors.EVENT_READ if not x['eof'][side] and len(x['buffers'][side]) < LIMIT else 0
                if x['buffers'][1-side] and not blackholed and not (held and side == 0):
                    flags |= selectors.EVENT_WRITE
                try:
                    sel.unregister(s)
                except KeyError:
                    pass
                if flags:
                    sel.register(s, flags, (x,side))


if __name__ == '__main__':
    main()
