#!/usr/bin/env python3
"""Small, bounded RESP2 decoy. It never persists data or performs external actions."""
import collections, datetime, json, os, socketserver, threading, time

DECOY = os.getenv('FALSEDOOR_DECOY_ID', 'redis-decoy')
SEED = os.getenv('FALSEDOOR_REDIS_SEED', 'finance')
REQUIRE = os.getenv('FALSEDOOR_REDIS_REQUIRE_PASSWORD') == '1'
PORT = int(os.getenv('FALSEDOOR_REDIS_PORT', '6379'))
LOG = os.path.join(os.getenv('FALSEDOOR_LOG_DIR', '/var/log/falsedoor'), 'redis.jsonl')
# Disk use is bounded by rotation (one live file and one old one), never by going silent.
MAX_BYTES = int(os.getenv('FALSEDOOR_REDIS_LOG_MAX_BYTES', str(5 * 1024 * 1024)))
PER_SOURCE = 120        # lines per source per minute
PER_SECOND, BURST = 100, 300  # lines from all sources together
MAX_SOURCES = 5000
KEYS = ([('finance:users', '2'), ('finance:payments:recent', '3'), ('finance:session:fake-01', 'active')]
        if SEED == 'finance' else [('shop:users', '2'), ('shop:orders:recent', '3'), ('shop:session:fake-01', 'active')])
WRITES = ('SET','DEL','INCR','LPUSH','FLUSHALL','FLUSHDB','CONFIG','EVAL','SAVE','BGSAVE','REPLICAOF','SLAVEOF')
READS = ('KEYS','SCAN','GET','HGET','LRANGE','SMEMBERS','ZRANGE','HGETALL')
KNOWN = frozenset(('AUTH','PING','INFO','CLIENT','SELECT','COMMAND') + WRITES + READS)
STARTED = time.time()


class Log:
    """JSONL log with rate limits that recover. Past its share, a source still gets one line per minute for
    each known command, so a PING flood cannot hide the FLUSHALL that follows it."""

    def __init__(self, path, now=time.monotonic):
        self.path, self.now, self.lock = path, now, threading.Lock()
        self.sources = collections.OrderedDict()  # ip -> [minute, lines, commands seen past the limit]
        self.tokens, self.refilled = BURST, now()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, 'a', encoding='utf-8').close()
        self.size = os.path.getsize(path)

    def allowed(self, ip, cmd):
        t = self.now()
        minute = int(t // 60)
        s = self.sources.pop(ip, None)
        if s is None or s[0] != minute: s = [minute, 0, set()]
        self.sources[ip] = s
        if len(self.sources) > MAX_SOURCES: self.sources.popitem(last=False)
        over = s[1] >= PER_SOURCE
        if over and (cmd not in KNOWN or cmd in s[2]): return False
        self.tokens = min(BURST, self.tokens + (t - self.refilled) * PER_SECOND)
        self.refilled = t
        if self.tokens < 1: return False
        self.tokens -= 1
        s[1] += 1
        if over: s[2].add(cmd)
        return True

    def write(self, ip, port, cmd, outcome='success'):
        with self.lock:
            if not self.allowed(ip, cmd): return
            row = {'ts': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'src_ip': ip,
                   'src_port': port, 'command': cmd[:64], 'outcome': outcome}
            line = json.dumps(row, separators=(',', ':')) + '\n'
            try:
                if self.size + len(line) > MAX_BYTES:
                    os.replace(self.path, self.path + '.1')
                    self.size = 0
                with open(self.path, 'a', encoding='utf-8') as f: f.write(line)
                self.size += len(line)
            except OSError:
                pass  # a full or read-only volume must not take the decoy down


def bulk(text):
    data = text.encode()
    return b'$%d\r\n%s\r\n' % (len(data), data)


def info():
    up = int(time.time() - STARTED)
    return bulk('\r\n'.join((
        '# Server', 'redis_version:7.2.0', 'redis_mode:standalone', 'os:Linux 6.1.0-18-amd64 x86_64',
        'arch_bits:64', 'tcp_port:6379', f'uptime_in_seconds:{up}', f'uptime_in_days:{up // 86400}', '',
        '# Clients', 'connected_clients:3', '',
        '# Memory', 'used_memory:1187624', 'used_memory_human:1.13M', '',
        '# Replication', 'role:master', 'connected_slaves:0', '',
        '# Keyspace', f'db0:keys={len(KEYS)},expires=0,avg_ttl=0', '')))


def read_resp(r):
    line = r.readline(8193)
    if not line or len(line) > 8192: return None
    if line.startswith(b'*'):
        n = int(line[1:].strip());
        if n < 1 or n > 64: return None
        out=[]
        for _ in range(n):
            h=r.readline(8193)
            if not h.startswith(b'$'): return None
            size=int(h[1:].strip())
            if size < 0 or size > 4096: return None
            v=r.read(size); r.read(2); out.append(v.decode('utf-8','replace'))
        return out
    if line.startswith(b'+') or line.startswith(b'$'):
        return [line[1:].strip().decode('utf-8','replace')]
    # Inline commands ("INFO" typed over a raw connection): what netcat and many scanners send.
    return line.decode('utf-8','replace').split()[:64]

class Handler(socketserver.StreamRequestHandler):
    timeout = 15
    def handle(self):
        authed = not REQUIRE
        for _ in range(256):
            try: args=read_resp(self.rfile)
            except Exception: return
            if not args: return
            cmd=args[0].upper()
            if cmd == 'AUTH':
                authed = len(args) >= 2 and args[-1] in ('readonly','redis_fake_only')
                LOGGER.write(self.client_address[0], self.client_address[1], 'AUTH', 'success' if authed else 'failure')
                self.wfile.write(b'+OK\r\n' if authed else b'-ERR invalid password\r\n'); continue
            if not authed:
                LOGGER.write(self.client_address[0], self.client_address[1], cmd, 'failure'); self.wfile.write(b'-NOAUTH Authentication required.\r\n'); continue
            LOGGER.write(self.client_address[0], self.client_address[1], cmd)
            if cmd in ('POST','HOST:'): return  # an HTTP request: real Redis hangs up here too
            if cmd == 'PING': self.wfile.write(b'+PONG\r\n')
            elif cmd == 'INFO': self.wfile.write(info())
            elif cmd in ('CLIENT','SELECT','COMMAND'): self.wfile.write(b'+OK\r\n')
            elif cmd == 'KEYS':
                values=[k for k,_ in KEYS if len(args)<2 or args[1] == '*' or args[1].strip('*') in k]
                self.wfile.write(f'*{len(values)}\r\n'.encode()+b''.join(f'${len(v)}\r\n{v}\r\n'.encode() for v in values))
            elif cmd == 'SCAN':
                values=[k for k,_ in KEYS]
                self.wfile.write(b'*2\r\n$1\r\n0\r\n'+f'*{len(values)}\r\n'.encode()+b''.join(f'${len(v)}\r\n{v}\r\n'.encode() for v in values))
            elif cmd == 'GET':
                value=dict(KEYS).get(args[1] if len(args)>1 else '')
                self.wfile.write(b'$-1\r\n' if value is None else f'${len(value)}\r\n{value}\r\n'.encode())
            elif cmd in ('HGET','LRANGE','SMEMBERS','ZRANGE','HGETALL'):
                self.wfile.write(b'*0\r\n')
            elif cmd in WRITES:
                self.wfile.write(b'+OK\r\n')
            else: self.wfile.write(b'-ERR unknown command\r\n')

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    request_queue_size=64
    clients=threading.BoundedSemaphore(64)

    def process_request(self, request, client_address):
        if not self.clients.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.clients.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.clients.release()

if __name__ == '__main__':
    LOGGER = Log(LOG)
    with Server(('0.0.0.0', PORT), Handler) as s: s.serve_forever()
