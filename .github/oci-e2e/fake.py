import base64, json, os, socket, ssl, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
P = sys.argv[1] + '/pki'
PUB = '10.99.0.1'
store = {}
SC = sys.argv[2] if len(sys.argv) > 2 else 'reg'
count = {}
def nth(what):
    count[what] = count.get(what, 0) + 1
    return count[what]
if SC == 'evict': store.update({'many/f%03d' % i: b'x' * 100 for i in range(40)})
if SC == 'dirs': store.update({'d%02d/x' % i: b'y' for i in range(30)})
if SC == 'toobig':
    store.update({'many/f%03d' % i: b'x' for i in range(40)})
    store.update({'other/g%02d' % i: b'x' for i in range(12)})
    store.update({'small/s%d' % i: b'x' for i in range(5)})
if SC == 'inuse':
    store.update({'many/f%03d' % i: b'x' for i in range(40)})
    store.update({'cwd/': b'', 'held/': b''})
keys = []
if SC == 'short': store['short'] = b'S' * 65536
if SC in ('stall', 'lower'): store.update({'fine': b'fine', 'blackhole': b'b'})
if SC == 'stale': store['kept/f'] = b'y'
if SC == 'biglist':
    store.update({'big/%04d' % i + '\u00e9' * 500: b'n' for i in range(1000)})
T0 = time.time()
def log(*a): print('%8.3f' % (time.time() - T0), *a, flush=True)

def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('169.254.169.254', 53))
    while True:
        d, a = s.recvfrom(512)
        i = 12
        while d[i]: i += d[i] + 1
        q = d[12:i+5]; qtype = int.from_bytes(d[i+1:i+3], 'big')
        ans = b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04' + socket.inet_aton(PUB) if qtype == 1 else b''
        s.sendto(d[:2] + b'\x81\x80\x00\x01' + (b'\x00\x01' if ans else b'\x00\x00') + b'\x00\x00\x00\x00' + q + ans, a)

def dhcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, 25, b'tap0')   # SO_BINDTODEVICE
    s.bind(('0.0.0.0', 67))
    me = socket.inet_aton('169.254.169.254')
    while True:
        d = s.recv(1500)
        t = d[d.index(b'\x63\x82\x53\x63') + 4:]
        kind = 0
        while t and t[0] != 255:
            if t[0] == 53: kind = t[2]
            t = t[2 + t[1]:] if t[0] else t[1:]
        r = (b'\x02' + d[1:12] + bytes(4) + socket.inet_aton('169.254.100.15') + me + bytes(4) +
             d[28:44] + bytes(192) + b'\x63\x82\x53\x63' + bytes([53, 1, 2 if kind == 1 else 5]))
        for o, v in ((54, me), (51, (3600).to_bytes(4, 'big')),
                     (1, socket.inet_aton('255.255.0.0')), (3, me), (6, me)):
            r += bytes([o, len(v)]) + v
        s.sendto(r + b'\xff', ('255.255.255.255', 68))

class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def reply(self, code, body=b'', hdrs=(), head=False, clen=None):
        self.send_response(code)
        for k, v in hdrs: self.send_header(k, v)
        name = 'content-length' if SC == 'lower' and self.server.server_port == 443 else 'Content-Length'
        self.send_header(name, str(len(body) if clen is None else clen))
        self.send_header('Connection', 'close')
        self.end_headers()
        if not head: self.wfile.write(body)
        self.close_connection = True
    def body(self):
        return self.rfile.read(int(self.headers.get('Content-Length', 0)))
    def do_GET(self): self.handle_any('GET')
    def do_PUT(self): self.handle_any('PUT')
    def do_POST(self): self.handle_any('POST')
    def do_HEAD(self): self.handle_any('HEAD')
    def do_DELETE(self): self.handle_any('DELETE')
    def handle_any(self, m):
        body = self.body() if m in ('PUT', 'POST') else b''
        u = urllib.parse.urlsplit(self.path); path = u.path
        noisy = 'metrics' in path or 'actions/push' in path or 'logs' in path
        if not noisy: log(m, self.path[:120], len(body))
        if path == '/opc/v2/instance/':
            md = {'region': 'eu-milan-1', 'canonicalRegionName': 'eu-milan-1',
                'compartmentId': 'fakecompartment', 'id': 'fakeinstance', 'availabilityDomain': 'AD-1',
                'hostname': 'fake'}
            # The oci and ocifs klibs each fetch the metadata.
            if SC == 'meta' and nth('md') <= 2: del md['canonicalRegionName']
            return self.reply(200, json.dumps(md).encode())
        if path.startswith('/opc/v2/identity/'):
            f = {'cert.pem': 'cert.pem', 'key.pem': 'key.pem', 'intermediate.pem': 'inter.pem'}[path.rsplit('/', 1)[1]]
            return self.reply(200, open(P + '/' + f, 'rb').read())
        if path == '/v1/x509':
            auths = nth('auth')
            # Each of the two klibs gets its own token; their first refresh is not answered.
            if SC == 'authstall' and auths in (3, 4):
                log('x509 request', auths, 'never answered'); time.sleep(100000)
            if SC == 'rekey':
                keys.append(json.loads(body)['publicKey'])
                log('AUTH_KEYS', len(keys), len(set(keys)))
                if auths == 3: return self.reply(500, b'{}')
            b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()
            tok = b({'alg': 'RS256'}) + '.' + b({'exp': int(time.time()) + (70 if SC == 'rekey' or SC == 'authstall' and auths <= 2 else 3600)}) + '.c2ln'
            return self.reply(200, json.dumps({'token': tok}).encode())
        if path == '/n' or path == '/n/': return self.reply(200, b'"fakens"')
        if 'metrics' in path:
            for d in sorted(set(s.get('dimensions', {}).get('device', '') for s in json.loads(body)['metricData'])):
                if d: log('METRIC_DEVICE', d)
        if 'actions/push' in path:
            if SC == 'logs' and nth('push') <= 2: return self.reply(404, b'{"code":"NotAuthorizedOrNotFound"}')
            if b'EARLYMARKER' in body: log('MARKER_ACCEPTED')
        if noisy: return self.reply(200, b'{"failedMetricsCount":0}')
        parts = path.split('/', 6)
        if len(parts) >= 6 and parts[5] == 'o':
            if len(parts) == 6 or not parts[6]:
                q = urllib.parse.parse_qs(u.query)
                if SC == 'stale' and 'faillist' in store: return self.reply(500, b'{}')
                pre = q.get('prefix', [''])[0]
                objs, pres = [], set()
                for k, v in sorted(store.items()):
                    if not k.startswith(pre): continue
                    rest = k[len(pre):]
                    if '/' in rest: pres.add(pre + rest.split('/')[0] + '/')
                    else: objs.append({'name': k, 'size': len(v), 'timeModified': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})
                start = q.get('start', [''])[0]
                limit = int(q.get('limit', ['1000'])[0])
                names = sorted([o['name'] for o in objs] + list(pres))
                names = [n for n in names if n >= start]
                page = set(names[:limit])
                res = {'objects': [o for o in objs if o['name'] in page], 'prefixes': sorted(pres & page)}
                if len(names) > limit: res['nextStartWith'] = names[limit]
                return self.reply(200, json.dumps(res, ensure_ascii=SC == 'biglist').encode())
            key = urllib.parse.unquote(parts[6])
            # As OCI, which sends only Content-Length and Content-Type capitalized.
            lm = [('last-modified', self.date_time_string()), ('etag', 'fake')]
            if m == 'PUT' and len(body) > 2097152 and os.path.exists(sys.argv[1] + '/reject'): return self.reply(403, b'{}')
            if SC == 'stall' and key == 'blackhole' and m == 'HEAD': time.sleep(100000)
            if m == 'PUT' and body and (key == 'old' and SC in ('rename', 'unlink', 'trunc')):
                time.sleep(12)
            if m == 'PUT' and body and SC == 'stack':
                time.sleep(2)
            if m == 'DELETE' and key == 'keep':
                return self.reply(403, b'{}')
            if m == 'PUT' and SC == 'flaky' and body:
                n = nth('flaky')
                if n <= 2: return self.reply(503 if n == 1 else 429, b'{}')
            if m == 'PUT':
                if self.headers.get('if-none-match') == '*' and key in store:
                    return self.reply(412, b'{"code":"IfNoneMatchFailed"}')
                store[key] = body
                return self.reply(200)
            if key not in store: return self.reply(404, b'{"code":"ObjectNotFound"}', head=m == 'HEAD')
            v = store[key]
            if m == 'HEAD': return self.reply(200, hdrs=lm, head=True, clen=len(v))
            if m == 'DELETE': del store[key]; return self.reply(204)
            r = self.headers.get('Range')
            if r:
                a, z = r[6:].split('-')
                if int(a) >= len(v): return self.reply(416, b'{"code":"InvalidRange"}')
                if SC == 'short' and key == 'short': return self.reply(206, v[:100], lm)
                return self.reply(206, v[int(a):int(z)+1], lm)
            return self.reply(200, v, lm)
        if path.endswith('/actions/renameObject'):
            j = json.loads(body); store[j['newName']] = store.pop(j['sourceName']); return self.reply(200)
        return self.reply(404, b'{}')

threading.Thread(target=dns, daemon=True).start()
threading.Thread(target=dhcp, daemon=True).start()
a = ThreadingHTTPServer(('169.254.169.254', 80), H)
threading.Thread(target=a.serve_forever, daemon=True).start()
b = ThreadingHTTPServer((PUB, 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(P + '/scert.pem', P + '/skey.pem')
b.socket = c.wrap_socket(b.socket, server_side=True, do_handshake_on_connect=False)
log('ready')
b.serve_forever()
