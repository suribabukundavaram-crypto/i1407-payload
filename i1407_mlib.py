import socket, struct, hashlib, os

def _recvn(s, n):
    buf = b''
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d: raise EOFError('closed')
        buf += d
    return buf

def _read_pkt(s):
    h = _recvn(s, 4)
    ln = h[0] | (h[1] << 8) | (h[2] << 16)
    seq = h[3]
    return seq, _recvn(s, ln)

def _lenenc(b, i):
    x = b[i]
    if x < 0xfb: return x, i + 1
    if x == 0xfb: return None, i + 1
    if x == 0xfc: return b[i + 1] | (b[i + 2] << 8), i + 3
    if x == 0xfd: return b[i + 1] | (b[i + 2] << 8) | (b[i + 3] << 16), i + 4
    return struct.unpack('<Q', b[i + 1:i + 9])[0], i + 9

def _der(d, i=0):
    tag = d[i]; i += 1
    l = d[i]; i += 1
    if l & 0x80:
        n = l & 0x7f; l = int.from_bytes(d[i:i + n], 'big'); i += n
    return tag, d[i:i + l], i + l

def _rsa_pub(pem):
    b64 = b''.join([x for x in pem.splitlines() if not x.startswith(b'-----')])
    import base64 as B
    der = B.b64decode(b64)
    t, v, _ = _der(der)
    # SubjectPublicKeyInfo: SEQ { SEQ(algo), BITSTRING }
    t1, v1, j = _der(v)
    t2, v2, _ = _der(v, j)
    if t1 == 0x30 and t2 == 0x03:
        t, v, _ = _der(v2[1:])   # skip unused-bits byte
    else:
        raise ValueError('pem shape')
    t, n_b, j = _der(v)
    t, e_b, _ = _der(v, j)
    return int.from_bytes(n_b, 'big'), int.from_bytes(e_b, 'big')

def _mgf1(seed, length):
    out = b''; c = 0
    while len(out) < length:
        out += hashlib.sha1(seed + struct.pack('>I', c)).digest(); c += 1
    return out[:length]

def _oaep_encrypt(msg, n, e):
    hlen = 20
    k = (n.bit_length() + 7) // 8
    lhash = hashlib.sha1(b'').digest()
    ps = b'\x00' * (k - len(msg) - 2 * hlen - 2)
    db = lhash + ps + b'\x01' + msg
    seed = os.urandom(hlen)
    dbm = bytes(a ^ b for a, b in zip(db, _mgf1(seed, k - hlen - 1)))
    sm = bytes(a ^ b for a, b in zip(seed, _mgf1(dbm, hlen)))
    em = b'\x00' + sm + dbm
    return pow(int.from_bytes(em, 'big'), e, n).to_bytes(k, 'big')

class MySQL:
    def __init__(self, host, port=3306, user='', pwd='', timeout=30):
        self.s = socket.socket(); self.s.settimeout(timeout)
        self.s.connect((host, port))
        self.buf = b''
        self.host = host; self.port = port

    def _parse_handshake(self):
        seq, p = _read_pkt(self.s)
        i = 1
        j = p.index(b'\x00', i); ver = p[i:j].decode('latin1'); i = j + 1
        i += 4
        salt = p[i:i + 8]; i += 8
        i += 1
        caps_lo = p[i] | (p[i + 1] << 8); i += 2
        i += 1  # charset
        i += 2  # status
        caps_hi = p[i] | (p[i + 1] << 8); i += 2
        caps = caps_lo | (caps_hi << 16)
        alen = p[i]; i += 1
        i += 10
        salt = salt + p[i:i + alen - 8 - 1]; i += alen - 8
        plugin = p[i:].split(b'\x00')[0].decode('latin1')
        return ver, caps, salt[:20], plugin

    def login(self, user, pwd):
        ver, caps, salt, plugin = self._parse_handshake()
        self.server_version = ver
        pw = pwd.encode()
        if plugin == 'caching_sha2_password':
            h1 = hashlib.sha256(pw).digest()
            h2 = hashlib.sha256(h1).digest()
            h3 = hashlib.sha256(h2 + salt).digest()
            auth = bytes(a ^ b for a, b in zip(h1, h3))
        else:
            # mysql_native_password
            h1 = hashlib.sha1(pw).digest()
            h2 = hashlib.sha1(h1).digest()
            h3 = hashlib.sha1(salt + h2).digest()
            auth = bytes(a ^ b for a, b in zip(h1, h3))
        flags = 0x00000200 | 0x00008000 | 0x00080000 | 0x00000001 | 0x00000004 | 0x00002000
        pkt = struct.pack('<I', flags) + struct.pack('<I', 0xffffff) + bytes([45]) + b'\x00' * 23
        pkt += user.encode() + b'\x00' + bytes([len(auth)]) + auth + plugin.encode() + b'\x00'
        self.s.sendall(struct.pack('<I', len(pkt))[:3] + b'\x01' + pkt)
        seq, r = _read_pkt(self.s)
        if r[0] == 0x00:
            return ('ok', ver, plugin)
        if r[0] == 0xff:
            code = r[1] | (r[2] << 8); msg = r[3:].decode('utf-8', 'ignore')
            return ('err', code, msg)
        if r[0] == 0x01:
            st = r[1]
            if st == 0x03:
                seq, r = _read_pkt(self.s)
                return ('ok', ver, plugin) if r[0] == 0 else ('odd', repr(r[:100]))
            if st == 0x04:
                self.s.sendall(b'\x02\x00\x00\x00\x02')
                seq, r2 = _read_pkt(self.s)
                pem = r2[1:]
                n, e = _rsa_pub(pem)
                msg = pw + b'\x00'
                x = bytes(c ^ salt[i % len(salt)] for i, c in enumerate(msg))
                enc = _oaep_encrypt(x, n, e)
                self.s.sendall(struct.pack('<I', len(enc))[:3] + b'\x01' + enc)
                seq, r3 = _read_pkt(self.s)
                if r3[0] == 0x00: return ('ok', ver, plugin)
                mm = r3[3:].decode('utf-8','ignore') if r3[0] == 0xff else repr(r3[:120])
                return ('err', r3[1] | (r3[2] << 8) if r3[0] == 0xff else 0, mm)
            return ('authmore', st, repr(r[:100]))
        return ('unknown', repr(r[:100]))

    def _cmd(self, b):
        self.s.sendall(struct.pack('<I', len(b))[:3] + b'\x00' + b)

    def query(self, sql):
        self._cmd(b'\x03' + sql.encode())
        seq, r = _read_pkt(self.s)
        if r[0] == 0xff:
            return {'err': (r[1] | (r[2] << 8), r[3:].decode('utf-8', 'ignore')[:500])}
        if r[0] == 0x00:
            return {'ok': True}
        ncol, i = _lenenc(r, 0)
        cols = []
        for _ in range(ncol):
            seq, c = _read_pkt(self.s)
            k = 0
            nm = ''
            for z in range(5):
                L, k = _lenenc(c, k)
                if z == 4: nm = c[k:k + L].decode('utf-8', 'ignore')
                k += L
            cols.append(nm)
        # column names better: re-read not available; store placeholder
        seq, e = _read_pkt(self.s)
        rows = []
        while True:
            seq, p = _read_pkt(self.s)
            if p[0] == 0xfe and len(p) < 9: break
            vals = []; k = 0
            for _ in range(ncol):
                L, k = _lenenc(p, k)
                if L is None: vals.append(None)
                else: vals.append(p[k:k + L].decode('utf-8', 'ignore')); k += L
            rows.append(vals)
        return {'cols': cols, 'rows': rows}
