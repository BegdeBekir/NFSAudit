"""Lab / test stub: a user-space NFS server — portmapper v2, MOUNT v3 and the NFS v3 calls an audit uses (NULL, GETATTR,
ACCESS, READDIRPLUS) over TCP, serving an in-memory tree. Exports can be world-readable or restricted, root-squashed or
not, 'secure' (privileged source port required) or not. Nothing can be written.

Run as a lab stub:  python3 fake_nfs.py            (portmapper on 111, mountd + nfs on 2049)"""
import socket
import struct
import threading
import time

PORTMAP, NFS, MOUNT = 100000, 100003, 100005


def node(kind, mode, uid=0, gid=0, children=None, size=0):
    return {"type": kind, "mode": mode, "uid": uid, "gid": gid, "children": children or {}, "size": size}


DEFAULT_EXPORTS = {
    "/srv/nfs/public": {"clients": [], "root_squash": True, "secure": False, "tree": node("dir", 0o777, children={
        "scans": node("dir", 0o755, children={"scan_0001.pdf": node("file", 0o644, size=81234)}),
        "backup": node("dir", 0o755, children={"vpn-users.ovpn": node("file", 0o600, size=4400), "db_2024.sql": node("file", 0o644, size=99000)}),
    })},
    "/home": {"clients": ["10.77.0.0/24"], "root_squash": False, "secure": True, "tree": node("dir", 0o755, children={
        "jsmith": node("dir", 0o700, 1000, 1000, {".ssh": node("dir", 0o700, 1000, 1000, {"id_rsa": node("file", 0o600, 1000, 1000, size=2600)}),
                                                  ".bash_history": node("file", 0o600, 1000, 1000, size=5000)}),
    })},
    "/srv/nfs/restricted": {"clients": ["10.99.0.5"], "root_squash": True, "secure": True, "tree": node("dir", 0o755)},
}


def u32(n):
    return struct.pack(">I", n & 0xFFFFFFFF)


def u64(n):
    return struct.pack(">Q", n)


def opaque(b):
    return u32(len(b)) + b + b"\x00" * (-len(b) % 4)


class Reader:
    def __init__(self, d, p=0):
        self.d, self.p = d, p

    def u32(self):
        self.p += 4
        return struct.unpack(">I", self.d[self.p - 4:self.p])[0]

    def opaque(self):
        n = self.u32()
        b = self.d[self.p:self.p + n]
        self.p += n + (-n % 4)
        return b


def allowed(client_ip, clients):
    import ipaddress
    if not clients:
        return True
    for c in clients:
        if c == "*":
            return True
        try:
            if ipaddress.ip_address(client_ip) in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            if c == client_ip:
                return True
    return False


class FakeNFS:
    def __init__(self, exports=None, extra_programs=(), bind="0.0.0.0", pmap_port=111, nfs_port=2049, separate_pmap=True):
        self.exports = exports if exports is not None else DEFAULT_EXPORTS
        self.extra = list(extra_programs)
        self.calls = []
        self.mounted = []
        self.handles = {}
        self.socks = []
        self.nfs_sock = self._listen(bind, nfs_port)
        self.nfs_port = self.nfs_sock.getsockname()[1]
        if separate_pmap:
            self.pmap_sock = self._listen(bind, pmap_port)
            self.pmap_port = self.pmap_sock.getsockname()[1]
        else:
            self.pmap_port = self.nfs_port

    def _listen(self, bind, port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((bind, port))
        s.listen(32)
        self.socks.append(s)
        threading.Thread(target=self._accept, args=(s,), daemon=True).start()
        return s

    def close(self):
        for s in self.socks:
            s.close()

    def _accept(self, s):
        while True:
            try:
                c, addr = s.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(c, addr), daemon=True).start()

    def _recv(self, c, n):
        b = b""
        while len(b) < n:
            x = c.recv(n - len(b))
            if not x:
                raise OSError("closed")
            b += x
        return b

    def _conn(self, c, addr):
        c.settimeout(10)
        try:
            while True:
                hdr = struct.unpack(">I", self._recv(c, 4))[0]
                msg = self._recv(c, hdr & 0x7FFFFFFF)
                r = Reader(msg)
                xid, _mt, _rv, prog, vers, proc = (r.u32() for _ in range(6))
                flavor = r.u32()
                cred = r.opaque()
                r.u32()
                r.opaque()
                uid = gid = None
                if flavor == 1:
                    cr = Reader(cred)
                    cr.u32()
                    cr.opaque()
                    uid, gid = cr.u32(), cr.u32()
                self.calls.append((prog, proc, uid, addr[1]))
                body = self.dispatch(prog, vers, proc, r, uid, addr)
                if body is None:
                    reply = u32(xid) + u32(1) + u32(0) + u32(0) + opaque(b"") + u32(1)  # PROG_UNAVAIL
                else:
                    reply = u32(xid) + u32(1) + u32(0) + u32(0) + opaque(b"") + u32(0) + body
                c.sendall(u32(0x80000000 | len(reply)) + reply)
        except (OSError, struct.error):
            pass
        finally:
            c.close()

    # --- helpers ---
    def _handle(self, export, path):
        h = ("FH:%s:%s" % (export, path)).encode()
        self.handles[h] = (export, path)
        return h

    def _lookup(self, h):
        if h not in self.handles:
            return None, None
        export, path = self.handles[h]
        n = self.exports[export]["tree"]
        for part in [p for p in path.split("/") if p]:
            n = n["children"].get(part)
            if n is None:
                return export, None
        return export, n

    @staticmethod
    def fattr(n, fileid=1):
        t = 2 if n["type"] == "dir" else 1
        return (u32(t) + u32(n["mode"]) + u32(1) + u32(n["uid"]) + u32(n["gid"]) + u64(n["size"]) + u64(n["size"]) + u64(0) + u64(1)
                + u64(fileid) + u32(int(time.time())) + u32(0) + u32(int(time.time())) + u32(0) + u32(int(time.time())) + u32(0))

    def _effective_uid(self, export, uid):
        if uid is None:
            return 65534
        if uid == 0 and self.exports[export]["root_squash"]:
            return 65534
        return uid

    def _perm(self, n, uid):
        if uid == 0:
            return 7
        if uid == n["uid"]:
            return (n["mode"] >> 6) & 7
        return n["mode"] & 7

    # --- programs ---
    def dispatch(self, prog, vers, proc, r, uid, addr):
        if prog == PORTMAP:
            if proc == 0:
                return b""
            if proc == 4:
                maps = [(PORTMAP, 2, 6, self.pmap_port), (MOUNT, 3, 6, self.nfs_port), (MOUNT, 1, 6, self.nfs_port), (NFS, 3, 6, self.nfs_port)]
                maps += [(p, v, 6, self.nfs_port) for p, v in self.extra]
                return b"".join(u32(1) + u32(p) + u32(v) + u32(t) + u32(port) for p, v, t, port in maps) + u32(0)
            if proc == 3:
                prog_q = r.u32()
                return u32(self.nfs_port if prog_q in (MOUNT, NFS) else 0)
            return None
        if prog == MOUNT:
            if proc == 0:
                return b""
            if proc == 5:
                out = b""
                for path, e in self.exports.items():
                    out += u32(1) + opaque(path.encode()) + b"".join(u32(1) + opaque(g.encode()) for g in e["clients"]) + u32(0)
                return out + u32(0)
            if proc in (1, 3):
                path = r.opaque().decode()
                e = self.exports.get(path)
                if proc == 3:
                    if path in self.mounted:
                        self.mounted.remove(path)
                    return b""
                if e is None:
                    return u32(2)
                if not allowed(addr[0], e["clients"]) or (e["secure"] and addr[1] >= 1024):
                    return u32(13)
                self.mounted.append(path)
                return u32(0) + opaque(self._handle(path, "")) + u32(1) + u32(1)
            return None
        if prog == NFS:
            if proc == 0:
                return b""
            if proc in (1, 4, 17):
                fh = r.opaque()
                export, n = self._lookup(fh)
                if n is None:
                    return u32(70)
                euid = self._effective_uid(export, uid)
                if proc == 1:
                    return u32(0) + self.fattr(n)
                if proc == 4:
                    want = r.u32()
                    p = self._perm(n, euid)
                    bits = 0
                    if p & 4:
                        bits |= 1 | (2 if n["type"] == "dir" else 0)
                    if p & 2:
                        bits |= 4 | 8 | (16 if n["type"] == "dir" else 0)
                    if p & 1:
                        bits |= 32 | (2 if n["type"] == "dir" else 0)
                    return u32(0) + u32(1) + self.fattr(n) + u32(bits & want)
                if proc == 17:
                    if not (self._perm(n, euid) & 4):
                        return u32(13) + u32(1) + self.fattr(n)
                    out = u32(0) + u32(1) + self.fattr(n) + b"\x00" * 8
                    _, path = self.handles[fh]
                    for i, (name, child) in enumerate(n["children"].items()):
                        out += u32(1) + u64(100 + i) + opaque(name.encode()) + u64(i + 1) + u32(1) + self.fattr(child, 100 + i)
                        out += u32(1) + opaque(self._handle(export, path + "/" + name))
                    return out + u32(0) + u32(1)
            return None
        return None


if __name__ == "__main__":
    FakeNFS(extra_programs=[(100004, 2), (100002, 2)])
    threading.Event().wait()
