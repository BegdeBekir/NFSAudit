"""ONC RPC (RFC 5531) over TCP with XDR helpers, plus the calls an NFS audit needs: portmapper DUMP / GETPORT,
MOUNT v3 EXPORT / MNT / UMNT, NFS v3 GETATTR / ACCESS / READDIRPLUS, all with AUTH_NONE or AUTH_SYS credentials."""
from __future__ import annotations

import random
import socket
import struct
import time
from dataclasses import dataclass
from typing import Optional

PORTMAP, NFS, MOUNT, NLM, STATUS, NIS, YPBIND, RQUOTA, RSTAT, RUSERS, WALL, SPRAY = (100000, 100003, 100005, 100021, 100024, 100004,
                                                                                    100007, 100011, 100001, 100002, 100008, 100012)
PROGRAMS = {100000: "portmapper", 100001: "rstatd", 100002: "rusersd", 100003: "nfs", 100004: "ypserv (NIS)", 100005: "mountd",
            100007: "ypbind (NIS)", 100008: "walld", 100009: "yppasswdd (NIS)", 100011: "rquotad", 100012: "sprayd", 100021: "nlockmgr",
            100024: "status", 100068: "cmsd", 100083: "ttdbserverd", 100099: "autofsd", 100133: "nsm_addrand", 100227: "nfs_acl",
            100229: "metad", 100230: "metamhd", 100232: "sadmind", 100235: "cachefsd", 100249: "snmpXdmid", 150001: "pcnfsd",
            300598: "dmispd", 390113: "nsrexecd", 395179: "nfs (alternate)", 805306368: "dmispd"}
AUTH_NONE, AUTH_SYS = 0, 1
ACCESS_READ, ACCESS_LOOKUP, ACCESS_MODIFY, ACCESS_EXTEND, ACCESS_DELETE, ACCESS_EXECUTE = 1, 2, 4, 8, 16, 32
NFS3_STATUS = {0: "OK", 1: "PERM", 2: "NOENT", 5: "IO", 13: "ACCES", 20: "NOTDIR", 70: "STALE", 10001: "BADHANDLE", 10004: "NOTSUPP"}
MNT3_STATUS = {0: "OK", 1: "PERM", 2: "NOENT", 5: "IO", 13: "ACCES", 20: "NOTDIR", 22: "INVAL", 63: "NAMETOOLONG", 10004: "NOTSUPP",
               10006: "SERVERFAULT"}
FTYPES = {1: "file", 2: "dir", 3: "blk", 4: "chr", 5: "link", 6: "sock", 7: "fifo"}


class RPCError(Exception):
    pass


# --- XDR ----------------------------------------------------------------------------------------------------------------

def u32(n: int) -> bytes:
    return struct.pack(">I", n & 0xFFFFFFFF)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def opaque(b: bytes) -> bytes:
    return u32(len(b)) + b + b"\x00" * (-len(b) % 4)


def xstring(s) -> bytes:
    return opaque(s.encode() if isinstance(s, str) else s)


class Unpacker:
    def __init__(self, data: bytes, pos: int = 0):
        self.data, self.pos = data, pos

    def u32(self) -> int:
        if self.pos + 4 > len(self.data):
            raise RPCError("truncated XDR")
        self.pos += 4
        return struct.unpack(">I", self.data[self.pos - 4:self.pos])[0]

    def u64(self) -> int:
        return (self.u32() << 32) | self.u32()

    def bool(self) -> bool:
        return self.u32() != 0

    def opaque(self) -> bytes:
        n = self.u32()
        if n > len(self.data) - self.pos:
            raise RPCError("truncated opaque")
        b = self.data[self.pos:self.pos + n]
        self.pos += n + (-n % 4)
        return b

    def fixed(self, n: int) -> bytes:
        b = self.data[self.pos:self.pos + n]
        self.pos += n + (-n % 4)
        return b

    def string(self) -> str:
        return self.opaque().decode("utf-8", "replace")


def auth_sys(uid: int = 0, gid: int = 0, gids=(), machine: str = "nfsaudit") -> bytes:
    body = u32(int(time.time())) + xstring(machine) + u32(uid) + u32(gid) + u32(len(gids)) + b"".join(u32(g) for g in gids)
    return u32(AUTH_SYS) + opaque(body)


AUTH_NONE_CRED = u32(AUTH_NONE) + opaque(b"")


# --- transport ----------------------------------------------------------------------------------------------------------

def _privileged_socket(timeout: float) -> socket.socket:
    """A socket bound to a port below 1024 when we may (root / CAP_NET_BIND_SERVICE): Linux exports default to 'secure'."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    for _ in range(12):
        try:
            s.bind(("", random.randint(600, 1023)))
            return s
        except PermissionError:
            break
        except OSError:
            continue
    s.close()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    return s


class Client:
    def __init__(self, host: str, port: int, timeout: float = 5.0, privileged: bool = True):
        if ":" in host:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        else:
            self.sock = _privileged_socket(timeout) if privileged else socket.socket()
            self.sock.settimeout(timeout)
            self.sock.connect((host, port))
        self.local_port = self.sock.getsockname()[1]
        self.xid = random.randint(1, 0x7FFFFFFF)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    def _recv(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            c = self.sock.recv(n - len(buf))
            if not c:
                raise RPCError("connection closed")
            buf += c
        return buf

    def call(self, prog: int, vers: int, proc: int, args: bytes = b"", cred: bytes = AUTH_NONE_CRED) -> Unpacker:
        self.xid = (self.xid + 1) & 0x7FFFFFFF
        msg = u32(self.xid) + u32(0) + u32(2) + u32(prog) + u32(vers) + u32(proc) + cred + AUTH_NONE_CRED + args
        self.sock.sendall(u32(0x80000000 | len(msg)) + msg)
        data = b""
        while True:
            hdr = struct.unpack(">I", self._recv(4))[0]
            data += self._recv(hdr & 0x7FFFFFFF)
            if hdr & 0x80000000:
                break
            if len(data) > 16 * 1024 * 1024:
                raise RPCError("reply too large")
        return parse_reply(data, self.xid)


def parse_reply(data: bytes, xid: int) -> "Unpacker":
    u = Unpacker(data)
    if u.u32() != xid or u.u32() != 1:
        raise RPCError("not a reply to our call")
    if u.u32() != 0:  # MSG_DENIED
        stat = u.u32()
        raise RPCError("call denied (%s)" % ("RPC_MISMATCH" if stat == 0 else "AUTH_ERROR %d" % u.u32()))
    u.u32()
    u.opaque()  # verifier
    accept = u.u32()
    if accept != 0:
        raise RPCError({1: "PROG_UNAVAIL", 2: "PROG_MISMATCH", 3: "PROC_UNAVAIL", 4: "GARBAGE_ARGS", 5: "SYSTEM_ERR"}.get(accept, str(accept)))
    return u


# --- portmapper ---------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Mapping:
    prog: int
    vers: int
    proto: str
    port: int

    @property
    def name(self) -> str:
        return PROGRAMS.get(self.prog, str(self.prog))


def udp_call(host: str, port: int, prog: int, vers: int, proc: int, args: bytes = b"", timeout: float = 5.0,
             cred: bytes = AUTH_NONE_CRED) -> "Unpacker":
    """One RPC call over UDP (no record marking); the reply must fit one datagram."""
    xid = random.randint(1, 0x7FFFFFFF)
    msg = u32(xid) + u32(0) + u32(2) + u32(prog) + u32(vers) + u32(proc) + cred + AUTH_NONE_CRED + args
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        for _ in range(2):
            s.send(msg)
            try:
                data = s.recv(65535)
            except socket.timeout:
                continue
            return parse_reply(data, xid)
    raise RPCError("no UDP reply")


def pmap_dump(host: str, timeout: float = 5.0, port: int = 111) -> list:
    """DUMP over TCP, falling back to UDP when 111/tcp does not connect (filtered, or a UDP-only portmapper)."""
    try:
        with Client(host, port, timeout, privileged=False) as c:
            u = c.call(PORTMAP, 2, 4)
    except (ConnectionRefusedError, socket.timeout, TimeoutError):
        u = udp_call(host, port, PORTMAP, 2, 4, timeout=timeout)
    out = []
    while u.bool():
        prog, vers, prot, p = u.u32(), u.u32(), u.u32(), u.u32()
        out.append(Mapping(prog, vers, {6: "tcp", 17: "udp"}.get(prot, str(prot)), p))
    return out


def pmap_getport(host: str, prog: int, vers: int, timeout: float = 5.0, port: int = 111) -> int:
    with Client(host, port, timeout, privileged=False) as c:
        return c.call(PORTMAP, 2, 3, u32(prog) + u32(vers) + u32(6) + u32(0)).u32()


# --- MOUNT v3 -----------------------------------------------------------------------------------------------------------

def mount_exports(c: Client) -> list:
    """[(path, [allowed clients])]; an empty list of clients means everyone."""
    u = c.call(MOUNT, 3, 5)
    out = []
    while u.bool():
        path = u.string()
        groups = []
        while u.bool():
            groups.append(u.string())
        out.append((path, groups))
    return out


def mount_mnt(c: Client, path: str, cred: bytes) -> tuple:
    """(status, file handle, auth flavours)."""
    u = c.call(MOUNT, 3, 1, xstring(path), cred)
    st = u.u32()
    if st != 0:
        return st, b"", []
    fh = u.opaque()
    flavors = [u.u32() for _ in range(u.u32())]
    return 0, fh, flavors


def mount_umnt(c: Client, path: str, cred: bytes) -> None:
    try:
        c.call(MOUNT, 3, 3, xstring(path), cred)
    except (RPCError, OSError):
        pass


# --- NFS v3 -------------------------------------------------------------------------------------------------------------

@dataclass
class Attr:
    type: str
    mode: int
    uid: int
    gid: int
    size: int

    @property
    def mode_str(self) -> str:
        return oct(self.mode & 0o7777)


def fattr3(u: Unpacker) -> Attr:
    t, mode, _nlink, uid, gid = u.u32(), u.u32(), u.u32(), u.u32(), u.u32()
    size = u.u64()
    u.u64()  # used
    u.u64()  # rdev
    u.u64()  # fsid
    u.u64()  # fileid
    for _ in range(6):
        u.u32()  # atime, mtime, ctime
    return Attr(FTYPES.get(t, str(t)), mode, uid, gid, size)


def post_op_attr(u: Unpacker) -> Optional[Attr]:
    return fattr3(u) if u.bool() else None


def nfs_getattr(c: Client, fh: bytes, cred: bytes) -> tuple:
    u = c.call(NFS, 3, 1, opaque(fh), cred)
    st = u.u32()
    return st, (fattr3(u) if st == 0 else None)


def nfs_access(c: Client, fh: bytes, cred: bytes, mask: int = 0x3F) -> tuple:
    u = c.call(NFS, 3, 4, opaque(fh) + u32(mask), cred)
    st = u.u32()
    post_op_attr(u)
    return st, (u.u32() if st == 0 else 0)


def nfs_readdirplus(c: Client, fh: bytes, cred: bytes, max_entries: int = 500) -> tuple:
    """(status, [(name, Attr or None, handle or b"")])."""
    out, cookie, verf = [], 0, b"\x00" * 8
    while len(out) < max_entries:
        u = c.call(NFS, 3, 17, opaque(fh) + u64(cookie) + verf + u32(8192) + u32(32768), cred)
        st = u.u32()
        post_op_attr(u)
        if st != 0:
            return st, out
        verf = u.fixed(8)
        while u.bool():
            u.u64()  # fileid
            name = u.string()
            cookie = u.u64()
            attr = post_op_attr(u)
            handle = u.opaque() if u.bool() else b""
            if name not in (".", ".."):
                out.append((name, attr, handle))
        if u.bool():  # eof
            break
    return 0, out


def access_names(bits: int) -> list:
    return [n for b, n in ((1, "read"), (2, "lookup"), (4, "modify"), (8, "extend"), (16, "delete"), (32, "execute")) if bits & b]


def nfs_null(host: str, port: int = 2049, vers: int = 3, timeout: float = 5.0) -> bool:
    try:
        with Client(host, port, timeout, privileged=False) as c:
            c.call(NFS, vers, 0)
            return True
    except (RPCError, OSError):
        return False


# --- NFSv4 COMPOUND: browse the pseudo-root (v4-only servers have no mountd) ---------------------------------------------

NFS4_OP_LOOKUP, NFS4_OP_PUTROOTFH, NFS4_OP_READDIR = 15, 24, 26
NFS4_STATUS = {0: "OK", 1: "PERM", 2: "NOENT", 13: "ACCES", 20: "NOTDIR", 10016: "WRONGSEC", 10021: "MINOR_VERS_MISMATCH",
               10041: "GRACE", 10006: "SERVERFAULT", 10004: "NOTSUPP"}


class NFS4Error(RPCError):
    def __init__(self, op: int, status: int):
        self.op, self.status = op, status
        super().__init__("NFSv4 op %d: %s" % (op, NFS4_STATUS.get(status, status)))


def _readdir_args(cookie: int = 0, verf: bytes = bytes(8)) -> bytes:
    # attr request: TYPE (word 0 bit 1), MODE (word 1 bit 1), OWNER (word 1 bit 4)
    return u64(cookie) + verf + u32(8192) + u32(32768) + u32(2) + u32(1 << 1) + u32((1 << 1) | (1 << 4))


def _fattr_type_mode(attrmask: list, vals: bytes) -> tuple:
    u = Unpacker(vals)
    typ = mode = None
    owner = ""
    w0 = attrmask[0] if attrmask else 0
    w1 = attrmask[1] if len(attrmask) > 1 else 0
    if w0 & (1 << 1):
        typ = u.u32()
    if w1 & (1 << 1):
        mode = u.u32()
    if w1 & (1 << 4):
        owner = u.string()
    return FTYPES.get(typ, str(typ) if typ else ""), mode, owner


def nfs4_list(host: str, path: list, port: int = 2049, timeout: float = 5.0, cred: bytes = None, max_entries: int = 500) -> list:
    """READDIR of the pseudo-root, or of path (a list of components looked up from it). Returns [(name, type, mode, owner)];
    raises NFS4Error with the failing op and status (ACCES / WRONGSEC = the export wants other credentials)."""
    cred = cred if cred is not None else auth_sys(65534, 65534)
    out, cookie, verf = [], 0, bytes(8)
    with Client(host, port, timeout, privileged=False) as c:
        while len(out) < max_entries:
            ops = [u32(NFS4_OP_PUTROOTFH)] + [u32(NFS4_OP_LOOKUP) + xstring(p) for p in path] + [u32(NFS4_OP_READDIR) + _readdir_args(cookie, verf)]
            u = c.call(NFS, 4, 1, opaque(b"") + u32(0) + u32(len(ops)) + b"".join(ops), cred)
            status = u.u32()
            u.opaque()                                  # tag
            n = u.u32()
            for i in range(n):
                op, st = u.u32(), u.u32()
                if st != 0:
                    raise NFS4Error(op, st)
                if op != NFS4_OP_READDIR:
                    continue
                verf = u.fixed(8)
                while u.bool():
                    cookie = u.u64()
                    name = u.string()
                    words = [u.u32() for _ in range(u.u32())]
                    t, mode, owner = _fattr_type_mode(words, u.opaque())
                    out.append((name, t, mode, owner))
                if u.bool():                            # eof
                    return out
            if status != 0:
                raise NFS4Error(0, status)
            if not n:
                return out
    return out
