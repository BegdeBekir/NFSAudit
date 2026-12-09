import argparse
import socket

import fake_nfs
from fake_nfs import node

from nfsaudit import _rpc as rpc
from nfsaudit import cli


def exports(**over):
    e = {
        "/srv/public": {"clients": [], "root_squash": True, "secure": False, "tree": node("dir", 0o777, children={
            "backup": node("dir", 0o755, children={"vpn.ovpn": node("file", 0o600, size=10), "deep": node("dir", 0o755, children={
                "id_rsa": node("file", 0o600)})}),
            "readme.txt": node("file", 0o644)})},
        "/home": {"clients": ["127.0.0.0/8"], "root_squash": False, "secure": True, "tree": node("dir", 0o755, children={
            "ann": node("dir", 0o700, 1001, 1001, {".aws": node("dir", 0o700, 1001, 1001)})})},
        "/data": {"clients": ["127.0.0.1"], "root_squash": True, "secure": False, "tree": node("dir", 0o755, 1500, 1500, {
            "private": node("dir", 0o700, 1500, 1500, {"payroll.kdbx": node("file", 0o600, 1500, 1500)})})},
        "/elsewhere": {"clients": ["10.99.0.5"], "root_squash": True, "secure": True, "tree": node("dir", 0o755)},
    }
    e.update(over)
    return e


def args(srv, **kw):
    a = argparse.Namespace(timeout=3.0, depth=3, max_entries=500, max_exports=50, no_list=False, unprivileged=False, no_impersonate=False, v4=False, no_v4=False,
                           rpc_port=srv.pmap_port, mount_port=0, nfs_port=0)
    a.__dict__.update(kw)
    return a


def start(**kw):
    return fake_nfs.FakeNFS(kw.pop("exports", exports()), bind="127.0.0.1", pmap_port=0, nfs_port=0, **kw)


def checks(res):
    out = {}
    for f in res[1]:
        out.setdefault(f.check, []).append(f)
    return out


def by_export(fs):
    return {f.evidence["export"]: f for f in fs}


# --- XDR / RPC ----------------------------------------------------------------------------------------------------------

def test_xdr_helpers():
    assert rpc.opaque(b"abc") == b"\x00\x00\x00\x03abc\x00"
    assert rpc.xstring("") == b"\x00\x00\x00\x00"
    u = rpc.Unpacker(rpc.u32(7) + rpc.u64(1 << 40) + rpc.opaque(b"hello"))
    assert u.u32() == 7 and u.u64() == 1 << 40 and u.opaque() == b"hello"


def test_auth_sys_layout():
    cred = rpc.auth_sys(1000, 100, (4, 5), "box")
    u = rpc.Unpacker(cred)
    assert u.u32() == rpc.AUTH_SYS
    body = rpc.Unpacker(u.opaque())
    body.u32()
    assert body.string() == "box" and body.u32() == 1000 and body.u32() == 100 and [body.u32() for _ in range(body.u32())] == [4, 5]


def test_access_names():
    assert rpc.access_names(1 | 4 | 32) == ["read", "modify", "execute"]


def test_world():
    assert cli.world([]) and cli.world(["*"]) and not cli.world(["10.0.0.0/24"])


def test_portmapper_and_exports():
    srv = start(extra_programs=[(100004, 2)])
    try:
        maps = rpc.pmap_dump("127.0.0.1", 3, srv.pmap_port)
        assert {m.name for m in maps} >= {"portmapper", "mountd", "nfs", "ypserv (NIS)"}
        with rpc.Client("127.0.0.1", srv.nfs_port, 3) as c:
            ex = dict(rpc.mount_exports(c))
        assert ex["/home"] == ["127.0.0.0/8"] and ex["/srv/public"] == []
    finally:
        srv.close()


# --- end to end ---------------------------------------------------------------------------------------------------------

def can_bind_privileged() -> bool:
    import socket as _s
    for port in range(600, 1024):
        t = _s.socket()
        try:
            t.bind(("127.0.0.1", port))
            return True
        except OSError:
            continue
        finally:
            t.close()
    return False


def test_full_audit():
    if not can_bind_privileged():
        import pytest
        pytest.skip("needs a source port < 1024 (root on Linux); the unprivileged case is test_secure_export_from_unprivileged_port")
    srv = start(extra_programs=[(100004, 2), (100002, 2)])
    try:
        res = cli.audit("127.0.0.1", args(srv))
        row, c = res[0][0], checks(res)
        assert row["exports"] == 4 and row["mountable"].split() == ["/srv/public", "/home", "/data"]
        m = by_export(c["nfs-export-mountable"])
        assert m["/srv/public"].severity == "high" and "everyone" in m["/srv/public"].title
        assert by_export(c["nfs-world-writable"]).keys() == {"/srv/public"}
        assert by_export(c["nfs-no-root-squash"]).keys() == {"/home"}
        sens = by_export(c["nfs-sensitive-files"])
        assert {x["path"] for x in sens["/srv/public"].evidence["files"]} == {"/backup/vpn.ovpn", "/backup/deep/id_rsa"}
        assert {x["path"] for x in sens["/home"].evidence["files"]} == {"/ann/.aws"}
        # /data is root-squashed and owned by uid 1500: readable by claiming uid 1500
        assert {x["path"] for x in sens["/data"].evidence["files"]} == {"/private/payroll.kdbx"}
        assert c["rpc-nis"][0].severity == "medium" and c["rpc-legacy-services"][0].evidence["programs"] == ["rusersd"]
        assert "nfs-export-world" not in c  # /elsewhere is restricted to another host
        assert srv.mounted == []  # every MNT was followed by UMNT
    finally:
        srv.close()


def test_root_squash_detected_when_owner_can_write():
    ex = {"/proj": {"clients": [], "root_squash": True, "secure": False, "tree": node("dir", 0o755, 2000, 2000)}}
    srv = start(exports=ex)
    try:
        res = cli.audit("127.0.0.1", args(srv))
        c = checks(res)
        assert "nfs-no-root-squash" not in c
        assert "read-write for its owner" in c["nfs-export-mountable"][0].detail
    finally:
        srv.close()


def test_no_impersonation_option():
    srv = start()
    try:
        c = checks(cli.audit("127.0.0.1", args(srv, no_impersonate=True)))
        assert "/data" not in by_export(c.get("nfs-sensitive-files", []))
    finally:
        srv.close()


def test_secure_export_from_unprivileged_port():
    srv = start()
    try:
        res = cli.audit("127.0.0.1", args(srv, unprivileged=True))
        row, c = res[0][0], checks(res)
        assert "/home" not in row["mountable"].split()  # 'secure' export refuses source ports >= 1024
        ins = by_export(c["nfs-insecure-port"])
        assert set(ins) == {"/srv/public", "/data"}
    finally:
        srv.close()


def test_world_export_refused_mount():
    ex = {"/locked": {"clients": ["*"], "root_squash": True, "secure": True, "tree": node("dir", 0o755)}}
    srv = start(exports=ex)
    try:
        c = checks(cli.audit("127.0.0.1", args(srv, unprivileged=True)))
        assert c["nfs-export-world"][0].evidence["mnt_status"] == "ACCES"
    finally:
        srv.close()


def test_system_export_and_depth():
    ex = {"/": {"clients": [], "root_squash": True, "secure": False, "tree": node("dir", 0o755, children={
        "etc": node("dir", 0o755, children={"shadow": node("file", 0o640)})})}}
    srv = start(exports=ex)
    try:
        c = checks(cli.audit("127.0.0.1", args(srv)))
        assert c["nfs-system-export"][0].severity == "high"
        assert c["nfs-sensitive-files"][0].evidence["files"] == [{"path": "/etc/shadow", "why": "Unix password hashes"}]
        c = checks(cli.audit("127.0.0.1", args(srv, depth=1)))
        assert "nfs-sensitive-files" not in c
        res = cli.audit("127.0.0.1", args(srv, no_list=True))
        assert checks(res)["nfs-export-mountable"][0].evidence["entries"] == 0
    finally:
        srv.close()


def test_single_port_server_and_no_rpc():
    srv = fake_nfs.FakeNFS(exports(), bind="127.0.0.1", nfs_port=0, separate_pmap=False)
    try:
        res = cli.audit("127.0.0.1", args(srv))
        assert res[0][0]["exports"] == 4
    finally:
        srv.close()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    a = argparse.Namespace(timeout=1.0, depth=2, max_entries=10, max_exports=5, no_list=False, unprivileged=True, no_impersonate=False, v4=False, no_v4=False,
                           rpc_port=port, mount_port=0, nfs_port=port)
    assert cli.audit("127.0.0.1", a) is None


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "--depth", "4", "--unprivileged"])
    assert a.depth == 4 and a.unprivileged and a.rpc_port == 111


# --- final pass: NFSv4 pseudo-root, UDP portmapper ------------------------------------------------------------------
import socket as _socket
import struct as _struct

import pytest
import threading as _threading

from nfsaudit import _rpc as _r


def _rpc_ok(xid, body):
    return _r.u32(xid) + _r.u32(1) + _r.u32(0) + _r.u32(0) + _r.opaque(b"") + _r.u32(0) + body


def _entry(cookie, name, typ, mode):
    vals = _r.u32(typ) + _r.u32(mode) + _r.xstring("root@corp")
    return _r.u32(1) + _r.u64(cookie) + _r.xstring(name) + _r.u32(2) + _r.u32(1 << 1) + _r.u32((1 << 1) | (1 << 4)) + _r.opaque(vals)


TREE = {(): [("data", 2, 0o777), ("secret", 2, 0o700)], ("data",): [("id_rsa", 1, 0o600), ("docs", 2, 0o755)],
        ("data", "docs"): [("a.txt", 1, 0o644)], ("secret",): []}


def _v4_server():
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def handle(c):
        with c:
            while True:
                hdr = c.recv(4)
                if len(hdr) < 4:
                    return
                n = _struct.unpack(">I", hdr)[0] & 0x7FFFFFFF
                msg = b""
                while len(msg) < n:
                    msg += c.recv(n - len(msg))
                u = _r.Unpacker(msg)
                xid = u.u32()
                for _ in range(5):
                    u.u32()
                u.u32(), u.opaque(), u.u32(), u.opaque()          # cred, verifier
                u.opaque(), u.u32()                                # tag, minorversion
                comps, res, nres = [], b"", 0
                nops = u.u32()
                status = 0
                for _ in range(nops):
                    op = u.u32()
                    nres += 1
                    if op == 24:
                        res += _r.u32(24) + _r.u32(0)
                    elif op == 15:
                        comps.append(u.string())
                        if tuple(comps) not in TREE:
                            status = 2
                            res += _r.u32(15) + _r.u32(2)
                            break
                        res += _r.u32(15) + _r.u32(0)
                    elif op == 26:
                        u.u64(), u.fixed(8), u.u32(), u.u32()
                        [u.u32() for _ in range(u.u32())]
                        if comps == ["secret"]:
                            status = 13
                            res += _r.u32(26) + _r.u32(13)
                            break
                        ents = b"".join(_entry(i + 1, nm, t, m) for i, (nm, t, m) in enumerate(TREE.get(tuple(comps), [])))
                        res += _r.u32(26) + _r.u32(0) + bytes(8) + ents + _r.u32(0) + _r.u32(1)
                body = _r.u32(status) + _r.opaque(b"") + _r.u32(nres) + res
                out = _rpc_ok(xid, body)
                c.sendall(_r.u32(0x80000000 | len(out)) + out)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            _threading.Thread(target=handle, args=(c,), daemon=True).start()
    _threading.Thread(target=loop, daemon=True).start()
    return srv


def test_nfs4_list_and_errors():
    srv = _v4_server()
    port = srv.getsockname()[1]
    try:
        assert [x[0] for x in _r.nfs4_list("127.0.0.1", [], port, 2)] == ["data", "secret"]
        assert _r.nfs4_list("127.0.0.1", ["data"], port, 2)[0] == ("id_rsa", "file", 0o600, "root@corp")
        with pytest.raises(_r.NFS4Error) as e:
            _r.nfs4_list("127.0.0.1", ["secret"], port, 2)
        assert e.value.status == 13
    finally:
        srv.close()


def test_v4_audit_findings():
    srv = _v4_server()
    port = srv.getsockname()[1]
    try:
        row, F = {"exports": 0, "mountable": "", "world_writable": "", "sensitive": 0}, []
        add = lambda check, sev, title, detail, ev, fix, port=111: F.append((check, sev, ev))  # noqa: E731
        a = argparse.Namespace(timeout=2.0, depth=3, max_entries=100, max_exports=10, no_list=False, nfs_port=port)
        cli.v4_audit("127.0.0.1", a, row, add)
        checks = {c for c, _, _ in F}
        assert row["mountable"] == "/data" and row["world_writable"] == "/data"
        assert {"nfs-export-mountable", "nfs-world-writable", "nfs-sensitive-files"} <= checks
        assert any("/data/docs/a.txt" in ev.get("sample", []) for c, _, ev in F if c == "nfs-export-mountable")
    finally:
        srv.close()


def test_pmap_dump_udp_fallback():
    u = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    port = u.getsockname()[1]                                     # nothing on TCP

    def h():
        d, a = u.recvfrom(4096)
        xid = _struct.unpack(">I", d[:4])[0]
        body = _r.u32(1) + _r.u32(100003) + _r.u32(4) + _r.u32(6) + _r.u32(2049) + _r.u32(0)
        u.sendto(_rpc_ok(xid, body), a)
    _threading.Thread(target=h, daemon=True).start()
    try:
        maps = _r.pmap_dump("127.0.0.1", 2, port)
        assert [(m.prog, m.vers, m.port) for m in maps] == [(100003, 4, 2049)]
    finally:
        u.close()
