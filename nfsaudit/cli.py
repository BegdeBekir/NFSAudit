"""NFSAudit — NFS and the ONC RPC services around it: every registered RPC program (rpcinfo), the export list
(showmount -e) with who may mount what, then for each export whether this machine can mount it, what is visible at
the top (sensitive names flagged), whether root is squashed (compared with an ACCESS call as uid 0 and as nobody),
whether anyone can write, and whether the export is the whole filesystem; plus NIS and legacy RPC daemons. AUTH_SYS
trusts any uid the client claims, so listings are also tried as the owner of the export root. Read-only: the export is
mounted (MNT) and unmounted (UMNT), never written."""
from __future__ import annotations

import functools

from . import __version__
from . import _core as core
from . import _rpc as rpc
from . import _sensitive as names

LEGACY = {100001: "rstatd", 100002: "rusersd", 100008: "walld", 100012: "sprayd", 100068: "cmsd", 100083: "ttdbserverd", 100232: "sadmind",
          150001: "pcnfsd", 100249: "snmpXdmid"}
NIS = {100004: "ypserv", 100007: "ypbind", 100009: "yppasswdd"}
SYSTEM_EXPORTS = {"/", "/etc", "/root", "/var", "/usr", "/boot"}
NOBODY = 65534


def world(clients: list) -> bool:
    return not clients or any(c.strip() in ("*", "0.0.0.0/0", "::/0", "(everyone)", "everyone") for c in clients)


def walk(c, fh, cred, depth, max_entries, alt_creds=(), impersonate=True):
    """Breadth-first READDIRPLUS: [(path, Attr)]. A folder that the first credential may not read is retried with the
    alternatives and — AUTH_SYS takes the client's word for it — as the folder's own owner."""
    out, queue = [], [("", fh, 0, None)]
    while queue and len(out) < max_entries:
        path, h, d, attr = queue.pop(0)
        creds = [cred] + list(alt_creds)
        if impersonate and attr is not None and attr.uid not in (0, NOBODY):
            creds.append(rpc.auth_sys(attr.uid, attr.gid))
        entries = None
        for cr in creds:
            st, ents = rpc.nfs_readdirplus(c, h, cr, max_entries - len(out))
            if st == 0:
                entries = ents
                break
        if entries is None:
            continue
        for name, a, child in entries:
            full = path + "/" + name
            out.append((full, a))
            if a is not None and a.type == "dir" and child and d + 1 < depth:
                queue.append((full, child, d + 1, a))
    return out


def v4_walk(host, port, top: str, args) -> tuple:
    """(readable, [(path, type, mode)]) for one name under the NFSv4 pseudo-root, breadth-first to --depth. Each folder is
    read as nobody, then as root (AUTH_SYS takes the client's word for either)."""
    creds = [rpc.auth_sys(NOBODY, NOBODY), rpc.auth_sys(0, 0)]
    out, queue, readable = [], [([top], 0)], False
    while queue and len(out) < args.max_entries:
        comps, d = queue.pop(0)
        ents = None
        for cr in creds:
            try:
                ents = rpc.nfs4_list(host, comps, port, args.timeout, cr, args.max_entries - len(out))
                break
            except rpc.NFS4Error:
                continue
        if ents is None:
            continue
        readable = True
        for name, typ, mode, _owner in ents:
            out.append(("/" + "/".join(comps + [name]), typ, mode))
            if typ == "dir" and d + 1 < args.depth:
                queue.append((comps + [name], d + 1))
    return readable, out


def v4_audit(host, args, row, add):
    port = args.nfs_port or 2049
    try:
        top = rpc.nfs4_list(host, [], port, args.timeout)
    except (OSError, rpc.RPCError) as e:
        core.debug("%s NFSv4 pseudo-root: %s" % (host, e))
        return
    row["nfs4_pseudo_root"] = [n for n, *_ in top]
    readable_paths, ww = [], []
    for name, typ, mode, owner in top[:args.max_exports]:
        if typ != "dir":
            continue
        ok, entries = v4_walk(host, port, name, args) if not args.no_list else (False, [])
        if not ok:
            continue
        path = "/" + name
        readable_paths.append(path)
        hits = [(p, names.classify(p.rsplit("/", 1)[-1], t == "dir")) for p, t, _ in entries]
        hits = [(p, w) for p, w in hits if w]
        row["sensitive"] = (row.get("sensitive") or 0) + len(hits)
        ev = {"export": path, "version": 4, "entries": len(entries), "sample": [p for p, _, _ in entries[:25]],
              "root_mode": oct(mode) if mode is not None else None, "owner": owner}
        add("nfs-export-mountable", "high" if hits or (mode or 0) & 0o002 else "medium",
            "NFSv4 export %s readable" % path, "%s lists %s through the NFSv4 pseudo-root with AUTH_SYS credentials (no mountd, no "
            "MNT needed); %d entries read%s." % (host, path, len(entries), "" if not hits else "; sensitive: " + ", ".join(p for p, _ in hits[:5])),
            ev, "Export with sec=krb5p and restrict clients; AUTH_SYS lets any host claim any uid.", 2049)
        if mode is not None and mode & 0o002:
            ww.append(path)
            add("nfs-world-writable", "high", "NFSv4 export %s writable by any uid" % path, "%s: the root of %s has mode %s (world-"
                "writable)." % (host, path, oct(mode & 0o7777)), ev, "chmod o-w the exported folder or export it read-only.", 2049)
        if hits:
            add("nfs-sensitive-files", "high", "Sensitive files on NFSv4 export %s" % path, "%s:%s — %s" % (host, path, "; ".join(
                "%s (%s)" % (p, w) for p, w in hits[:15])), {"export": path, "files": [{"path": p, "why": w} for p, w in hits[:100]]},
                "Move keys, backups and credentials off the export; restrict the export.", 2049)
    if readable_paths:
        row["mountable"] = " ".join(x for x in [row.get("mountable", "")] + readable_paths if x)
    if ww:
        row["world_writable"] = " ".join(x for x in [row.get("world_writable", "")] + ww if x)
    row["exports"] = row.get("exports") or len(top)


def check_export(host, mport, path, clients, args):
    """Mounts one export and inspects it. Returns a dict of what was learnt."""
    info = {"path": path, "clients": clients, "mounted": False, "status": "", "privileged_port": None, "root_squash": None,
            "world_writable": False, "owner_writable": None, "entries": [], "root_attr": None}
    root_cred = rpc.auth_sys(0, 0)
    with rpc.Client(host, mport, args.timeout, privileged=not args.unprivileged) as c:
        info["privileged_port"] = c.local_port < 1024
        st, fh, _flav = rpc.mount_mnt(c, path, root_cred)
        info["status"] = rpc.MNT3_STATUS.get(st, str(st))
        if st != 0:
            return info
        info["mounted"] = True
        try:
            nport = args.nfs_port or mport
            nc = c if nport == mport else rpc.Client(host, nport, args.timeout, privileged=not args.unprivileged)
            try:
                st, attr = rpc.nfs_getattr(nc, fh, root_cred)
                info["root_attr"] = attr
                _, a_root = rpc.nfs_access(nc, fh, root_cred)
                _, a_nobody = rpc.nfs_access(nc, fh, rpc.auth_sys(NOBODY, NOBODY))
                owner_cred = rpc.auth_sys(attr.uid, attr.gid) if attr else root_cred
                _, a_owner = rpc.nfs_access(nc, fh, owner_cred) if attr and attr.uid != 0 else (0, a_root)
                write = rpc.ACCESS_MODIFY | rpc.ACCESS_EXTEND
                info["access"] = {"root": rpc.access_names(a_root), "nobody": rpc.access_names(a_nobody), "owner": rpc.access_names(a_owner)}
                info["world_writable"] = bool(a_nobody & write)
                info["owner_writable"] = bool(a_owner & write)
                if attr and not info["world_writable"]:
                    if a_root & write:
                        info["root_squash"] = False
                    elif info["owner_writable"] or (attr.uid == 0 and attr.mode & 0o200):
                        info["root_squash"] = True  # writable for its owner, not for uid 0: root is mapped to nobody
                if not args.no_list:
                    alts = (owner_cred,) if attr and attr.uid != 0 and not args.no_impersonate else ()
                    info["entries"] = walk(nc, fh, root_cred, args.depth, args.max_entries, alts, not args.no_impersonate)
            finally:
                if nc is not c:
                    nc.close()
        finally:
            rpc.mount_umnt(c, path, root_cred)
    return info


def audit(host, args):
    hp = host
    F = []

    def add(check, sev, title, detail, ev, fix, port=111):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    try:
        maps = rpc.pmap_dump(host, args.timeout, args.rpc_port)
    except (OSError, rpc.RPCError) as e:
        core.debug("%s portmapper: %s" % (hp, e))
        maps = None
    if maps is None:
        if not rpc.nfs_null(host, args.nfs_port or 2049, 3, args.timeout) and not rpc.nfs_null(host, args.nfs_port or 2049, 4, args.timeout):
            return None
        maps = []
    progs = sorted({m.prog for m in maps})
    row = {"host": host, "rpc_programs": ", ".join(sorted({m.name for m in maps})), "exports": 0, "mountable": "", "no_root_squash": "",
           "world_writable": "", "sensitive": 0}

    nis = sorted({NIS[p] for p in progs if p in NIS})
    if nis:
        add("rpc-nis", "medium", "NIS (%s) registered" % ", ".join(nis), "%s runs %s: NIS maps (passwd.byname, shadow on some "
            "systems) can be read by anyone who knows or guesses the domain name, and the protocol has no encryption." % (hp, ", ".join(nis)),
            {"programs": nis}, "Retire NIS in favour of LDAP / Kerberos (SSSD, FreeIPA, AD).")
    legacy = sorted({LEGACY[p] for p in progs if p in LEGACY})
    if legacy:
        add("rpc-legacy-services", "low", "Legacy RPC services registered: %s" % ", ".join(legacy), "%s exposes %s: user / host "
            "information disclosure (rusersd, rstatd), message broadcast (walld) or historic remote-code-execution daemons (cmsd, "
            "ttdbserverd, sadmind)." % (hp, ", ".join(legacy)), {"programs": legacy}, "Disable the services in inetd / systemd.")

    mport = next((m.port for m in maps if m.prog == rpc.MOUNT and m.proto == "tcp" and m.vers == 3), 0) or \
        next((m.port for m in maps if m.prog == rpc.MOUNT and m.proto == "tcp"), 0) or args.mount_port
    if not args.nfs_port:
        args = core_args_copy(args, nfs_port=next((m.port for m in maps if m.prog == rpc.NFS and m.proto == "tcp"), 0) or 2049)
    if not mport or args.v4:
        if not args.no_v4:
            v4_audit(host, args, row, add)
        if not mport:
            if not row["mountable"]:
                row["mountable"] = "no mountd (NFSv4 only?)" if not maps or any(m.prog == rpc.NFS for m in maps) else ""
            return [row], F
    try:
        with rpc.Client(host, mport, args.timeout, privileged=False) as c:
            exports = rpc.mount_exports(c)
    except (OSError, rpc.RPCError) as e:
        core.debug("%s mountd: %s" % (hp, e))
        return [row], F
    row["exports"] = len(exports)
    mountable, nrs, ww, sens_total = [], [], [], 0
    for path, clients in exports[:args.max_exports]:
        try:
            info = check_export(host, mport, path, clients, args)
        except (OSError, rpc.RPCError) as e:
            core.debug("%s %s: %s" % (hp, path, e))
            continue
        allowed = "everyone" if world(clients) else ", ".join(clients[:6])
        if not info["mounted"]:
            if world(clients):
                add("nfs-export-world", "medium", "NFS export %s open to every host" % path, "%s exports %s to everyone; this machine's "
                    "MNT was refused (%s), so its content could not be checked." % (hp, path, info["status"]),
                    {"export": path, "clients": clients, "mnt_status": info["status"]}, "Restrict the export to the hosts that need it.")
            continue
        mountable.append(path)
        entries = info["entries"]
        hits = [(p, names.classify(p.rsplit("/", 1)[-1], a is not None and a.type == "dir")) for p, a in entries]
        hits = [(p, w) for p, w in hits if w]
        sens_total += len(hits)
        ra = info["root_attr"]
        ev = {"export": path, "clients": clients, "entries": len(entries), "sample": [p for p, _ in entries[:25]],
              "root": {"uid": ra.uid, "gid": ra.gid, "mode": ra.mode_str} if ra else None, "access": info.get("access"),
              "privileged_source_port": info["privileged_port"]}
        sev = "high" if (world(clients) or hits or info["root_squash"] is False or info["world_writable"]) else "medium"
        add("nfs-export-mountable", sev, "NFS export %s mountable (%s)" % (path, "everyone" if world(clients) else "restricted list includes this host"),
            "%s lets this host mount %s (allowed: %s)%s; %d entries listed%s. NFS with AUTH_SYS trusts whatever uid / gid the client "
            "claims, so every file is readable by impersonating its owner." % (hp, path, allowed, " — export is %s" % (
                "read-write for its owner" if info["owner_writable"] else "read-only or not writable by its owner"),
                len(entries), "" if not hits else "; sensitive: " + ", ".join(p for p, _ in hits[:5])),
            ev, "Export only to the hosts that need it, with sec=krb5p (Kerberos) where possible, root_squash and read-only where "
            "writes are not needed.", 2049)
        if path.rstrip("/") in SYSTEM_EXPORTS or path == "/":
            add("nfs-system-export", "high", "System directory exported: %s" % path, "%s exports %s — system configuration and "
                "credentials (shadow, SSH host keys) are reachable over NFS." % (hp, path), ev, "Export dedicated data folders only.", 2049)
        if info["root_squash"] is False:
            nrs.append(path)
            add("nfs-no-root-squash", "high", "NFS export %s without root_squash" % path, "%s: uid 0 keeps root rights on %s (ACCESS as "
                "root: %s; as nobody: %s). A client that is root locally can write anything there, including set-uid binaries "
                "for local privilege escalation on hosts that mount it." % (hp, path, ", ".join(info["access"]["root"]),
                                                                         ", ".join(info["access"]["nobody"]) or "-"), ev,
                "Use root_squash (the default) or all_squash on the export.", 2049)
        if info["world_writable"]:
            ww.append(path)
            add("nfs-world-writable", "high", "NFS export %s writable by any uid" % path, "%s: the root of %s grants modify / extend to "
                "nobody (mode %s): any client can create and replace files there." % (hp, path, ra.mode_str if ra else "?"), ev,
                "Remove world-write permission from the exported folder (chmod o-w) or export it read-only.", 2049)
        if hits:
            add("nfs-sensitive-files", "high", "Sensitive files on NFS export %s" % path, "%s:%s — %s" % (hp, path, "; ".join(
                "%s (%s)" % (p, w) for p, w in hits[:15])), {"export": path, "files": [{"path": p, "why": w} for p, w in hits[:100]]},
                "Move keys, backups and credentials off the export; restrict the export.", 2049)
        if info["privileged_port"] is False:
            add("nfs-insecure-port", "low", "NFS export %s accepts unprivileged source ports" % path, "%s: MNT for %s succeeded from "
                "source port >= 1024 ('insecure'): any user on an allowed client, not only root, can talk to the server with a "
                "forged uid." % (hp, path), ev, "Remove the 'insecure' export option.", 2049)
    row["mountable"] = " ".join(mountable)
    row["no_root_squash"] = " ".join(nrs)
    row["world_writable"] = " ".join(ww)
    row["sensitive"] = sens_total
    row["export_list"] = [{"path": p, "clients": cl} for p, cl in exports]
    return [row], F


def core_args_copy(args, **kw):
    import argparse
    a = argparse.Namespace(**vars(args))
    a.__dict__.update(kw)
    return a


async def run(args) -> int:
    targets = core.build_targets(args, services=("rpcbind", "sunrpc", "nfs", "mountd"), ports=(111, 2049))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("nfsaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("exports", "EXPORTS"), ("mountable", "MOUNTABLE"), ("no_root_squash", "NO ROOT SQUASH"),
           ("world_writable", "WORLD WRITABLE"), ("sensitive", "SENSITIVE"), ("rpc_programs", "RPC PROGRAMS")]


def parser():
    p = core.base_parser("nfsaudit", "NFS / ONC RPC audit: RPC programs, exports and who may mount them, mountable exports and what "
                         "they show, root_squash, world-writable exports, NIS and legacy RPC daemons. Read-only (MNT / UMNT, "
                         "listings).", __version__,
                         epilog="examples:\n  nfsaudit 10.0.0.0/24\n  nfsaudit --from portprobe.json -o nfs.json\n  nfsaudit 10.0.0.8 --depth 3")
    g = p.add_argument_group("options")
    g.add_argument("--depth", type=int, default=2, help="folder levels to list per export (default 2)")
    g.add_argument("--max-entries", type=int, default=500, help="listing limit per export (default 500)")
    g.add_argument("--max-exports", type=int, default=50, help="exports to check per host (default 50)")
    g.add_argument("--no-list", action="store_true", help="mount and check permissions, list nothing")
    g.add_argument("--no-impersonate", action="store_true", help="do not retry unreadable folders as their owner's uid")
    g.add_argument("--unprivileged", action="store_true", help="do not try to use a source port below 1024")
    g.add_argument("--rpc-port", type=int, default=111, help="portmapper port (default 111)")
    g.add_argument("--mount-port", type=int, default=0, help="mountd port when the portmapper is unreachable")
    g.add_argument("--nfs-port", type=int, default=0, help="NFS port (default: from the portmapper, else 2049)")
    g.add_argument("--v4", action="store_true", help="also browse the NFSv4 pseudo-root when mountd answers (always done without it)")
    g.add_argument("--no-v4", action="store_true", help="never browse the NFSv4 pseudo-root")
    p.set_defaults(timeout=5.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
