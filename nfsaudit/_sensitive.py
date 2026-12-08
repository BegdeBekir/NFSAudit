"""File and folder names worth a look on an exposed share / FTP / NFS tree: keys, password stores, configs with
connection strings, database dumps, virtual disks, registry hives, shell history. Names only — content is never read."""
from __future__ import annotations

import fnmatch

FILES = [  # glob (lower case), why
    ("*.kdbx", "KeePass database"), ("*.kdb", "KeePass database"), ("*.pfx", "certificate with private key"),
    ("*.p12", "certificate with private key"), ("*.pem", "key / certificate"), ("*.key", "private key"), ("*.ppk", "PuTTY private key"),
    ("id_rsa*", "SSH private key"), ("id_dsa*", "SSH private key"), ("id_ecdsa*", "SSH private key"), ("id_ed25519*", "SSH private key"),
    ("authorized_keys*", "SSH authorized keys (write access = login)"), ("known_hosts", "SSH known hosts (internal host names)"),
    ("*.ovpn", "VPN profile"), ("*.rdp", "RDP connection file"), ("web.config*", "IIS / ASP.NET config (connection strings)"),
    ("unattend*.xml", "Windows unattended setup (passwords)"), ("autounattend*.xml", "Windows unattended setup (passwords)"),
    ("sysprep.inf", "Windows sysprep (passwords)"), ("groups.xml", "Group Policy Preferences (cpassword)"),
    ("*.sql", "database dump"), ("*.bak", "backup"), ("*.mdf", "SQL Server database"), ("*.mdb", "Access database"),
    ("*.accdb", "Access database"), ("*.sqlite*", "SQLite database"), ("*.vmdk", "virtual disk"), ("*.vhd", "virtual disk"),
    ("*.vhdx", "virtual disk"), ("*.ova", "VM appliance"), ("ntds.dit", "AD database"), ("sam", "Windows SAM hive"),
    ("system", "Windows SYSTEM hive"), ("security", "Windows SECURITY hive"), ("shadow*", "Unix password hashes"),
    ("passwd", "Unix accounts"), (".bash_history", "shell history"), (".zsh_history", "shell history"), (".mysql_history", "SQL history"),
    (".psql_history", "SQL history"), (".pgpass", "PostgreSQL passwords"), (".my.cnf", "MySQL client password"), (".netrc", "FTP / HTTP passwords"),
    (".git-credentials", "git credentials"), (".htpasswd", "web password file"), ("*.env", "environment / secrets file"),
    (".env*", "environment / secrets file"), ("wp-config.php*", "WordPress config"), ("credentials", "cloud CLI credentials"),
    ("*passw*", "name mentions passwords"), ("*credential*", "name mentions credentials"), ("*secret*", "name mentions secrets"),
    ("*.config", "application config"), ("*.conf", "configuration"), ("*.cfg", "configuration"), ("*.ini", "configuration"),
    ("running-config*", "network device config"), ("startup-config*", "network device config"),
    ("*.tfstate", "Terraform state (secrets)"), ("kubeconfig*", "Kubernetes credentials"), ("*.jks", "Java keystore"),
    ("*.keystore", "Java keystore"),
]
DIRS = [(".ssh", "SSH keys folder"), (".aws", "AWS CLI credentials"), (".azure", "Azure CLI credentials"), (".kube", "Kubernetes credentials"),
        (".gnupg", "GPG keys"), (".git", "git repository"), (".svn", "subversion checkout"), (".docker", "Docker registry credentials")]


def classify(name: str, is_dir: bool = False):
    """Why the name is interesting, or None."""
    low = name.lower()
    for pat, why in (DIRS if is_dir else FILES):
        if fnmatch.fnmatch(low, pat):
            return why
    return None
