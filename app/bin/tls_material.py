"""Transfer PSPM certificate/key pairs only. No archive paths are extracted as root."""
import base64
import gzip
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization as pem

ROOT = Path("/etc/letsencrypt")
NEVER = Path("/etc/pspm/never-block")
NAME = r"pspm-[A-Za-z0-9_.-]{1,200}"
LIMIT = 64 * 1024 * 1024


def export():
    # Preserve the wire format, but never send accounts, configuration, hooks
    # or superseded keys to the web account that encrypts the export.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for folder in (ROOT / "live").glob("pspm-*"):
            if not re.fullmatch(NAME, folder.name) or folder.is_symlink():
                raise ValueError("Invalid certificate name")
            for part in ("fullchain", "privkey"):
                path = folder / f"{part}.pem"
                if path.is_symlink() and not re.fullmatch(
                    rf"\.\./\.\./archive/{re.escape(folder.name)}/{part}\d+\.pem", os.readlink(path)
                ):
                    raise ValueError("Unexpected Certbot link")
                data = path.read_bytes()
                member = tarfile.TarInfo(f"live/{folder.name}/{part}.pem")
                member.size = len(data)
                member.mode = 0o600
                archive.addfile(member, io.BytesIO(data))
    return {"letsencrypt": base64.b64encode(buf.getvalue()).decode(), "never_block": NEVER.read_text()}


def pairs(encoded):
    # Older backups store live/ links into archive/. Resolve those references
    # only inside this bounded in-memory map. Ignore all unrelated files.
    raw = base64.b64decode(encoded, validate=True)
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        data = gz.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Certificate archive too large")
    files, links, names = {}, {}, set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for item in archive:
            path = item.name.removeprefix("./")
            match = re.fullmatch(rf"(live|archive)/({NAME})/(fullchain|privkey)(\d*)\.pem", path)
            if not match:
                continue
            area, name, part, version = match.groups()
            if path in files or path in links or (area == "live" and version):
                raise ValueError("Ambiguous certificate entry")
            if area == "live":
                names.add(name)
            if item.isreg() and 0 < item.size <= 1024 * 1024:
                files[path] = archive.extractfile(item).read()
            elif area == "live" and item.issym() and re.fullmatch(
                rf"\.\./\.\./archive/{re.escape(name)}/{part}\d+\.pem", item.linkname
            ):
                links[path] = item.linkname.removeprefix("../../")
            else:
                raise ValueError("Invalid certificate archive entry")
    for path, ref in links.items():
        files[path] = files[ref]
    result = {}
    for name in names:
        certs = x509.load_pem_x509_certificates(files[f"live/{name}/fullchain.pem"])
        key = pem.load_pem_private_key(files[f"live/{name}/privkey.pem"], password=None)
        if not certs or certs[0].public_key() != key.public_key():
            raise ValueError("Mismatched certificate and key")
        chain = [c.public_bytes(pem.Encoding.PEM) for c in certs]
        result[name] = {
            "cert": chain[0], "chain": b"".join(chain[1:]), "fullchain": b"".join(chain),
            "privkey": key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()),
        }
    return result


def restore(certs, never):
    if certs and ROOT.exists():
        shutil.copytree(ROOT, ROOT.with_name("letsencrypt.pre-import-" + str(time.time_ns())), symlinks=True)
    for name, parts in certs.items():
        archive, live = ROOT / "archive" / name, ROOT / "live" / name
        renewal = ROOT / "renewal" / f"{name}.conf"
        for folder in (archive, live, renewal.parent):
            if folder.is_symlink() or folder.parent.is_symlink():
                raise ValueError("Unexpected directory link")
            folder.mkdir(parents=True, exist_ok=True)
            if folder in (archive, live):
                folder.chmod(0o755)
        version = 1 + max((int(m[1]) for p in archive.iterdir() if (m := re.search(r"(\d+)\.pem$", p.name))), default=0)
        for part, data in parts.items():
            # A directory's default ACL can override umask. Limit access at creation.
            mode = 0o600 if part == "privkey" else 0o644
            fd = os.open(archive / f"{part}{version}.pem", os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
            with os.fdopen(fd, "wb") as dest:
                dest.write(data)
        for part in parts:
            tmp = live / f".{part}-{os.getpid()}"
            tmp.symlink_to(f"../../archive/{name}/{part}{version}.pem")
            tmp.replace(live / f"{part}.pem")
        # Keep existing local renewal policy. New lineages use the local webroot
        # and the destination's Certbot account, never directives from the source.
        if parts['chain'] and not renewal.exists():
            with renewal.open("x") as conf:
                conf.write(f"archive_dir = {archive}\n")
                for part in parts:
                    conf.write(f"{part} = {live}/{part}.pem\n")
                conf.write("\n[renewalparams]\nauthenticator = webroot\nwebroot_path = /var/www/acme,\n"
                           "server = https://acme-v02.api.letsencrypt.org/directory\n")
    if never:
        tmp = NEVER.with_suffix(".new")
        tmp.write_text(never)
        tmp.replace(NEVER)


def main():
    os.umask(0o077)
    if sys.argv[1] == "export":
        payload = export()
        pairs(payload["letsencrypt"])
        json.dump(payload, sys.stdout)
        return
    payload = json.load(sys.stdin)
    if payload is None:
        return
    certs = pairs(payload["letsencrypt"]) if payload.get("letsencrypt") else {}
    never = payload.get("never_block", "")
    if not isinstance(never, str) or len(never) > 1024 * 1024 or "\0" in never:
        raise ValueError("Invalid never-block data")
    if sys.argv[1] == "restore":
        restore(certs, never)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit(f"Certificate transfer failed ({type(error).__name__}). Check the archive and key pairs.")
