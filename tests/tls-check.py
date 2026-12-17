"""Local certificate transfer test. All paths and certificates are temporary."""
import base64
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app/bin"))
import tls_material as tls

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    tls.ROOT = work / "source"
    tls.NEVER = work / "never-block"
    tls.NEVER.write_text("203.0.113.7\n")
    name = "pspm-backup-test"
    live = tls.ROOT / "live" / name
    live.mkdir(parents=True)
    archive = tls.ROOT / "archive" / name
    archive.mkdir(parents=True)

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=archive, check=True, stderr=subprocess.PIPE)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Temporary CA", "-days", "3",
            "-keyout", "ca.key", "-out", "chain1.pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=backup.test",
            "-keyout", "privkey1.pem", "-out", "leaf.csr")
    (archive / "extensions").write_text("subjectAltName=DNS:backup.test\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "chain1.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "2", "-extfile", "extensions", "-out", "cert1.pem")
    (archive / "fullchain1.pem").write_bytes((archive / "cert1.pem").read_bytes() + (archive / "chain1.pem").read_bytes())
    for part in ["cert", "privkey", "chain", "fullchain"]:
        (live / f"{part}.pem").symlink_to(f"../../archive/{name}/{part}1.pem")
    hook = tls.ROOT / "renewal-hooks" / "deploy" / "test"
    hook.parent.mkdir(parents=True)
    hook.write_text("placeholder")
    old = io.BytesIO()
    with tarfile.open(fileobj=old, mode="w:gz") as tar:
        tar.add(tls.ROOT, arcname=".")
    payload = tls.export()
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(payload["letsencrypt"]))) as tar:
        assert sorted(tar.getnames()) == [f"live/{name}/fullchain.pem", f"live/{name}/privkey.pem"]
    certs = tls.pairs(payload["letsencrypt"])
    assert tls.pairs(base64.b64encode(old.getvalue())) == certs
    print("ok   both backup formats yield only active certificate and key data")
    (archive / "privkey1.pem").write_bytes((archive / "ca.key").read_bytes())
    try:
        tls.pairs(tls.export()["letsencrypt"])
        raise AssertionError("accepted mismatched key")
    except ValueError:
        print("ok   mismatched key refused")
    tls.ROOT = work / "destination"
    tls.restore(certs, payload["never_block"])
    assert not (tls.ROOT / "renewal-hooks").exists()
    assert (tls.ROOT / "live" / name / "privkey.pem").stat().st_mode & 0o077 == 0
    assert (tls.ROOT / "live" / name / "cert.pem").read_bytes() == (archive / "cert1.pem").read_bytes()
    assert tls.pairs(tls.export()["letsencrypt"]) == certs
    print("ok   restored certificate, private key permissions and local renewal policy")
    if shutil.which("certbot"):
        out = subprocess.run(["certbot", "certificates", "--config-dir", str(tls.ROOT), "--work-dir", str(work / "var"),
                              "--logs-dir", str(work / "log")], text=True, capture_output=True, check=True)
        assert name in out.stdout and "invalid" not in out.stdout.lower(), out.stdout
        print("ok   Certbot recognises the restored lineage")
