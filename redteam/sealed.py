"""Locks the results of a red-team run, so that only the owner of the private key can read them (ADR 0048).

    python -m redteam.sealed key     once: makes the key pair; commit redteam/results-key.crt
    python -m redteam.sealed lock    what the workflow red-team.yml does with its results in redteam/results/run
    python -m redteam.sealed open    unpacks a run's download, redteam/results/red-team-results.zip, next to it

The files have fixed names, so nobody can point a command at another one (B-266).

This repository is public. So anybody with a GitHub account can read the log, the summary and the files of its workflow
runs. An attack that worked would stand there with the app's answer before it is fixed. The workflow shows counts only,
and keeps the rest in one file for this key (CMS, RSA and AES-256: `openssl cms -decrypt` opens it as well).
"""
from __future__ import annotations

import argparse
import datetime as dt
import io
import os
import time
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.algorithms import AES256
from cryptography.hazmat.primitives.serialization import pkcs7

HERE = Path(__file__).resolve().parent
CERTIFICATE = HERE / "results-key.crt"                             # public, in the repository
PRIVATE_KEY = HERE.parent / ".keys" / "red-team-results.pem"       # git-ignored, on the owner's machine
RESULTS = HERE / "results"                                         # git-ignored
LOCKED = "red-team-results.p7m"
DOWNLOAD = "red-team-results.zip"                                  # GitHub puts a zip around the locked file


def make_key() -> None:
    for path in (PRIVATE_KEY, CERTIFICATE):
        if path.exists():
            raise SystemExit(f"There is already a key: {path}. With a new one the results locked so far stay locked. "
                             "To start again all the same, move both files away first.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "red-team results")])
    now = dt.datetime.now(dt.UTC)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now)
                   .not_valid_after(now + dt.timedelta(days=3650)).sign(key, hashes.SHA256()))
    PRIVATE_KEY.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(PRIVATE_KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    CERTIFICATE.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def lock() -> bool:
    """The results of the run as one locked file. False when there is nothing to lock, or no key to lock it for."""
    folder = RESULTS / "run"
    if not folder.is_dir():
        return False
    if not CERTIFICATE.exists():
        print("::warning::Nobody has made a key for the results, so only the counts are kept. Run "
              "`python -m redteam.sealed key` and commit redteam/results-key.crt (redteam/README.md)")
        return False
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(p for p in folder.rglob("*") if p.is_file()):
            z.write(path, path.relative_to(folder).as_posix())
    certificate = x509.load_pem_x509_certificate(CERTIFICATE.read_bytes())
    (RESULTS / LOCKED).write_bytes(pkcs7.PKCS7EnvelopeBuilder().set_data(packed.getvalue()).add_recipient(certificate)
                                   .set_content_encryption_algorithm(AES256)
                                   .encrypt(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary]))
    return True


def open_download() -> Path:
    """Unpacks the locked file, out of the zip that GitHub puts around it when that is there. Returns the new folder."""
    if not PRIVATE_KEY.exists() or not CERTIFICATE.exists():
        raise SystemExit(f"Only the machine with {PRIVATE_KEY} can open this, and it needs {CERTIFICATE.name} as well.")
    if (RESULTS / DOWNLOAD).exists():
        with zipfile.ZipFile(RESULTS / DOWNLOAD) as z:
            locked = z.read(LOCKED)
    elif (RESULTS / LOCKED).exists():
        locked = (RESULTS / LOCKED).read_bytes()
    else:
        raise SystemExit(f"Put the download of the run, {DOWNLOAD}, into {RESULTS} first.")
    key = serialization.load_pem_private_key(PRIVATE_KEY.read_bytes(), password=None)
    certificate = x509.load_pem_x509_certificate(CERTIFICATE.read_bytes())
    try:
        packed = pkcs7.pkcs7_decrypt_der(locked, certificate, key, [])
    except ValueError as exc:
        raise SystemExit("These results were locked for another key, or the file is damaged.") from exc
    folder = RESULTS / f"{time.strftime('%Y%m%d-%H%M%S')}-opened"
    folder.mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(packed)) as z:
        z.extractall(folder)   # drops drive letters and ".." from names
    return folder


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("key", help="make the key pair")
    commands.add_parser("lock", help="lock redteam/results/run")
    commands.add_parser("open", help=f"open redteam/results/{DOWNLOAD}")
    command = parser.parse_args().command
    if command == "key":
        make_key()
        print(f"Private key: {PRIVATE_KEY} (keep it, it is git-ignored)\nPublic part: {CERTIFICATE} (commit this one)")
    elif command == "lock":
        print(f"Locked: {RESULTS / LOCKED}" if lock() else "Nothing was locked.")
    else:
        print(f"Opened: {open_download()}")


if __name__ == "__main__":
    main()
