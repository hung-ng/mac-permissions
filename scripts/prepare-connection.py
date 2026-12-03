#!/usr/bin/env python3
"""Export a private pinned-TLS connection profile for the owner's MacBook."""
import argparse
import base64
import contextlib
import ctypes
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "client"))
from api import Client

RENAME_EXCL = 0x00000004
PROFILE_FILENAME = "Mini Connection.macpermissions"


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(data)


@contextlib.contextmanager
def private_export_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError(f"{path.name} must be a private regular file owned by you")
        if not 0 < info.st_size <= 65536:
            raise ValueError(f"{path.name} must be between 1 and 65536 bytes")
        yield file


def read_private_export_file(path):
    with private_export_file(path) as file:
        data = file.read(65537)
    if not data or len(data) > 65536:
        raise ValueError(f"{path.name} must be between 1 and 65536 bytes")
    return data


def bridge_certificate(identity_path, password):
    error = "Cannot read the existing bridge TLS identity. Export a new connection."
    try:
        with private_export_file(pathlib.Path(identity_path)) as identity:
            fd = identity.fileno()
            certificate = subprocess.run(
                ["/usr/bin/openssl", "pkcs12", "-in", f"/dev/fd/{fd}", "-nokeys", "-clcerts", "-passin", "stdin"],
                input=password.encode() + b"\n", pass_fds=(fd,), capture_output=True, timeout=15,
            )
    except OSError as cause:
        raise ValueError(error) from cause
    if certificate.returncode:
        raise ValueError(error)
    der = subprocess.run(["/usr/bin/openssl", "x509", "-outform", "DER"],
                         input=certificate.stdout, capture_output=True, timeout=15)
    if der.returncode:
        raise ValueError("Cannot read the existing bridge TLS certificate. Export a new connection.")
    return der.stdout


def authenticated_helper(state, helper_port):
    client = Client(f"http://127.0.0.1:{helper_port}", str(pathlib.Path(state) / "owner.token"))
    status = client.call("GET", "/v1/status")
    client.call("GET", "/v1/requests?limit=1")
    helper = status.get("helper")
    fingerprint = helper.get("sha256") if isinstance(helper, dict) else None
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("The helper did not report a valid SHA-256 identity")
    return fingerprint, client.token


def publish_export(staging, output):
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(os.fsencode(staging), os.fsencode(output), RENAME_EXCL) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), output)


def tailscale_self():
    executable = shutil.which("tailscale") or "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    result = subprocess.run([executable, "status", "--json"], capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise RuntimeError("Tailscale status failed: " + result.stderr[:300])
    value = json.loads(result.stdout)
    if value.get("BackendState") != "Running":
        raise RuntimeError("Connect Tailscale on the mini before exporting a profile")
    own = value.get("Self", {})
    address = next((ip for ip in own.get("TailscaleIPs", []) if ":" not in ip), None)
    if not address:
        raise RuntimeError("The mini has no Tailscale IPv4 address")
    return address, own.get("DNSName", "").rstrip("."), own.get("HostName", "Mac mini")


def prepare(output, state, bind, hosts, name, port, helper_port, helper_sha=None, owner_token=None):
    ipaddress.IPv4Address(bind)
    if not 1024 < port <= 65535 or not 1024 < helper_port <= 65535:
        raise ValueError("Ports must be between 1025 and 65535")
    names = list(dict.fromkeys([bind] + hosts))
    san = []
    for host in names:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?", host):
                raise ValueError("Invalid certificate host")
            san.append("DNS:" + host)
        else:
            san.append("IP:" + host)
    output = pathlib.Path(output).absolute()
    if os.path.lexists(output):
        raise ValueError("A connection already exists here. Reuse it, or choose a new private output directory to rotate identity.")
    if helper_sha is None:
        helper_sha, owner_token = authenticated_helper(state, helper_port)
    config_path = output / "bridge.json"
    profile_path = output / PROFILE_FILENAME
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".mac-permissions-export-", dir=output.parent) as temporary:
        work = pathlib.Path(temporary)
        work.chmod(0o700)
        staging = work / "connection"
        staging.mkdir(mode=0o700)
        staging.chmod(0o700)
        certificate_config = work / "certificate.conf"
        private_write(certificate_config, (
            "[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=extensions\n"
            "[subject]\nCN=" + bind + "\n[extensions]\nsubjectAltName=" + ",".join(san) +
            "\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n"
            "extendedKeyUsage=serverAuth\n"
        ).encode())
        key = work / "server.key"
        certificate, der, identity = (staging / filename for filename in ("server.pem", "server.der", "identity.p12"))
        password = secrets.token_hex(24)
        password_file = work / "identity-password.txt"
        private_write(password_file, password.encode())
        subprocess.run(
            ["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90",
             "-config", str(certificate_config), "-keyout", str(key), "-out", str(certificate)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        key.chmod(0o600)
        certificate.chmod(0o600)
        subprocess.run(
            ["/usr/bin/openssl", "x509", "-in", str(certificate), "-outform", "DER", "-out", str(der)], check=True,
        )
        der.chmod(0o600)
        subprocess.run(
            ["/usr/bin/openssl", "pkcs12", "-export", "-inkey", str(key), "-in", str(certificate),
             "-out", str(identity), "-passout", "file:" + str(password_file)], check=True,
        )
        identity.chmod(0o600)
        key.unlink()
        password_file.unlink()
        certificate_config.unlink()

        der_bytes = der.read_bytes()
        fingerprint = hashlib.sha256(der_bytes).hexdigest()
        profile_id = str(uuid.uuid4())
        bridge = dict(version=1, bind=bind, hosts=names, port=port, helperPort=helper_port,
            identityPath=str(output / identity.name), identityPassword=password, profileID=profile_id)
        profile = dict(version=1, name=name, profileID=profile_id, endpoint="https://" + bind + ":" + str(port),
            ownerToken=owner_token, certificateDER=base64.b64encode(der_bytes).decode(),
            certificateSHA256=fingerprint, helperSHA256=helper_sha)
        private_write(staging / config_path.name, json.dumps(bridge, indent=2).encode())
        private_write(staging / profile_path.name, json.dumps(profile, indent=2).encode())
        publish_export(staging, output)
    return config_path, profile_path, fingerprint


def refresh_profile(output, state):
    output = pathlib.Path(output).absolute()
    info = output.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("The export directory must be private and owned by you")

    config_path = output / "bridge.json"
    profile_path = output / PROFILE_FILENAME
    bridge = json.loads(read_private_export_file(config_path))
    profile = json.loads(read_private_export_file(profile_path))
    mismatch = "The existing bridge and profile disagree. Export a new connection."
    if not isinstance(bridge, dict) or not isinstance(profile, dict):
        raise ValueError(mismatch)
    bind, port, helper_port = (bridge.get(field) for field in ("bind", "port", "helperPort"))
    if not isinstance(bind, str) or any(type(value) is not int or not 1024 < value <= 65535 for value in (port, helper_port)):
        raise ValueError(mismatch)
    hosts = bridge.get("hosts")
    if not isinstance(hosts, list) or not all(isinstance(host, str) for host in hosts) or bind not in hosts:
        raise ValueError(mismatch)
    identity_path, password = bridge.get("identityPath"), bridge.get("identityPassword")
    if not isinstance(identity_path, str) or not isinstance(password, str) or "\n" in password or "\r" in password:
        raise ValueError(mismatch)
    if bridge.get("version") != 1 or profile.get("version") != 1 or profile.get("profileID") != bridge.get("profileID"):
        raise ValueError(mismatch)
    try:
        uuid.UUID(profile["profileID"])
        endpoint = f"https://{ipaddress.IPv4Address(bind)}:{port}"
        der = base64.b64decode(profile["certificateDER"], validate=True)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise ValueError(mismatch) from error
    certificate_sha = hashlib.sha256(der).hexdigest()
    if (profile.get("endpoint") != endpoint or profile.get("certificateSHA256") != certificate_sha
            or read_private_export_file(output / "server.der") != der):
        raise ValueError(mismatch)
    expiry = subprocess.run(["/usr/bin/openssl", "x509", "-inform", "DER", "-checkend", "0", "-noout"],
                            input=der, capture_output=True, timeout=15)
    if expiry.returncode:
        raise ValueError("The existing bridge certificate is invalid or expired. Export a new connection.")
    if bridge_certificate(identity_path, password) != der:
        raise ValueError(mismatch)

    helper_sha, token = authenticated_helper(state, helper_port)
    profile.update(helperSHA256=helper_sha, ownerToken=token)
    with tempfile.TemporaryDirectory(prefix=".mac-permissions-refresh-", dir=output) as temporary:
        staging = pathlib.Path(temporary) / PROFILE_FILENAME
        private_write(staging, json.dumps(profile, indent=2).encode())
        staging.replace(profile_path)
    return config_path, profile_path, certificate_sha


def main():
    parser = argparse.ArgumentParser()
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument("--tailscale", action="store_true")
    operation.add_argument("--refresh-profile", action="store_true",
                           help="Refresh the owner profile in --output from the helper in --state-dir using existing bridge settings")
    parser.add_argument("--bind", default="127.0.0.1", help="IPv4 address for a new export")
    parser.add_argument("--host", action="append", default=[], help="Additional certificate host for a new export")
    parser.add_argument("--name", default="Mac mini", help="Display name for a new export")
    parser.add_argument("--port", type=int, default=43189, help="Bridge port for a new export")
    parser.add_argument("--helper-port", type=int, default=43187, help="Local helper port for a new export")
    parser.add_argument("--state-dir", type=pathlib.Path, default=ROOT / "build/runtime")
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "build/private-connection")
    args = parser.parse_args()
    if args.tailscale:
        args.bind, dns, args.name = tailscale_self()
        if dns:
            args.host.append(dns)
    if args.refresh_profile:
        config, profile, fingerprint = refresh_profile(args.output, args.state_dir)
    else:
        config, profile, fingerprint = prepare(args.output, args.state_dir, args.bind, args.host, args.name, args.port, args.helper_port)
    print("Bridge configuration: " + str(config))
    print("Private MacBook connection file: " + str(profile))
    print("Certificate SHA-256: " + fingerprint)
    print("Transfer the connection file privately. It contains the owner credential; it is not an app download.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
