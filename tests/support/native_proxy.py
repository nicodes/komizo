"""Verify the independently published Caddy companion used by Komizo's hosts."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile

from native_host_packages import decode, digest

BASELINE = Path(__file__).resolve().parents[1] / "fixtures/native_host/baseline.json"
PLATFORMS = {"Linux/x86_64": ("linux/amd64", 62), "Linux/arm64": ("linux/arm64", 183)}
MAX_ARCHIVE = 96 << 20
MAX_BINARY = 256 << 20


def expected(platform):
    architecture, _ = PLATFORMS[platform]
    baseline = decode(BASELINE.read_bytes())
    version = baseline["caddy_version"]
    pin = baseline["proxy_release"][architecture]
    archive = f"caddy_{version}_{architecture.replace('/', '_')}.tar.gz"
    if pin["source_url"] != f"https://github.com/caddyserver/caddy/releases/download/v{version}/{archive}":
        raise ValueError("The proxy URL does not select the reviewed Caddy release")
    return {"kind": "komizo.proxy-download", "version": 1, "platform": architecture,
            "caddy_version": version, **pin}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def output(root, platform):
    if platform not in PLATFORMS:
        raise ValueError("The Caddy pin requires a supported Linux architecture")
    path = root.resolve(strict=True) / ".artifacts" / "native-proxy" / ("caddy_" + platform.replace("/", "_"))
    if any(item.is_symlink() for item in (path, *path.parents)):
        raise ValueError("Native proxy paths must stay inside the checkout without symlinks")
    return path


def read_regular(path, maximum):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= maximum:
            raise ValueError("Expected bounded regular native proxy file")
        body = source.read(maximum + 1)
        after = path.lstat()
        if (len(body) != before.st_size
                or (after.st_dev, after.st_ino, after.st_ctime_ns)
                != (before.st_dev, before.st_ino, before.st_ctime_ns)):
            raise ValueError("The native proxy file changed during verification")
        return body, before.st_mode


def elf(body, platform):
    _, machine = PLATFORMS[platform]
    if (len(body) < 64 or body[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(body[16:18], "little") not in {2, 3}
            or int.from_bytes(body[18:20], "little") != machine):
        raise ValueError("The native proxy executable has the wrong Linux ELF architecture")
    offset = int.from_bytes(body[32:40], "little")
    entry_size = int.from_bytes(body[54:56], "little")
    count = int.from_bytes(body[56:58], "little")
    if not 1 <= count <= 4096 or entry_size != 56 or offset < 64 or offset + entry_size * count > len(body):
        raise ValueError("The native proxy needs a bounded ordinary ELF program table")
    for start in range(offset, offset + entry_size * count, entry_size):
        if int.from_bytes(body[start:start + 4], "little") == 3:
            raise ValueError("The native proxy may not require a host ELF interpreter")


def verify(root, platform):
    path = output(root, platform)
    body, mode = read_regular(path, MAX_BINARY)
    receipt, _ = read_regular(path.with_suffix(".json"), 32768)
    reviewed = expected(platform)
    if (decode(receipt) != reviewed or receipt != canonical(reviewed)
            or "sha256:" + digest(body) != reviewed["binary_sha256"]):
        raise ValueError("The native proxy bytes or source receipt differ from their pins")
    if mode & 0o022 or not mode & 0o111:
        raise ValueError("Expected a protected native proxy executable")
    elf(body, platform)
    return path


def fetch(root, platform):
    try:
        return verify(root, platform)
    except (OSError, ValueError):
        pass
    path = output(root, platform)
    reviewed = expected(platform)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix=".download-", dir=path.parent) as directory:
        staging = Path(directory)
        archive = staging / "caddy.tar.gz"
        subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location",
                        "--proto", "=https", "--proto-redir", "=https",
                        "--connect-timeout", "30", "--max-time", "300", "--max-filesize", str(MAX_ARCHIVE),
                        "--output", archive, reviewed["source_url"]], check=True, timeout=310)
        raw, _ = read_regular(archive, MAX_ARCHIVE)
        if "sha256:" + digest(raw) != reviewed["archive_sha256"]:
            raise ValueError("The Caddy archive differs from its reviewed bytes")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as bundle:
            members = [member for member in bundle if member.name in {"caddy", "./caddy"}]
            if len(members) != 1 or not members[0].isreg() or not 0 < members[0].size <= MAX_BINARY:
                raise ValueError("The Caddy archive must contain one bounded ordinary executable")
            with bundle.extractfile(members[0]) as source:
                body = source.read()
        if "sha256:" + hashlib.sha256(body).hexdigest() != reviewed["binary_sha256"]:
            raise ValueError("The native proxy executable differs from its pin")
        elf(body, platform)
        staged = staging / "caddy"
        staged.write_bytes(body)
        staged.chmod(0o755)
        receipt = staging / "caddy.json"
        receipt.write_bytes(canonical(reviewed))
        staged.replace(path)
        receipt.replace(path.with_suffix(".json"))
    return verify(root, platform)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("fetch", "verify"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    args = parser.parse_args()
    command = fetch if args.operation == "fetch" else verify
    print(command(args.root, args.platform))
