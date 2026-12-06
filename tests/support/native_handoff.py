"""Bind a native platform handoff to the exact checkout and payload bytes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess


ROOT = Path(__file__).resolve().parents[2]
PLATFORMS = ("Linux_x86_64", "Linux_arm64", "Darwin_x86_64", "Darwin_arm64")
MANIFEST = "handoff.json"
LIMIT = 128 << 20


def checksum(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= LIMIT:
        raise ValueError(f"Native handoff member is not a bounded regular file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source():
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Expected an exact native checkout revision")
    return revision


def members(platform):
    archive = f"komizo_{platform}.tar.gz"
    paths = {archive: ROOT / "dist" / archive}
    if platform.startswith("Linux_"):
        host = f"komizo-box_{platform}"
        proxy = f"caddy_{platform}"
        paths.update({
            host: ROOT / ".artifacts/native-host" / host,
            f"{host}.json": ROOT / ".artifacts/native-host" / f"{host}.json",
            proxy: ROOT / ".artifacts/native-proxy" / proxy,
            f"{proxy}.json": ROOT / ".artifacts/native-proxy" / f"{proxy}.json",
        })
    return paths


def identity(platform, tag, digests):
    return {"schema": 1, "source": source(), "tag": tag, "platform": platform, "files": digests}


def stage(platform, tag, output):
    paths = members(platform)
    output.mkdir(parents=True, exist_ok=False)
    for name, path in paths.items():
        if name.startswith("komizo-box_") and name.endswith(".json"):
            platform_name = platform.replace("_", "/", 1)
            host = paths[name.removesuffix(".json")]
            value = {"schema": 1, "source": source(), "version": tag.removeprefix("v"),
                     "kind": "host", "platform": platform_name, "dependencies": {}, "sha256": checksum(host)}
            (output / name).write_text(json.dumps(value, sort_keys=True) + "\n")
        else:
            checksum(path)
            shutil.copyfile(path, output / name)
    digests = {name: checksum(output / name) for name in paths}
    (output / MANIFEST).write_text(json.dumps(identity(platform, tag, digests), sort_keys=True) + "\n")


def verify(platform, tag, directory):
    paths = members(platform)
    if directory.is_symlink() or set(path.name for path in directory.iterdir()) != {MANIFEST, *paths}:
        raise ValueError("Native handoff inventory differs from the declared platform")
    info = (directory / MANIFEST).lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 8192:
        raise ValueError("Native handoff requires a bounded regular manifest")
    manifest = json.loads((directory / MANIFEST).read_text())
    digests = {name: checksum(directory / name) for name in paths}
    if manifest != identity(platform, tag, digests):
        raise ValueError("Native handoff differs from its source, platform, or admitted bytes")
    return paths


def restore_host(tag, directory):
    platform = "Linux_x86_64"
    for name, output in verify(platform, tag, directory).items():
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(directory / name, output)
        if not name.endswith((".json", ".tar.gz")):
            output.chmod(0o755)
    from tarfile import open as open_tar
    archive = ROOT / "dist/komizo_Linux_x86_64.tar.gz"
    binary = ROOT / ".artifacts/build/komizo"
    binary.parent.mkdir(parents=True, exist_ok=True)
    with open_tar(archive, "r:gz") as package:
        members = package.getmembers()
        if {entry.name for entry in members} != {"komizo", "README.md", "LICENSE"} or len(members) != 3:
            raise ValueError("Native CLI archive has unexpected files")
        command = package.getmember("komizo")
        if not command.isfile() or not 1 <= command.size <= LIMIT:
            raise ValueError("Native CLI archive lacks a bounded regular executable")
        with package.extractfile(command) as stream, binary.open("wb") as target:
            shutil.copyfileobj(stream, target)
    binary.chmod(0o755)


def assemble(tag, directory, output):
    if set(path.name for path in directory.iterdir()) != {"native-" + platform for platform in PLATFORMS}:
        raise ValueError("Four platform handoffs are required")
    output.mkdir(parents=True, exist_ok=False)
    for platform in PLATFORMS:
        inputs = directory / ("native-" + platform)
        for name in verify(platform, tag, inputs):
            shutil.copyfile(inputs / name, output / name)
    lines = [f"{checksum(path)}  {path.name}\n" for path in sorted(output.iterdir())]
    (output / "checksums.txt").write_text("".join(lines))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    staging = sub.add_parser("stage")
    staging.add_argument("platform", choices=PLATFORMS)
    staging.add_argument("tag")
    staging.add_argument("output", type=Path)
    restore = sub.add_parser("restore-host")
    restore.add_argument("tag")
    restore.add_argument("directory", type=Path)
    assembly = sub.add_parser("assemble")
    assembly.add_argument("tag")
    assembly.add_argument("directory", type=Path)
    assembly.add_argument("output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"dev|v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", args.tag):
        raise ValueError("Expected the development identity or a stable native release tag")
    if args.operation == "stage":
        stage(args.platform, args.tag, args.output)
    elif args.operation == "restore-host":
        restore_host(args.tag, args.directory)
    else:
        assemble(args.tag, args.directory, args.output)


if __name__ == "__main__":
    main()
