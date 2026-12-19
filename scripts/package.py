"""Build and publish one complete release from a clean Git or source archive snapshot."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile

MANIFEST = "SOURCE_MANIFEST.json"
MACHINES = {"amd64": 62, "arm64": 183}
ROOT_FILES = {"README.md", "OPERATIONS.md", "go.mod", "go.sum", "Makefile", ".gitignore", "Dockerfile"}
SUFFIXES = {"cmd": {".go"}, "internal": {".go"}, "scripts": {".sh", ".py"},
            "tests": {".sh", ".py"}, "deploy": {".example", ".service"}}


def allowed(name):
    if name in ROOT_FILES or name in {"LICENSE", "SECURITY.md"}:
        return True
    path = Path(name)
    if not path.parts or str(path) != name or not re.fullmatch(r"[A-Za-z0-9_./-]+", name):
        return False
    return (all(not part.startswith(".") for part in path.parts) and
            path.suffix in SUFFIXES.get(path.parts[0], ()))


def git_files(root):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root)

    rev = git("rev-parse", "--verify", "HEAD").strip().decode()
    if git("diff", "--name-only", "-z", "--") or git("diff", "--cached", "--name-only", "-z", rev, "--"):
        raise ValueError("release requires a clean index and working tree")
    # Read immutable blobs, so untracked source files cannot enter the build.
    for row in git("ls-tree", "-rz", rev).split(b"\0"):
        if not row:
            continue
        meta, raw = row.split(b"\t", 1)
        mode, _, oid = meta.split()
        if mode not in (b"100644", b"100755"):
            raise ValueError("release rejects symlinks and submodules")
        name = raw.decode()
        if allowed(name):
            yield name, git("cat-file", "blob", oid.decode())


def archive_files(root):
    def read(name):
        path = root / name
        if not path.is_file() or path.resolve() != path:
            raise ValueError("source archive requires regular files without symlinks")
        return path.read_bytes()

    manifest = json.loads(read(MANIFEST))
    if not isinstance(manifest, dict):
        raise ValueError("invalid source manifest")
    for name, digest in manifest.items():
        if not allowed(name):
            raise ValueError("invalid source manifest path")
        data = read(name)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("source archive checksum mismatch")
        yield name, data


def snapshot(root, src):
    files = git_files(root) if (root / ".git").exists() else archive_files(root.resolve())
    hashes = {}
    for name, data in files:
        dest = src / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    if not ROOT_FILES.issubset(hashes):
        raise ValueError("incomplete release snapshot")
    (src / MANIFEST).write_text(json.dumps(hashes, sort_keys=True, indent=2) + "\n")
    return [(name, src / name) for name in [*hashes, MANIFEST]]


def ldflags():
    """Release version from CANARY_VERSION (a tag such as v0.1.0), "dev" otherwise."""
    version = os.environ.get("CANARY_VERSION", "") or "dev"
    if not re.fullmatch(r"dev|v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?", version):
        raise ValueError("CANARY_VERSION must look like v1.2.3")
    return "-s -w -X main.version=" + version


def build(src, out, docker):
    if docker:
        subprocess.run(["sh", "scripts/build-linux.sh", "--snapshot", str(out)], cwd=src, check=True,
                       env=dict(os.environ, CANARY_LDFLAGS=ldflags()))
    else:
        for arch in MACHINES:
            env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0")
            subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                            "-ldflags=" + ldflags(), "-o", str(out / ("canary-linux-" + arch)),
                            "./cmd/canary"], cwd=src, env=env, check=True)


def check_elf(path, arch):
    with path.open("rb") as f:
        header = f.read(64)
    if (len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01" or
            header[16:24] != struct.pack("<HHI", 2, MACHINES[arch], 1) or
            header[52:54] != struct.pack("<H", 64) or path.stat().st_size <= 64):
        raise ValueError("invalid Linux ELF for " + arch)


def archive(output, entries):
    with output.open("wb") as stream:
        with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as tar:
                for dest, path in sorted(entries):
                    info = tarfile.TarInfo("canary-guard/" + dest)
                    info.mode = 0o755 if dest == "canary" or dest.endswith(".sh") else 0o644
                    data = path.read_bytes()
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))


def licenses(src):
    def go(*args):
        return subprocess.check_output(["go", *args], cwd=src, text=True).strip()

    goroot = Path(go("env", "GOROOT"))
    go_license = goroot / "LICENSE"
    if not go_license.exists() and goroot.name == "libexec":
        go_license = goroot.parent / "LICENSE"  # Homebrew
    yield "licenses/go/LICENSE", go_license
    requirements = json.loads(go("mod", "edit", "-json"))
    for dependency in requirements["Require"]:
        name = dependency["Path"]
        path = Path(go("list", "-mod=readonly", "-m", "-f", "{{.Dir}}", name))
        if not path.is_absolute():
            raise ValueError("missing dependency directory for " + name)
        files = [p for p in path.iterdir() if p.is_file() and
                 p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE"))]
        if not files:
            raise ValueError("missing license for " + name)
        for f in files:
            yield "licenses/" + name + "/" + f.name, f


def package(src, out, sources):
    common = [(name, path) for name, path in sources
              if name.endswith(".md") or name == "LICENSE" or name.startswith("deploy/")]
    common.extend(licenses(src))
    for arch in MACHINES:
        exe = out / ("canary-linux-" + arch)
        check_elf(exe, arch)
        archive(out / ("canary-guard-linux-" + arch + ".tar.gz"), common + [("canary", exe)])
    archive(out / "canary-guard-source.tar.gz", sources)
    artifacts = sorted(out.iterdir())
    with (out / "SHA256SUMS").open("w") as f:
        for path in artifacts:
            f.write(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name + "\n")


def release(root, docker=False):
    dist = root / "dist"
    if dist.exists() and not dist.is_symlink():
        raise ValueError("move the existing dist directory aside before publishing")
    old = os.readlink(dist) if dist.is_symlink() else ""
    with tempfile.TemporaryDirectory(dir=root, prefix=".canary-stage-") as work:
        src = Path(work) / "src"
        sources = snapshot(root, src)
        out = Path(tempfile.mkdtemp(dir=root, prefix=".canary-release-"))
        try:
            build(src, out, docker)
            package(src, out, sources)
            next_link = Path(work) / "next"
            next_link.symlink_to(out.name)
            next_link.replace(dist)
        except Exception:
            shutil.rmtree(out)
            raise
    # Only retire a previous release created by this publisher.
    if re.fullmatch(r"\.canary-release-[a-z0-9_]{8}", old):
        previous = root / old
        try:
            if not previous.is_symlink() and set(os.listdir(previous)) == set(os.listdir(out)):
                shutil.rmtree(previous)
        except OSError:
            pass  # The release is live. A leftover generation is safe to keep.


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker", action="store_true")
    os.environ.update(GOWORK="off", GOFLAGS="")
    os.umask(0o022)  # Files in the private snapshot must be readable by the build container.
    try:
        release(Path(__file__).resolve().parents[1], parser.parse_args().docker)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        raise SystemExit(f"release failed: {err}")
