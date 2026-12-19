"""Release tests use a small synthetic tree and no compiler or container."""
import hashlib
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from scripts import package


def elf(machine):
    data = bytearray(128)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", data, 16, 2, machine, 1)
    struct.pack_into("<H", data, 52, 64)
    return data


class PackageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        names = package.ROOT_FILES | {"cmd/canary/main.go", "scripts/build-linux.sh"}
        for name in names:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture")
        digest = hashlib.sha256(b"fixture").hexdigest()
        self.manifest = self.root / package.MANIFEST
        self.manifest.write_text(json.dumps(dict.fromkeys(names, digest)))

    def test_version_reaches_linker_flags(self):
        with patch.dict("os.environ", {"CANARY_VERSION": "v0.1.0"}):
            self.assertEqual(package.ldflags(), "-s -w -X main.version=v0.1.0")
        with patch.dict("os.environ", {"CANARY_VERSION": ""}):
            self.assertTrue(package.ldflags().endswith("main.version=dev"))
        for bad in ("0.1.0", "v1", "v1.0.0 -X main.x=y", "v1.0.0;rm"):
            with patch.dict("os.environ", {"CANARY_VERSION": bad}), self.assertRaises(ValueError):
                package.ldflags()

    def test_git_uses_only_committed_blobs(self):
        (self.root / "cmd/canary/local.go").write_bytes(b"untracked")
        tree = b"100644 blob abcd\tcmd/canary/main.go\0"
        with patch("subprocess.check_output", side_effect=[b"rev", b"", b"", tree, b"committed"]):
            self.assertEqual(list(package.git_files(self.root)), [("cmd/canary/main.go", b"committed")])

    def test_git_rejects_dirty_staged_and_link(self):
        link = b"120000 blob abcd\tcmd/canary/main.go\0"
        for replies in ([b"rev", b"dirty"], [b"rev", b"", b"staged"], [b"rev", b"", b"", link]):
            with patch("subprocess.check_output", side_effect=replies), self.assertRaises(ValueError):
                list(package.git_files(self.root))

    def test_archive_rejects_symlink_tampering_and_unsafe_names(self):
        path = self.root / "README.md"
        path.write_text("changed")
        with self.assertRaises(ValueError):
            list(package.archive_files(self.root))
        path.unlink()
        path.symlink_to("OPERATIONS.md")
        with self.assertRaises(ValueError):
            list(package.archive_files(self.root))
        for name in (".", "../main.go", "cmd/../main.go", "/cmd/main.go", "scripts/.env.local.py"):
            self.manifest.write_text(json.dumps({name: "bad"}))
            with self.assertRaisesRegex(ValueError, "manifest path"):
                list(package.archive_files(self.root))

    def test_elf_validation(self):
        path = self.root / "canary"
        for data in (b"", b"\x7fELF" + bytes(100), elf(183), elf(62)[:64]):
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                package.check_elf(path, "amd64")

    @patch.object(package, "licenses", return_value=[])
    def test_publish_and_failed_update(self, _):
        (self.root / "cmd/canary/local.go").write_text("untracked")

        def build(src, out, docker):
            self.assertFalse((src / "cmd/canary/local.go").exists())
            for arch, machine in package.MACHINES.items():
                (out / ("canary-linux-" + arch)).write_bytes(elf(machine))

        with patch.object(package, "build", build):
            package.release(self.root)
        dist = self.root / "dist"
        generation = dist.resolve()
        sums = (dist / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(sums), 5)
        for line in sums:
            digest, name = line.split()
            self.assertEqual(digest, hashlib.sha256((dist / name).read_bytes()).hexdigest())
        with tarfile.open(dist / "canary-guard-source.tar.gz") as tar:
            self.assertIn("canary-guard/" + package.MANIFEST, tar.getnames())
            self.assertNotIn("canary-guard/cmd/canary/local.go", tar.getnames())

        def broken_build(src, out, docker):
            build(src, out, docker)
            (out / "canary-linux-arm64").write_bytes(b"truncated")

        with patch.object(package, "build", broken_build), self.assertRaises(ValueError):
            package.release(self.root)
        self.assertEqual(dist.resolve(), generation)
        self.assertEqual((dist / "SHA256SUMS").read_text().splitlines(), sums)
        self.assertEqual(list(self.root.glob(".canary-release-*")), [generation])
        with patch.object(package, "build", build):
            package.release(self.root)
        self.assertNotEqual(dist.resolve(), generation)
        self.assertFalse(generation.exists())

    def test_existing_directory_untouched(self):
        dist = self.root / "dist"
        dist.mkdir()
        (dist / "old").write_bytes(b"prior release")
        with self.assertRaises(ValueError):
            package.release(self.root)
        self.assertEqual((dist / "old").read_bytes(), b"prior release")
