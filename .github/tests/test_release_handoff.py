import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/release_handoff.py"
SPEC = importlib.util.spec_from_file_location("release_handoff", SCRIPT)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseHandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_manifest_covers_nested_hidden_and_changed_inputs(self):
        payload = {"kms-daemon", "deploy/config.toml", "NOTICE"}
        for name in payload:
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(name, encoding="utf-8")
        checksum_path = self.root / release.SUMS
        original = release.manifest(self.root, payload)
        checksum_path.write_bytes(original)
        release.exact_files(self.root, payload | {release.SUMS})
        release.verify_manifest(self.root, payload)

        extra = self.root / "deploy/.leftover"
        extra.write_text("unexpected", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unexpected or non-regular"):
            release.exact_files(self.root, payload | {release.SUMS})
        extra.unlink()

        checksum_path.write_bytes(original + original.splitlines(keepends=True)[0])
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            release.verify_manifest(self.root, payload)
        checksum_path.write_bytes(original)
        config = self.root / "deploy/config.toml"
        config.write_text("modified", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            release.verify_manifest(self.root, payload)
        config.unlink()
        with self.assertRaisesRegex(ValueError, "missing files"):
            release.exact_files(self.root, payload | {release.SUMS})

    def test_duplicate_json_keys_are_rejected(self):
        path = self.root / "duplicated.json"
        path.write_text('{"version": 1, "version": 2}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key version"):
            release.read_json(path)

    def test_sbom_identity_target_and_dependency_graph(self):
        class SchemaAccepted:
            def iter_errors(self, _):
                return iter(())

        path = self.root / "sbom.json"
        target = release.PROFILES["linux-x64"][0]
        locked = {("kms-daemon", "1"): {}, ("aws-lc-fips-sys", "1"): {}, ("tss-esapi", "1"): {}}
        root_ref = "path+file:///kms-daemon#1"
        document = {
            "specVersion": "1.3",
            "serialNumber": "fixture",
            "metadata": {
                "component": {"type": "application", "name": "kms-daemon", "version": "1", "bom-ref": root_ref},
                "properties": [{"name": "cdx:rustc:sbom:target:triple", "value": target}],
            },
            "components": [
                {"name": "aws-lc-fips-sys", "version": "1", "bom-ref": "fips"},
                {"name": "tss-esapi", "version": "1", "bom-ref": "tpm"},
            ],
            "dependencies": [
                {"ref": root_ref, "dependsOn": ["fips", "tpm"]},
                {"ref": "fips"},
                {"ref": "tpm"},
            ],
        }

        def validate(fixture, binary="kms-daemon"):
            path.write_text(json.dumps(fixture), encoding="utf-8")
            return release.validate_sbom(path, SchemaAccepted(), locked, "linux-x64", binary)

        self.assertEqual(validate(document)[0], {("aws-lc-fips-sys", "1"), ("tss-esapi", "1")})
        with self.assertRaisesRegex(ValueError, "binary identity"):
            validate(document, binary="kms-cli")
        wrong_target = copy.deepcopy(document)
        wrong_target["metadata"]["properties"][0]["value"] = release.PROFILES["windows-x64"][0]
        with self.assertRaisesRegex(ValueError, "binary target"):
            validate(wrong_target)
        wrong_graph = copy.deepcopy(document)
        wrong_graph["dependencies"][0]["dependsOn"].remove("tpm")
        with self.assertRaisesRegex(ValueError, "unreachable"):
            validate(wrong_graph)

    def test_require_release_profiles_and_matching_binary_architecture(self):
        locked = {("aws-lc-fips-sys", "1.2.3"): {}}
        payload = release.bundle_files(locked)
        self.assertEqual(len(payload), 44)
        for profile in release.PROFILES:
            self.assertIn(f"{profile}/LOCAL-IPC.md", payload)
        for profile in ("linux-x64", "linux-arm64"):
            self.assertIn(f"{profile}/deploy-linux/cryptographic-capabilities.md", payload)
        self.assertEqual(sum(name.endswith(".cdx.json") for name in payload), 6)
        self.assertEqual(len(release.windows_files(locked)), 3)
        profile_headers = {
            "linux-x64": (b"\x7fELF\x02\x01\x01", 18, 62),
            "linux-arm64": (b"\x7fELF\x02\x01\x01", 18, 183),
            "windows-x64": (b"MZ", 68, 0x8664),
            # Paused with the Windows ARM64 FIPS release profile.
            # "windows-arm64": (b"MZ", 68, 0xaa64),
        }
        self.assertEqual(set(release.PROFILES), set(profile_headers))
        file = self.root / "binary"
        for profile, (magic, offset, machine) in profile_headers.items():
            with self.subTest(profile=profile):
                header = bytearray(90)
                header[:len(magic)] = magic
                header[offset:offset + 2] = machine.to_bytes(2, "little")
                if offset == 68:
                    header[60] = 64
                    header[64:68] = b"PE\0\0"
                    header[88:90] = b"\x0b\x02"
                file.write_bytes(header)
                release.verify_binary_target(file, profile)
                for other in profile_headers.keys() - {profile}:
                    with self.assertRaisesRegex(ValueError, "wrong executable format or architecture"):
                        release.verify_binary_target(file, other)

    def test_windows_smoke_passes_the_daemon_account_sid_to_the_cli(self):
        sid = "S-1-5-21-123-456-789-1010"
        locked = {("aws-lc-fips-sys", "1.2.3"): {}}

        def complete(command, **_):
            if command[-1] == "status":
                return subprocess.CompletedProcess(command, 1, '{"lifecycle":"sealed"}')
            return subprocess.CompletedProcess(command, 0)

        with (
            patch.object(release, "exact_files"),
            patch.object(release, "verify_binary_target"),
            patch.object(release.subprocess, "run", side_effect=complete) as run,
            patch.object(release.subprocess, "check_output", side_effect=["fips=true", f'"runner","{sid}"']),
            patch.object(release.subprocess, "Popen") as popen,
        ):
            popen.return_value.__enter__.return_value.poll.return_value = None
            release.smoke(self.root, self.root, "windows-x64", locked)

        status = run.call_args.args[0]
        self.assertEqual(status[0], (self.root / "kms-cli.exe").resolve())
        self.assertEqual(status[1], "--socket")
        self.assertTrue(status[2].startswith(r"\\.\pipe\rust-kms-"))
        self.assertEqual(status[3:], ["--windows-server-sid", sid, "status"])

    def test_each_target_archive_contains_its_own_payload(self):
        bundle, output = self.root / "bundle", self.root / "packages"
        locked = {("aws-lc-fips-sys", "1.2.3"): {}}
        for name in release.bundle_files(locked):
            path = bundle / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name, encoding="utf-8")
        for profile in release.PROFILES:
            if release.is_linux(profile):
                (bundle / profile / "kms-daemon").chmod(0o755)
        release.package_profiles(bundle, output)

        names = set()
        for profile, (target, _) in release.PROFILES.items():
            if release.is_linux(profile):
                archive = f"rust-kms-{target}.tar.gz"
                with tarfile.open(output / archive) as package:
                    files = {member.name.removeprefix("./"): member for member in package if member.isfile()}
                    self.assertEqual(files.keys(), release.profile_files(profile, locked))
                    self.assertEqual(files["kms-daemon"].mode & 0o111, 0o111)
                    self.assertEqual(package.extractfile(files["kms-daemon"]).read(),
                                     f"{profile}/kms-daemon".encode())
            else:
                archive = f"rust-kms-{target}.zip"
                with zipfile.ZipFile(output / archive) as package:
                    files = {member.filename for member in package.infolist() if not member.is_dir()}
                    self.assertEqual(files, release.profile_files(profile, locked))
                    self.assertEqual(package.read("kms-daemon.exe"), f"{profile}/kms-daemon.exe".encode())
            names.add(archive)
        release.exact_files(output, names | {release.SUMS})
        release.verify_manifest(output, names)

    def test_final_manifest_uses_signed_pe_bytes_and_preserves_other_files(self):
        unsigned = self.root / "unsigned"
        candidate = self.root / "candidate"
        locked = {("aws-lc-fips-sys", "1.2.3"): {}}
        pe_files = release.windows_files(locked)
        names = pe_files | {"linux-x64/NOTICE"}
        for name in names:
            path = unsigned / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(name, encoding="utf-8")
        (unsigned / release.SUMS).write_bytes(release.manifest(unsigned, names))
        shutil.copytree(unsigned, candidate)

        with patch.object(release, "validate_bundle", return_value=names), patch.object(
            release, "verify_windows"
        ) as verify:
            def finalize():
                release.finalize(self.root, candidate, unsigned, None, locked, "commit", "pin")

            with self.assertRaisesRegex(ValueError, "unexpected signing-stage change"):
                finalize()
            for name in pe_files:
                with (candidate / name).open("ab") as stream:
                    stream.write(b"synthetic signing change")
            notice = candidate / "linux-x64/NOTICE"
            notice.write_text("unexpected change", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unexpected signing-stage change: linux-x64/NOTICE"):
                finalize()
            shutil.copyfile(unsigned / "linux-x64/NOTICE", notice)
            self.assertFalse(verify.called)
            finalize()
            verify.assert_called_once_with(candidate, locked, "pin")

        self.assertNotEqual((unsigned / release.SUMS).read_bytes(), (candidate / release.SUMS).read_bytes())
        release.verify_manifest(candidate, names)


if __name__ == "__main__":
    unittest.main()
