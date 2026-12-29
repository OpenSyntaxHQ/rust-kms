import copy
import importlib.util
import json
from pathlib import Path
import shutil
import struct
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

PE_OPTIONAL = 0x80 + 24
PE_CHECKSUM = PE_OPTIONAL + 64
PE_CERTIFICATE_DIRECTORY = PE_OPTIONAL + 144
PE_SECTION = PE_OPTIONAL + 240
PE_CODE = 0x200


def synthetic_pe(payload):
    image = bytearray(0x400)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", image, 0x84, 0x8664, 1)
    struct.pack_into("<HH", image, 0x94, 240, 0x0022)
    struct.pack_into("<H", image, PE_OPTIONAL, 0x20B)
    struct.pack_into("<I", image, PE_OPTIONAL + 60, PE_CODE)
    struct.pack_into("<I", image, PE_OPTIONAL + 108, 16)
    image[PE_SECTION:PE_SECTION + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, PE_SECTION + 8, len(payload), 0x1000, 0x200, PE_CODE)
    image[PE_CODE:PE_CODE + len(payload)] = payload
    return bytes(image) + b"overlay"


def synthetic_signed_pe(unsigned, *, short_der=False):
    # Synthetic DER framing only. The native verifier is mocked by these tests.
    blob = b"\x30\x81\x83\x04\x81\x80" + bytes(128)
    if short_der:
        blob = b"\x30\x03\x02\x01\x01"
    padding = bytes(-len(unsigned) % 8)
    offset = len(unsigned) + len(padding)
    entry_size = 8 + len(blob)
    table_size = entry_size + (-entry_size % 8)
    recorded_size = entry_size if short_der else table_size
    signed = bytearray(unsigned + padding + struct.pack("<IHH", recorded_size, 0x200, 2)
                       + blob + bytes(table_size - entry_size))
    struct.pack_into("<I", signed, PE_CHECKSUM, 0x218A)
    struct.pack_into("<II", signed, PE_CERTIFICATE_DIRECTORY, offset, table_size)
    return signed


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
            patch.dict(release.os.environ, {"SystemRoot": str(self.root), "PSMODULEPATH": "pwsh7/Modules"}),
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
        powershell_home = self.root / "System32/WindowsPowerShell/v1.0"
        (acl_call,) = [call for call in run.call_args_list if call.args[0][0] == str(powershell_home / "powershell.exe")]
        module_paths = [value for key, value in acl_call.kwargs["env"].items() if key.upper() == "PSMODULEPATH"]
        self.assertEqual(module_paths, [str(powershell_home / "Modules")])
        self.assertEqual(acl_call.kwargs["env"]["KMS_RELEASE_SMOKE_SID"], sid)
        self.assertIn('SetSecurityDescriptorSddlForm("O:${sid}D:P(A;;FA;;;$sid)", $sections)', acl_call.args[0][-1])
        protected = json.loads(acl_call.kwargs["env"]["KMS_RELEASE_SMOKE_PATHS"])
        self.assertEqual([Path(path).name for path in protected], ["config.toml", "data", "custody"])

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

    def stage_finalization(self):
        self.repo = SCRIPT.parents[1]
        self.unsigned = self.root / "unsigned"
        self.candidate = self.root / "candidate"
        self.locked = release.cargo_lock(self.repo)
        self.commit = "0" * 40
        self.pin = "a" * 64
        self.names = release.bundle_files(self.locked)
        pe_files = release.windows_files(self.locked)
        for name in self.names:
            path = self.unsigned / name
            path.parent.mkdir(exist_ok=True, parents=True)
            profile, _, filename = name.partition("/")
            if name == "BUILD.json":
                record = release.build_record(self.repo, self.commit, "refs/tags/test", "rustc test")
                path.write_text(json.dumps(record), encoding="utf-8")
            elif name == "HANDOFF.md":
                shutil.copyfile(self.repo / "scripts/release-signing.md", path)
            elif filename in {"LICENSE", "NOTICE"}:
                shutil.copyfile(self.repo / filename, path)
            elif filename == "LOCAL-IPC.md":
                shutil.copyfile(self.repo / "deploy/local-ipc.md", path)
            elif filename.startswith("deploy-linux/"):
                shutil.copyfile(self.repo / "deploy/linux" / filename.removeprefix("deploy-linux/"), path)
            elif name in pe_files:
                path.write_bytes(synthetic_pe(filename.encode()))
            elif filename in release.BINARIES:
                header = bytearray(64)
                header[:7] = b"\x7fELF\x02\x01\x01"
                struct.pack_into("<H", header, 18, 62 if profile == "linux-x64" else 183)
                path.write_bytes(header)
            else:
                path.write_text(name, encoding="utf-8")
        self.original_sums = release.manifest(self.unsigned, self.names)
        (self.unsigned / release.SUMS).write_bytes(self.original_sums)
        shutil.copytree(self.unsigned, self.candidate)
        for name in pe_files:
            signed = synthetic_signed_pe((self.unsigned / name).read_bytes(), short_der=name.endswith(".dll"))
            (self.candidate / name).write_bytes(signed)
        self.pe = self.candidate / "windows-x64/kms-cli.exe"
        self.verify_windows = self.enterContext(patch.object(release, "verify_windows"))
        self.enterContext(patch.object(release, "validate_sbom", side_effect=lambda path, *_: (set(), path)))

    def finalize_candidate(self):
        release.finalize(self.repo, self.candidate, self.unsigned, None, self.locked, self.commit, self.pin)

    def test_finalize_rejects_different_build_even_with_same_certificate(self):
        self.stage_finalization()
        self.pe.write_bytes(synthetic_signed_pe(synthetic_pe(b"wrong build")))
        with self.assertRaisesRegex(ValueError, "unexpected signing-stage change: windows-x64/kms-cli.exe"):
            self.finalize_candidate()
        self.verify_windows.assert_not_called()
        self.assertEqual((self.candidate / release.SUMS).read_bytes(), self.original_sums)

    def test_final_manifest_uses_signed_pe_bytes_and_preserves_other_files(self):
        self.stage_finalization()
        signed = self.pe.read_bytes()
        shutil.copyfile(self.unsigned / "windows-x64/kms-cli.exe", self.pe)
        with self.assertRaisesRegex(ValueError, "unexpected signing-stage change"):
            self.finalize_candidate()
        self.pe.write_bytes(signed)

        licenses = "linux-x64/THIRD-PARTY-LICENSES.txt"
        (self.candidate / licenses).write_text("unexpected change", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unexpected signing-stage change: " + licenses):
            self.finalize_candidate()
        shutil.copyfile(self.unsigned / licenses, self.candidate / licenses)

        self.verify_windows.assert_not_called()
        self.verify_windows.side_effect = subprocess.CalledProcessError(1, "Authenticode verifier")
        with self.assertRaises(subprocess.CalledProcessError):
            self.finalize_candidate()
        self.assertEqual((self.candidate / release.SUMS).read_bytes(), self.original_sums)
        self.verify_windows.reset_mock(side_effect=True)

        self.finalize_candidate()
        self.verify_windows.assert_called_once_with(self.candidate, self.locked, self.pin)
        self.assertEqual((self.unsigned / release.SUMS).read_bytes(), self.original_sums)
        self.assertNotEqual((self.candidate / release.SUMS).read_bytes(), self.original_sums)
        release.verify_manifest(self.candidate, self.names)
        self.pe.write_bytes(signed + b"tampered")
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            release.verify_manifest(self.candidate, self.names)

    def test_finalize_rejects_invalid_certificate_bounds_and_padding(self):
        self.stage_finalization()
        signed = self.pe.read_bytes()
        offset, size = struct.unpack_from("<II", signed, PE_CERTIFICATE_DIRECTORY)
        for label, field, encoding, value, error in (
            ("misaligned table", PE_CERTIFICATE_DIRECTORY, "<I", offset - 1, "table bounds"),
            ("overlapping table", PE_CERTIFICATE_DIRECTORY, "<I", PE_CODE, "table bounds"),
            ("declared size exceeds EOF", PE_CERTIFICATE_DIRECTORY + 4, "<I", size + 8, "table bounds"),
            ("pre-table padding", offset - 1, "B", 1, "alignment padding"),
            ("empty certificate", offset, "<I", 8, "malformed WIN_CERTIFICATE"),
            ("certificate exceeds table", offset, "<I", size + 1, "malformed WIN_CERTIFICATE"),
            ("wrong revision", offset + 4, "<H", 0x100, "malformed WIN_CERTIFICATE"),
            ("wrong certificate type", offset + 6, "<H", 1, "malformed WIN_CERTIFICATE"),
            ("unbounded DER length", offset + 9, "B", 0x80, "malformed WIN_CERTIFICATE"),
            ("DER extends into padding", offset + 10, "B", 0xff, "malformed WIN_CERTIFICATE"),
            ("certificate padding", len(signed) - 1, "B", 1, "malformed WIN_CERTIFICATE"),
            ("changed overlay", offset - 2, "B", 1, "executable bytes differ"),
        ):
            with self.subTest(label=label):
                mutated = bytearray(signed)
                struct.pack_into(encoding, mutated, field, value)
                self.pe.write_bytes(mutated)
                with self.assertRaisesRegex(ValueError, error):
                    self.finalize_candidate()

        extra_certificate = bytearray(signed + signed[offset:])
        extra_certificate_bytes = bytearray(signed + bytes(8))
        for image in (extra_certificate, extra_certificate_bytes):
            struct.pack_into("<I", image, PE_CERTIFICATE_DIRECTORY + 4, len(image) - offset)
        struct.pack_into("<I", extra_certificate_bytes, offset, len(extra_certificate_bytes) - offset)
        for label, image, error in (
            ("truncated table", signed[:-1], "table bounds"),
            ("bytes after table", signed + bytes(8), "table bounds"),
            ("extra certificate", extra_certificate, "malformed WIN_CERTIFICATE"),
            ("extra bytes inside certificate", extra_certificate_bytes, "malformed WIN_CERTIFICATE"),
        ):
            with self.subTest(label=label):
                self.pe.write_bytes(image)
                with self.assertRaisesRegex(ValueError, error):
                    self.finalize_candidate()
        self.verify_windows.assert_not_called()
        self.assertEqual((self.candidate / release.SUMS).read_bytes(), self.original_sums)

    def test_finalize_rejects_malformed_unsigned_pe_layout(self):
        self.stage_finalization()
        reference = self.unsigned / self.pe.relative_to(self.candidate)
        unsigned = reference.read_bytes()
        for label, field, encoding, value in (
            ("short optional header", 0x94, "<H", 151),
            ("missing certificate directory", PE_OPTIONAL + 108, "<I", 4),
            ("directory extends beyond header", PE_OPTIONAL + 108, "<I", 17),
            ("section table exceeds headers", PE_OPTIONAL + 60, "<I", PE_SECTION + 39),
            ("section extends beyond EOF", PE_SECTION + 16, "<I", len(unsigned)),
            ("section overlaps header", PE_SECTION + 20, "<I", PE_CHECKSUM),
            ("reference not unsigned", PE_CERTIFICATE_DIRECTORY, "<I", PE_CODE),
        ):
            with self.subTest(label=label):
                mutated = bytearray(unsigned)
                struct.pack_into(encoding, mutated, field, value)
                reference.write_bytes(mutated)
                self.pe.write_bytes(synthetic_signed_pe(mutated))
                sums = release.manifest(self.unsigned, self.names)
                (self.unsigned / release.SUMS).write_bytes(sums)
                (self.candidate / release.SUMS).write_bytes(sums)
                with self.assertRaisesRegex(ValueError, "malformed unsigned PE"):
                    self.finalize_candidate()
                self.assertEqual((self.candidate / release.SUMS).read_bytes(), sums)
        self.verify_windows.assert_not_called()


if __name__ == "__main__":
    unittest.main()
