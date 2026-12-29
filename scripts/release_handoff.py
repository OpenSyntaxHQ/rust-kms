#!/usr/bin/env python3
"""Stage and verify the exact unsigned and offline-signed release payloads."""

import argparse
import base64
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
from urllib.request import urlopen

BINARIES = ("kms-daemon", "kms-cli")
PROFILES = {
    "linux-x64": ("x86_64-unknown-linux-gnu", ("fips", "tpm2")),
    "linux-arm64": ("aarch64-unknown-linux-gnu", ("fips", "tpm2")),
    "windows-x64": ("x86_64-pc-windows-msvc", ("fips",)),
    # Paused in the release workflow. See rust-kms#3.
    # "windows-arm64": ("aarch64-pc-windows-msvc", ("fips",)),
}
DEPLOYMENT = {
    "apparmor/usr.local.bin.kms-daemon",
    "config.toml.example",
    "cryptographic-capabilities.md",
    "offline-recovery.md",
    "rsyslog-audit-shipper.conf.example",
    "rust-kms.service",
    "rust-kms.socket",
}
LICENSE_FILES = {"LICENSE", "NOTICE", "THIRD-PARTY-LICENSES.txt", "RUST-COPYRIGHT.html"}
LOCKS = ("Cargo.lock", "fuzz/Cargo.lock")
SUMS = "SHA384SUMS"
SIGNATURE = SUMS + ".sig"
SCHEMA_REV = "52dc6af1178c975df9b4e880ed34fee682daa7de"
SCHEMAS = {
    "bom-1.3.schema.json": "d75e277026f3d7f15f8ac21abd5438698bb086a81aa65a9adb6300de8648e2264ed9718ead02c87376d5f65bfc4a7e4c",
    "spdx.schema.json": "a954e9e0483d517208b7cf1e3402aff7269e97c76ff058bb55ddc80f3edc2b12644ebdda207f0a510e53ef7d1e02916f",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def features(profile):
    return ",".join(f"{binary}/{feature}" for binary in BINARIES for feature in PROFILES[profile][1])


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha384").hexdigest()


def exact_files(root, expected):
    directories = {parent.as_posix() for name in expected for parent in Path(name).parents}
    metadata = root.lstat()
    require(stat.S_ISDIR(metadata.st_mode) and not
            getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            f"invalid staging root {root}")
    pending = [root]
    found = set()
    while pending:
        for path in pending.pop().iterdir():
            name = path.relative_to(root).as_posix()
            metadata = path.lstat()
            attributes = getattr(metadata, "st_file_attributes", 0)
            require(not attributes & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_HIDDEN),
                    f"hidden file or reparse point in {root}: {name}")
            if stat.S_ISDIR(metadata.st_mode):
                require(name in directories, f"unexpected directory in {root}: {name}")
                pending.append(path)
            else:
                require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1 and name in expected,
                        f"unexpected or non-regular file in {root}: {name}")
                require(metadata.st_size > 0, f"empty release file in {root}: {name}")
                found.add(name)
    require(found == expected, f"missing files in {root}: {sorted(expected - found)}")


def manifest(root, names):
    return "".join(f"{digest(root / name)}  {name}\n" for name in sorted(names)).encode("ascii")


def verify_manifest(root, names):
    expected = manifest(root, names)
    with (root / SUMS).open("rb") as stream:
        require(stream.read(len(expected) + 1) == expected, f"SHA-384 manifest mismatch in {root}")


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, f"duplicate JSON key {name}")
        result[name] = value
    return result


def read_json(path):
    with path.open("rb") as stream:
        content = stream.read(16 * 1024 * 1024 + 1)
    require(len(content) <= 16 * 1024 * 1024, f"release JSON exceeds size limit: {path}")
    return json.loads(content, object_pairs_hook=unique_object)


def cargo_lock(repo):
    packages = tomllib.loads((repo / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    locked = {(p["name"], p["version"]): p for p in packages}
    require(len(locked) == len(packages), "ambiguous package identities in Cargo.lock")
    return locked


def is_linux(profile):
    return PROFILES[profile][0].endswith("-linux-gnu")


def build_files(profile, locked):
    if is_linux(profile):
        return set(BINARIES)
    versions = [version for name, version in locked if name == "aws-lc-fips-sys"]
    require(len(versions) == 1 and re.fullmatch(r"\d+\.\d+\.\d+", versions[0]),
            "expected one locked AWS-LC FIPS provider version")
    library = f"aws_lc_fips_{versions[0].replace('.', '_')}_crypto.dll"
    return {f"{binary}.exe" for binary in BINARIES} | {library}


def windows_files(locked):
    return {f"{profile}/{name}" for profile in PROFILES if not is_linux(profile)
            for name in build_files(profile, locked)}


def verify_binary_target(path, profile):
    # Check the file bytes independently of the source directory and SBOM label.
    arm64 = PROFILES[profile][0].startswith("aarch64-")
    with path.open("rb") as stream:
        header = stream.read(64)
        if is_linux(profile):
            machine = 183 if arm64 else 62  # EM_AARCH64, EM_X86_64
            valid = (header.startswith(b"\x7fELF\x02\x01\x01") and len(header) == 64
                     and int.from_bytes(header[18:20], "little") == machine)
        else:
            machine = 0xaa64 if arm64 else 0x8664  # IMAGE_FILE_MACHINE_ARM64, AMD64
            offset = int.from_bytes(header[60:64], "little")
            valid = False
            if header.startswith(b"MZ") and 64 <= offset <= os.fstat(stream.fileno()).st_size - 26:
                stream.seek(offset)
                pe = stream.read(26)
                valid = (len(pe) == 26 and pe.startswith(b"PE\0\0")
                         and int.from_bytes(pe[4:6], "little") == machine
                         and pe[24:26] == b"\x0b\x02")  # PE32+
    require(valid, f"{path}: wrong executable format or architecture for {profile}")


def run_windows_powershell(command, variables, *, timeout=None):
    powershell_home = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0"
    # A Python process launched by PowerShell 7 inherits its incompatible module search path.
    env = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
    env["PSModulePath"] = str(powershell_home / "Modules")
    env.update(variables)
    subprocess.run([str(powershell_home / "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", command],
                   env=env, check=True, timeout=timeout)


def smoke(repo, stage, profile, locked):
    names = build_files(profile, locked)
    exact_files(stage, names)
    for name in names:
        verify_binary_target(stage / name, profile)

    linux = is_linux(profile)
    suffix = "" if linux else ".exe"
    daemon = (stage / f"kms-daemon{suffix}").resolve()
    cli = (stage / f"kms-cli{suffix}").resolve()
    subprocess.run([daemon, "--fips-self-test"], check=True, timeout=30)
    info = subprocess.check_output([cli, "info"], text=True, timeout=30)
    require("fips=true" in info, "packaged CLI did not report active FIPS")

    # Exercise the shipped daemon/CLI over native IPC with temporary, sealed state.
    with tempfile.TemporaryDirectory(prefix="kms-ci-") as tmp:
        root = Path(tmp).resolve()
        data = root / "data"
        data.mkdir(mode=0o700)
        custody = root / "custody"
        custody.mkdir(mode=0o700)
        config = root / "config.toml"
        server_identity = []
        if linux:
            settings = (repo / "deploy/linux/config.toml.example").read_text(encoding="utf-8")
            endpoint = str(root / "kms.sock")
        else:
            output = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"],
                                             text=True, errors="replace", timeout=10)
            sid = next(csv.reader(output.splitlines()))[1]
            require(bool(re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", sid)), "invalid runner SID")
            endpoint = r"\\.\pipe\rust-kms-" + root.name
            server_identity = ["--windows-server-sid", sid]
        fixture_paths = {
            "data_dir": str(data),
            "invocation_ledger_path": str(custody / "invocations.redb"),
            "audit_dir": str(root / "audit"),
            "socket_path": endpoint,
        }
        if linux:
            fixture_paths["policy_dir"] = str(root / "policies")
            # Keep the shipped Linux configuration and rewrite only deployment paths.
            for key, value in fixture_paths.items():
                settings, count = re.subn(rf"(?m)^{key} = .*", lambda _: f"{key} = {json.dumps(value)}",
                                          settings)
                require(count == 1, f"stock Linux configuration should set {key} once")
        else:
            settings = "\n".join(f"{key} = {json.dumps(value)}" for key, value in fixture_paths.items())
            settings += f"\nwindows_pipe_allowed_sids = [{json.dumps(sid)}]\n"
        config.write_text(settings, encoding="utf-8")
        if linux:
            config.chmod(0o600)
        else:
            # Replace the DACL. Removing inheritance alone retains explicit ACEs.
            command = """
                $ErrorActionPreference = 'Stop'
                $sid = $env:KMS_RELEASE_SMOKE_SID
                $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
                foreach ($path in (ConvertFrom-Json -InputObject $env:KMS_RELEASE_SMOKE_PATHS)) {
                    $acl = Get-Acl -LiteralPath $path
                    $acl.SetSecurityDescriptorSddlForm("O:${sid}D:P(A;;FA;;;$sid)", $sections)
                    Set-Acl -LiteralPath $path -AclObject $acl
                }
            """
            run_windows_powershell(command, {"KMS_RELEASE_SMOKE_SID": sid,
                                             "KMS_RELEASE_SMOKE_PATHS": json.dumps([str(config), str(data), str(custody)])},
                                  timeout=30)

        logfile = root / "daemon.log"
        with logfile.open("w", encoding="utf-8") as log:
            with subprocess.Popen([daemon, "--config", config], stdout=log, stderr=log) as process:
                try:
                    deadline = time.monotonic() + 20
                    while process.poll() is None and time.monotonic() < deadline:
                        result = subprocess.run([cli, "--socket", endpoint, *server_identity, "status"],
                                                capture_output=True, text=True, timeout=5)
                        if result.stdout and json.loads(result.stdout).get("lifecycle") == "sealed":
                            require(result.returncode != 0, "sealed daemon was reported available")
                            print(f"{profile}: packaged CLI reached the sealed daemon over native IPC")
                            return
                        time.sleep(0.25)
                    raise ValueError(f"{profile}: packaged daemon did not answer health")
                except (ValueError, subprocess.SubprocessError):
                    print(logfile.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
                    raise
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()


def sbom_filename(profile, binary):
    return f"{binary}_bin_{PROFILES[profile][0]}.cdx.json"


def profile_files(profile, locked):
    payload = build_files(profile, locked) | LICENSE_FILES | {"LOCAL-IPC.md"}
    payload |= {sbom_filename(profile, binary) for binary in BINARIES}
    if is_linux(profile):
        payload |= {f"deploy-linux/{name}" for name in DEPLOYMENT}
    return payload


def bundle_files(locked):
    return {"BUILD.json", "HANDOFF.md"} | {
        f"{profile}/{name}" for profile in PROFILES for name in profile_files(profile, locked)
    }


def schemas_for(path):
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    exact_files(path, set(SCHEMAS))
    for name, fingerprint in SCHEMAS.items():
        require(digest(path / name) == fingerprint, f"CycloneDX schema digest mismatch: {name}")
    spdx = read_json(path / "spdx.schema.json")
    registry = Registry().with_resource(spdx["$id"], Resource.from_contents(spdx))
    schema = read_json(path / "bom-1.3.schema.json")
    Draft7Validator.check_schema(schema)
    return Draft7Validator(schema, registry=registry)


def validate_sbom(path, validator, locked, profile, binary):
    bom = read_json(path)
    error = next(validator.iter_errors(bom), None)
    require(error is None,
            f"invalid CycloneDX schema at {path.name}{error.json_path if error else ''}")
    require(bom.get("specVersion") == "1.3", f"expected CycloneDX 1.3: {path.name}")
    metadata = bom["metadata"]
    root = metadata["component"]
    package = locked.get((binary, root["version"]))
    require(root["type"] == "application" and root["name"] == binary
            and package is not None and "source" not in package
            and root["bom-ref"].endswith(f"/{binary}#{root['version']}"),
            f"unexpected binary identity: {path.name}")
    targets = [p["value"] for p in metadata["properties"]
               if p["name"] == "cdx:rustc:sbom:target:triple"]
    require(targets == [PROFILES[profile][0]], f"unexpected binary target: {path.name}")

    components = bom["components"]
    ids = {(item["name"], item["version"]) for item in components}
    require(len(ids) == len(components) and ids <= locked.keys(),
            f"duplicate or unlocked package in {path.name}")
    names = {name for name, _ in ids}
    require("aws-lc-fips-sys" in names and ("tss-esapi" in names) == (is_linux(profile)),
            f"incorrect FIPS or TPM profile: {path.name}")

    refs = {item["bom-ref"] for item in [root, *components]}
    graph = {item["ref"]: item.get("dependsOn", []) for item in bom["dependencies"]}
    require(len(refs) == len(components) + 1 and len(graph) == len(bom["dependencies"])
            and refs == graph.keys() and all(set(children) <= refs for children in graph.values()),
            f"duplicate, missing or unknown dependency reference: {path.name}")
    pending = [root["bom-ref"]]
    reachable = set()
    while pending:
        dependency = pending.pop()
        if dependency not in reachable:
            reachable.add(dependency)
            pending.extend(graph[dependency])
    require(reachable == refs, f"unreachable dependency entries: {path.name}")
    return ids, bom["serialNumber"]


def locked_metadata(repo, profile):
    output = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform",
         PROFILES[profile][0], "--features", features(profile)], cwd=repo)
    packages = json.loads(output)["packages"]
    return {(item["name"], item["version"]): item for item in packages}


def render_licenses(packages, ids, destination):
    with destination.open("x", encoding="utf-8", newline="\n") as output:
        for name, version in sorted(ids):
            package = packages[name, version]
            origin = Path(package["manifest_path"]).parent
            print(f"===== {name} {version} | {package['license'] or package['license_file']} =====",
                  file=output)
            if package["source"] is None:
                print("See LICENSE and NOTICE for the workspace license and attribution.\n",
                      file=output)
                continue

            files = {p for p in origin.iterdir() if p.is_file() and
                     p.name.lower().startswith(("license", "copying", "notice", "copyright", "unlicense"))}
            if package["license_file"]:
                files.add(origin / package["license_file"])
            if name in {"aws-lc-fips-sys", "aws-lc-sys"}:
                files.update(origin / path for path in ("aws-lc/LICENSE", "aws-lc/third_party/fiat/LICENSE"))
            if (name, version) == ("asn1-rs-impl", "0.2.0") and not files:
                # The crate archive omits these two files. They match the parent
                # project's texts at a20e5f7319c896737ad0f2557037817b91ad854f.
                sibling = Path(packages["asn1-rs", "0.7.2"]["manifest_path"]).parent
                verified = {
                    "LICENSE-APACHE": "43c4bba765e69af67c3214eb11a4659955e9134fc00ca4b3ff6d02682f1f7f252308f833172abbf223883b07d6209bca",
                    "LICENSE-MIT": "88155c13e4a1cb8ee26d3569aea0a1c930f2a9f3687a0fbfd3eb8247104ff57093dad0eb0e047e5bb9b0a5e478ae5f35",
                }
                for filename, fingerprint in verified.items():
                    path = sibling / filename
                    require(digest(path) == fingerprint, f"license text changed: {path}")
                    files.add(path)
                origin = sibling
            require(bool(files), f"no full license text in locked source for {name} {version}")
            for path in sorted(files):
                content = path.read_text(encoding="utf-8-sig")
                require(bool(content.strip()), f"empty license text: {path}")
                print(f"--- {path.relative_to(origin).as_posix()} ---\n{content}\n", file=output)


def lock_digests(repo):
    return {name: digest(repo / name) for name in LOCKS}


def build_record(repo, commit, ref, rustc):
    return {
        "commit": commit, "ref": ref, "rustc": rustc, "lock_sha384": lock_digests(repo),
        "profiles": {profile: {"target": PROFILES[profile][0], "features": features(profile)}
                     for profile in PROFILES},
    }


def copy_to(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def prepare(repo, artifacts, bundle, validator, locked, commit, ref):
    inputs = {name: build_files(name, locked) | {SUMS} for name in PROFILES}
    exact_files(artifacts, {f"build-inputs-{profile}/{name}" for profile in inputs for name in inputs[profile]})
    exact_files(repo / "deploy/linux", DEPLOYMENT)
    for profile in PROFILES:
        verify_manifest(artifacts / f"build-inputs-{profile}", build_files(profile, locked))
    known_locks = lock_digests(repo)
    require(not list((repo / "bins").rglob("*.cdx.json")), "pre-existing SBOMs in build checkout")
    rustc = subprocess.check_output(["rustc", "--version"], cwd=repo, text=True).strip()
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=repo, text=True).strip()
    rust_license = Path(sysroot) / "share/doc/rust/COPYRIGHT-library.html"
    bundle.mkdir()
    copy_to(repo / "scripts/release-signing.md", bundle / "HANDOFF.md")
    (bundle / "BUILD.json").write_text(
        json.dumps(build_record(repo, commit, ref, rustc), indent=2) + "\n", encoding="utf-8")
    for profile, (target, _) in PROFILES.items():
        packages = locked_metadata(repo, profile)
        subprocess.run(["cargo", "cyclonedx", "--format", "json", "--describe", "binaries",
                        "--target", target, "--target-in-filename", "--features", features(profile)],
                       cwd=repo, env={**os.environ, "CARGO_NET_OFFLINE": "true"}, check=True)
        ids = set()
        for binary in BINARIES:
            name = sbom_filename(profile, binary)
            source = repo / "bins" / binary / name
            dependencies, _ = validate_sbom(source, validator, locked, profile, binary)
            require(dependencies <= packages.keys(), f"SBOM package outside locked target graph: {name}")
            ids.update(dependencies)
            copy_to(source, bundle / profile / name)
            source.unlink()
        require(not list((repo / "bins").rglob("*.cdx.json")), f"unexpected SBOM output for {target}")
        require(lock_digests(repo) == known_locks, f"SBOM generation changed lockfiles for {target}")
        for name in build_files(profile, locked):
            destination = bundle / profile / name
            copy_to(artifacts / f"build-inputs-{profile}" / name, destination)
            if is_linux(profile):
                destination.chmod(0o755)
        for name in ("LICENSE", "NOTICE"):
            copy_to(repo / name, bundle / profile / name)
        copy_to(rust_license, bundle / profile / "RUST-COPYRIGHT.html")
        copy_to(repo / "deploy/local-ipc.md", bundle / profile / "LOCAL-IPC.md")
        render_licenses(packages, ids, bundle / profile / "THIRD-PARTY-LICENSES.txt")
        if is_linux(profile):
            for name in DEPLOYMENT:
                copy_to(repo / "deploy/linux" / name, bundle / profile / "deploy-linux" / name)
    names = bundle_files(locked)
    exact_files(bundle, names)
    (bundle / SUMS).write_bytes(manifest(bundle, names))


def validate_bundle(repo, bundle, validator, locked, commit, signed=False, verify_hashes=True):
    names = bundle_files(locked)
    extras = {SIGNATURE} if signed else set()
    exact_files(bundle, names | {SUMS} | extras)
    if verify_hashes:
        verify_manifest(bundle, names)
    record = read_json(bundle / "BUILD.json")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) and record["ref"].startswith("refs/")
            and record["rustc"].startswith("rustc ")
            and record == build_record(repo, commit, record["ref"], record["rustc"]),
            "release commit, toolchain record, profiles or lockfiles mismatch")

    serials = set()
    for profile in PROFILES:
        for name in build_files(profile, locked):
            verify_binary_target(bundle / profile / name, profile)
        for binary in BINARIES:
            sbom = bundle / profile / sbom_filename(profile, binary)
            _, serial = validate_sbom(sbom, validator, locked, profile, binary)
            require(serial not in serials, f"duplicate SBOM serial: {sbom.name}")
            serials.add(serial)
        for name in ("LICENSE", "NOTICE"):
            require(digest(bundle / profile / name) == digest(repo / name),
                    f"{profile} {name} does not match the source release")
        require(digest(bundle / profile / "LOCAL-IPC.md") == digest(repo / "deploy/local-ipc.md"),
                f"{profile} LOCAL-IPC.md does not match the source release")
        if is_linux(profile):
            for name in DEPLOYMENT:
                require(digest(bundle / profile / "deploy-linux" / name) ==
                        digest(repo / "deploy/linux" / name),
                        f"{profile} deployment asset does not match the source release: {name}")
    require(digest(bundle / "HANDOFF.md") == digest(repo / "scripts/release-signing.md"),
            "handoff instructions do not match the source release")
    return names


def package_profiles(bundle, output):
    output.mkdir()
    archives = set()
    for profile, (target, _) in PROFILES.items():
        archive = shutil.make_archive(str(output / f"rust-kms-{target}"),
                                      "gztar" if is_linux(profile) else "zip",
                                      root_dir=bundle / profile)
        archives.add(Path(archive).name)
    exact_files(output, archives)
    (output / SUMS).write_bytes(manifest(output, archives))


def pe_signing_fields(stream, size, error):
    """Locate the two mutable fields in the validated PE32+ reference."""
    dos = stream.read(64)
    require(len(dos) == 64 and dos[:2] == b"MZ", error)
    pe_offset, = struct.unpack_from("<I", dos, 60)
    require(64 <= pe_offset <= size - 24, error)
    stream.seek(pe_offset)
    pe = stream.read(24)
    require(len(pe) == 24 and pe[:4] == b"PE\0\0", error)
    sections, = struct.unpack_from("<H", pe, 6)
    optional_size, = struct.unpack_from("<H", pe, 20)
    optional_offset = pe_offset + len(pe)
    section_offset = optional_offset + optional_size
    require(1 <= sections <= 96 and optional_size >= 152 and section_offset + sections * 40 <= size,
            error)
    optional = stream.read(152)
    require(len(optional) == 152 and optional[:2] == b"\x0b\x02", error)
    headers_size, = struct.unpack_from("<I", optional, 60)
    directory_count, = struct.unpack_from("<I", optional, 108)
    require(section_offset + sections * 40 <= headers_size <= size
            and 5 <= directory_count <= (optional_size - 112) // 8, error)
    require(optional[144:152] == bytes(8), f"{error}: reference already has a certificate directory")

    # Mutable header fields must be outside every section's raw data.
    stream.seek(section_offset)
    section_table = stream.read(sections * 40)
    require(len(section_table) == sections * 40, error)
    raw_data = []
    for offset in range(0, len(section_table), 40):
        raw_size, raw_offset = struct.unpack_from("<II", section_table, offset + 16)
        if raw_size:
            require(headers_size <= raw_offset <= size - raw_size, error)
            raw_data.append((raw_offset, raw_offset + raw_size))
    raw_end = headers_size
    for raw_offset, end in sorted(raw_data):
        require(raw_end <= raw_offset, error)
        raw_end = end
    return optional_offset + 64, optional_offset + 144


def verify_certificate_tail(stream, table_size, error):
    # The release signs each PE once. Native verification checks the signature and signer.
    entry = stream.read(8)
    require(len(entry) == 8, error)
    entry_size, revision, kind = struct.unpack("<IHH", entry)
    require(8 < entry_size <= table_size and (revision, kind) == (0x0200, 0x0002), error)

    # Read only the outer PKCS#7 DER header to bound the data and its zero padding.
    sequence = stream.read(2)
    require(len(sequence) == 2 and sequence[0] == 0x30, error)
    length = sequence[1]
    header_size = 2
    if length >= 0x80:
        length_bytes = length & 0x7f
        require(1 <= length_bytes <= 4, error)
        encoded_length = stream.read(length_bytes)
        require(len(encoded_length) == length_bytes and encoded_length[0] != 0, error)
        length = int.from_bytes(encoded_length, "big")
        require(length >= 0x80, error)
        header_size += length_bytes
    data_end = 8 + header_size + length
    padding = -data_end % 8
    require(length > 0 and data_end + padding == table_size and entry_size in (data_end, table_size),
            error)
    stream.seek(length, os.SEEK_CUR)
    require(stream.read(padding) == bytes(padding), error)


def verify_signed_pe(unsigned, signed, name):
    error = f"unexpected signing-stage change: {name}"
    with unsigned.open("rb") as reference, signed.open("rb") as candidate:
        unsigned_size = os.fstat(reference.fileno()).st_size
        checksum, directory = pe_signing_fields(reference, unsigned_size, f"{error}: malformed unsigned PE")
        candidate.seek(directory)
        cert_directory = candidate.read(8)
        require(len(cert_directory) == 8, f"{error}: truncated certificate directory")
        table_offset, table_size = struct.unpack("<II", cert_directory)
        padding = -unsigned_size % 8
        signed_size = os.fstat(candidate.fileno()).st_size
        require(table_offset == unsigned_size + padding and table_size >= 16 and table_size % 8 == 0
                and table_offset + table_size == signed_size, f"{error}: malformed certificate table bounds")

        # Since all other headers must match, the reference offsets also apply to the candidate.
        start = 0
        for stop, skip in ((checksum, 4), (directory, 8), (unsigned_size, 0)):
            reference.seek(start)
            candidate.seek(start)
            remaining = stop - start
            while remaining:
                amount = min(remaining, 1024 * 1024)
                data = reference.read(amount)
                require(len(data) == amount and data == candidate.read(amount),
                        f"{error}: executable bytes differ from the unsigned reference")
                remaining -= amount
            start = stop + skip
        require(candidate.read(padding) == bytes(padding), f"{error}: nonzero certificate alignment padding")
        verify_certificate_tail(candidate, table_size, f"{error}: malformed WIN_CERTIFICATE")


def verify_windows(bundle, locked, certificate_sha256):
    require(os.name == "nt", "Authenticode verification requires native Windows")
    require(bool(re.fullmatch(r"[0-9a-f]{64}", certificate_sha256)), "invalid certificate SHA-256 pin")
    command = """
        $ErrorActionPreference = 'Stop'
        $signature = Get-AuthenticodeSignature -LiteralPath $env:KMS_RELEASE_VERIFY_PE
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode') {
            throw 'Authenticode verification failed'
        }
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $pin = [BitConverter]::ToString($sha256.ComputeHash($signature.SignerCertificate.RawData))
        } finally {
            $sha256.Dispose()
        }
        if ($pin.Replace('-', '') -ne $env:KMS_RELEASE_CERTIFICATE_SHA256) {
            throw 'Certificate pin mismatch'
        }
    """
    for name in sorted(windows_files(locked)):
        path = (bundle / name).resolve()
        # Pass the checked path through the environment as data, not PowerShell source.
        run_windows_powershell(command, {"KMS_RELEASE_VERIFY_PE": str(path),
                                         "KMS_RELEASE_CERTIFICATE_SHA256": certificate_sha256})


def verify_signature(bundle, cli, pubkey, key_sha384):
    key = base64.b64decode(pubkey.read_bytes().strip(), validate=True)
    require(hashlib.sha384(key).hexdigest() == key_sha384, "release signing public key pin mismatch")
    require(not cli.resolve().is_relative_to(bundle.resolve()), "use an independently trusted verifier")
    require(not pubkey.resolve().is_relative_to(bundle.resolve()), "use an independently trusted public key")
    subprocess.run([str(cli.resolve()), "verify-artifact", "--alg", "ML-DSA-65", "--pubkey", str(pubkey),
                    "--input", str(bundle / SUMS), "--signature", str(bundle / SIGNATURE)], check=True)


def finalize(repo, bundle, unsigned, validator, locked, commit, certificate_sha256):
    require(bundle.resolve() != unsigned.resolve(), "keep a separate verified unsigned reference")
    validate_bundle(repo, unsigned, validator, locked, commit)
    names = validate_bundle(repo, bundle, validator, locked, commit, verify_hashes=False)
    require((bundle / SUMS).read_bytes() == (unsigned / SUMS).read_bytes(),
            "candidate is missing the original unsigned manifest")
    windows_binaries = windows_files(locked)
    for name in sorted(names):
        if name in windows_binaries:
            verify_signed_pe(unsigned / name, bundle / name, name)
        else:
            require(digest(unsigned / name) == digest(bundle / name), f"unexpected signing-stage change: {name}")
    verify_windows(bundle, locked, certificate_sha256)
    new_sums = bundle / (SUMS + ".new")
    with new_sums.open("xb") as stream:
        stream.write(manifest(bundle, names))
    new_sums.replace(bundle / SUMS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    commands = parser.add_subparsers(dest="command", required=True)
    profile = commands.add_parser("profile")
    profile.add_argument("profile", choices=PROFILES)
    profile.add_argument("field", choices=("target", "features"))
    schemas = commands.add_parser("fetch-schemas")
    schemas.add_argument("directory", type=Path)
    for name in ("build-inputs", "smoke"):
        inputs = commands.add_parser(name)
        inputs.add_argument("profile", choices=PROFILES)
        inputs.add_argument("directory", type=Path)
    for name in ("prepare", "verify-unsigned", "package-unsigned", "finalize", "verify-final"):
        command = commands.add_parser(name)
        command.add_argument("bundle", type=Path)
        command.add_argument("--schemas", required=True, type=Path)
        command.add_argument("--commit", required=True)
        if name == "prepare":
            command.add_argument("--artifacts", required=True, type=Path)
            command.add_argument("--ref", required=True)
        if name == "package-unsigned":
            command.add_argument("--output", required=True, type=Path)
        if name == "finalize":
            command.add_argument("--unsigned", required=True, type=Path)
        if name in ("finalize", "verify-final"):
            command.add_argument("--certificate-sha256", required=True)
        if name == "verify-final":
            command.add_argument("--cli", required=True, type=Path)
            command.add_argument("--pubkey", required=True, type=Path)
            command.add_argument("--key-sha384", required=True)
    args = parser.parse_args()
    if args.command == "profile":
        print(PROFILES[args.profile][0] if args.field == "target" else features(args.profile))
        return
    if args.command == "fetch-schemas":
        args.directory.mkdir()
        for name, fingerprint in SCHEMAS.items():
            url = f"https://raw.githubusercontent.com/CycloneDX/specification/{SCHEMA_REV}/schema/{name}"
            with urlopen(url, timeout=30) as source:
                content = source.read(128 * 1024)
            require(hashlib.sha384(content).hexdigest() == fingerprint, f"unexpected schema: {name}")
            (args.directory / name).write_bytes(content)
        return

    locked = cargo_lock(args.repo)
    if args.command == "smoke":
        smoke(args.repo, args.directory, args.profile, locked)
        return
    if args.command == "build-inputs":
        names = build_files(args.profile, locked)
        exact_files(args.directory, names)
        for name in names:
            verify_binary_target(args.directory / name, args.profile)
        (args.directory / SUMS).write_bytes(manifest(args.directory, names))
        return

    validator = schemas_for(args.schemas)
    if args.command == "prepare":
        prepare(args.repo, args.artifacts, args.bundle, validator, locked, args.commit, args.ref)
    elif args.command == "finalize":
        finalize(args.repo, args.bundle, args.unsigned, validator, locked, args.commit,
                 args.certificate_sha256)
    else:
        signed = args.command == "verify-final"
        validate_bundle(args.repo, args.bundle, validator, locked, args.commit, signed=signed)
        if args.command == "package-unsigned":
            package_profiles(args.bundle, args.output)
        if signed:
            verify_windows(args.bundle, locked, args.certificate_sha256)
            verify_signature(args.bundle, args.cli, args.pubkey, args.key_sha384)
    print(f"{args.command}: verified {args.bundle}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, ImportError, subprocess.CalledProcessError) as error:
        sys.exit(f"release handoff: {error}")
