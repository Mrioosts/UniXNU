"""Prepare CI inputs or replay the baseline-checked fuxi prelink locally."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile

PROFILE = "ios-27.0.1-24A446-v57ap"
RULES = "fileset-fuxi-24A446-symbols.json"
ARCHIVE = "fuxi-kernel-inputs.zip"
PROFILE_FILE = f"os-profiles/{PROFILE}/profile.toml"
POLICY = f"scripts/policies/{PROFILE}/prelink-regression.json"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def kit_digest(kit):
    files = [*kit.glob("*.py"), *kit.joinpath("fixtures").glob("fileset-*-symbols.json")]
    if not (kit / "emit_prelink.py").is_file():
        raise ValueError("The XnuPrelink submodule is required")
    h = hashlib.sha256()
    for path in sorted(files):
        if path.name != RULES:
            h.update(str(path.relative_to(kit)).encode() + b"\0" + bytes.fromhex(digest(path)))
    return h.hexdigest()


def spec(inputs):
    with zipfile.ZipFile(inputs) as archive:
        board = tomllib.loads(archive.read("board.toml").decode())
        if board["board"]["os_profile"] != PROFILE:
            raise ValueError("Unexpected board profile")
        profile = tomllib.loads(archive.read(f"os-profiles/{PROFILE}/profile.toml").decode())
        # Current fuxi has no board prelink overrides. Do not silently replay different roots.
        if any(x.get("kernel", {}).get("prelink") for x in
               (board, board.get("os_overrides", {}).get(PROFILE, {}))):
            raise ValueError("Resolve the board prelink overrides before replay")
        p = profile["kernel"]["prelink"]
        if (p.get("extra_args") != ["--allow-missing"] or p.get("regression_policy") != POLICY
                or p.get("early_security_init") or not p["build_release_reference_lto"]):
            raise ValueError("Expected the baseline-checked RELEASE/LTO profile")
        return p


def verify_archive(current, recorded_hash, original):
    if digest(current) == recorded_hash:
        return
    if original is None or digest(original) != recorded_hash:
        raise ValueError("Supply the original build archive with --build-inputs")
    # Compare the original inputs, allowing only the prelink and payload differences below.
    with zipfile.ZipFile(original) as old, zipfile.ZipFile(current) as new:
        members = set(old.namelist()) | set(new.namelist())
        for archive in (old, new):
            if len(archive.namelist()) != len(set(archive.namelist())):
                raise ValueError("Duplicate archive member")
        for name in sorted(members - {POLICY}):
            a, b = old.read(name), new.read(name)
            if name == PROFILE_FILE:
                a, b = tomllib.loads(a.decode()), tomllib.loads(b.decode())
                for profile in (a, b):
                    for field in ("extra_args", "regression_policy"):
                        profile["kernel"]["prelink"].pop(field, None)

                # These four payload defaults have no native, reference or prelink consumer.
                # Accept their addition to an older profile only at the qualified values.
                approved = {"string": {"crypto-hash-method": "sha2-384", "osenvironment": "main"},
                            "u32": {"amfi-only-platform-code": 1, "security-domain": 1}}
                for kind, defaults in approved.items():
                    previous = a["adt"]["chosen"].get(kind, {})
                    chosen = b["adt"]["chosen"]
                    current = chosen.get(kind, {})
                    for key, value in defaults.items():
                        if key not in previous and type(current.get(key)) is type(value) and current[key] == value:
                            del current[key]
                    if not current and kind not in a["adt"]["chosen"]:
                        chosen.pop(kind, None)
            if a != b:
                raise ValueError(f"Build input changed: {name}")


def pack(args):
    core = Path.cwd()
    p = spec(args.inputs)
    build = core / "out/fuxi" / PROFILE / "fuxi"
    native = build / "tree" / p["kernel"]
    ref = build / "tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf"
    measured = json.loads((build / "kernel/kernel.map.json").read_text())
    actual = {"donor": p["kernelcache_sha256"], "native": digest(native), "reference": digest(ref)}
    if measured["inputs"] != {"entry": "com.apple.kernel", "kernelcache_sha256": actual["donor"],
                              "native_sha256": actual["native"]} or measured["reference_sha256"] != actual["reference"]:
        raise ValueError("The binary hashes differ from the strict map")
    provenance = json.loads(ref.with_suffix(".json").read_text())
    if provenance["inputs"]["mode"] != "lto" or provenance["sha256"] != actual["reference"]:
        raise ValueError("Reference build record differs from the strict map")
    manifest = dict(format=1, profile=PROFILE, sha256=actual, inputs_sha256=digest(args.inputs),
                    kit_sha256=kit_digest(build / "tree/kits/XnuPrelink"))
    args.directory.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(native, args.directory / "native.macho")
    shutil.copyfile(ref, args.directory / "reference.macho")
    (args.directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def replay(args):
    core = Path(__file__).resolve().parents[1]
    native, ref = [args.directory.resolve() / name for name in ("native.macho", "reference.macho")]
    manifest = json.loads((args.directory / "manifest.json").read_text())
    inputs = core / ARCHIVE
    p = spec(inputs)
    kit = core / "kits/XnuPrelink"
    donor = args.donor.resolve()
    hashes = {"native": digest(native), "reference": digest(ref), "donor": digest(donor)}
    if (manifest["format"] != 1 or manifest["profile"] != PROFILE or hashes != manifest["sha256"]
            or p["kernelcache_sha256"] != hashes["donor"]
            or kit_digest(kit) != manifest["kit_sha256"]):
        raise ValueError("Replay inputs differ from the recorded build")
    verify_archive(inputs, manifest["inputs_sha256"], args.build_inputs)
    with zipfile.ZipFile(inputs) as archive:
        policy = json.loads(archive.read(p["regression_policy"]))
    if policy["kernelcache_sha256"] != hashes["donor"]:
        raise ValueError("Regression policy names another kernelcache")
    dest = args.output.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        root = Path(tmp)
        sandbox = root / "core"
        private = sandbox / "kits/XnuPrelink"
        shutil.copytree(kit, private, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        fixture = sandbox / ".github/fuxi" / RULES
        fixture.parent.mkdir(parents=True)
        shutil.copyfile(core / p["reviewed_fixture"], fixture)
        subprocess.run([sys.executable, core / p["reviewed_fixture_check"], "--native", native,
                        "--fixture", fixture, "--report", dest / "vnode-layout.json"], cwd=sandbox, check=True)
        shutil.copyfile(fixture, private / "fixtures" / RULES)
        cmd = [sys.executable, private / "emit_prelink.py", "--kernel", native, "--prelinked", donor,
               "--fileset-reference", ref, f"--slide={p['slide']}", *p["extra_args"],
               "--output", root / "kernel.macho"]
        for name in p["roots"]:
            cmd.extend(["--root", name])
        result = subprocess.run(cmd, cwd=sandbox)
        pairing_map = root / "kernel.map.json"
        if pairing_map.is_file():
            pairing_map.replace(dest / pairing_map.name)
        report_path = root / "kernel.json"
        if not report_path.is_file():
            if result.returncode:
                return result.returncode
            raise ValueError("Emitter did not produce a report")
        report = json.loads(report_path.read_text())
        report.update(map=str(dest / "kernel.map.json"), output=str(dest / "kernel.macho"))
        from unixnu.kernel import check_prelink_regressions
        try:
            result.check_returncode()
            check_prelink_regressions(report, policy)
            if not report["candidate_written"] or digest(root / "kernel.macho") != report["candidate_sha256"]:
                raise ValueError("Candidate differs from the emitter report")
        except Exception as error:
            report.update(candidate_written=False, error=str(error))
            (dest / "kernel.failed.json").write_text(json.dumps(report, indent=2) + "\n")
            raise
        (dest / "kernel.json").write_text(json.dumps(report, indent=2) + "\n")
        (root / "kernel.macho").replace(dest / "kernel.macho")
        print(f"Baseline passed: {dest / 'kernel.macho'}")
        return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("pack")
    prepare.add_argument("--inputs", type=Path, required=True)
    prepare.add_argument("--directory", type=Path, required=True)
    local = sub.add_parser("run")
    local.add_argument("--build-inputs", type=Path, help="original archive for an older replay bundle")
    for arg in ("directory", "donor", "output"):
        local.add_argument("--" + arg, type=Path, required=True)
    options = parser.parse_args()
    sys.exit(pack(options) if options.command == "pack" else replay(options))
