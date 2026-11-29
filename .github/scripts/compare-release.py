"""Compare fileset matching with a symbol-bearing RELEASE build on exactly the baseline inputs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def missing(report):
    slide = int(report["collection_slide"], 16)
    by_address = {}
    for owner, targets in report["missing"].items():
        for target, count in targets.items():
            original = hex((int(target, 16) - slide) % (1 << 64))
            by_address.setdefault(original, {})[owner] = count
    return by_address


def compare(baseline, trial, reviewed, pairing):
    if not (baseline["inputs"] == trial["inputs"] == pairing["inputs"]
            and baseline["inputs"]["native_sha256"] == reviewed["native_sha256"]
            and baseline["closure"] == trial["closure"]
            and baseline["early_security_init"] == trial["early_security_init"]
            and not trial["stubbed"] and trial["stub_symbol"] is None):
        raise ValueError("Reference trial does not match the strict baseline")
    before, after = missing(baseline), missing(trial)
    bindings = pairing["functions"] | pairing["data"]
    gained = before.keys() - after.keys()
    lost = after.keys() - before.keys()
    changed = []
    for entry in reviewed["entries"]:
        if entry["bound"] and [bindings.get(entry["original"], {}).get("native")] != entry["native_definitions"]:
            changed.append(entry["symbol"])
    return {
        "inputs": trial["inputs"], "reference_sha256": pairing["reference_sha256"],
        "remaining_targets": len(after),
        "remaining_references": sum(sum(owners.values()) for owners in after.values()),
        "newly_matched": {a: dict(binding=bindings.get(a), clients=before[a]) for a in sorted(gained)},
        "newly_unresolved": {a: after[a] for a in sorted(lost)},
        "changed_reviewed_bindings": changed,
        "mapping_complete": trial["mapping_complete"],
    }


def main():
    profile = os.environ["PROFILE"]
    build = Path("out/fuxi") / profile / "fuxi"
    results = Path("../results")
    failed = build / "kernel/kernel.failed.json"
    if not failed.is_file() or not (results / "reviewed-abi.json").is_file():
        print("No strict baseline with reviewed bindings available for comparison")
        return
    baseline = json.loads(failed.read_text())
    if not baseline.get("missing") or baseline["candidate_written"]:
        return
    spec = tomllib.loads((Path("profiles/os") / profile / "profile.toml").read_text())
    prelink = spec["kernel"]["prelink"]
    if baseline["early_security_init"] or prelink.get("extra_args") or prelink.get("early_security_init"):
        raise ValueError("Compare the exact prelink options before using this experiment with another profile")
    tree = (build / "tree").resolve()
    native_path = Path(baseline["native"])
    donor = Path(baseline["kernelcache"]).read_bytes()
    native = native_path.read_bytes()
    if (baseline["inputs"]["kernelcache_sha256"] != fingerprint(donor)
            or fingerprint(donor) != prelink["kernelcache_sha256"]
            or native_path.resolve() != (tree / prelink["kernel"]).resolve()
            or fingerprint(native) != baseline["inputs"]["native_sha256"]):
        raise ValueError("Baseline kernel inputs changed")
    os_config = spec["os"]
    env = dict(os.environ, UNIXNU_XNU_TARGET="ios", UNIXNU_IOS_VERSION=os_config["ios_version"],
               UNIXNU_XNU_DARWIN=os_config["darwin"], UNIXNU_XNU_VERSION=os_config["xnu_version"])
    subprocess.run([sys.executable, "scripts/build-fileset-release-reference.py", "--tree", str(tree), "--lto"],
                   check=True, env=env)
    ref = tree / "build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf"
    reference = ref.read_bytes()
    ref_info = json.loads(ref.with_suffix(".json").read_text())
    if ref_info["sha256"] != fingerprint(reference) or ref_info["inputs"]["mode"] != "lto":
        raise ValueError("RELEASE reference build record does not match its output")
    sys.path.insert(0, str(tree / "kits/XnuPrelink"))
    from fileset_match import match_images
    from fileset_emit import emit_images
    pairing = match_images(donor, native, reference_data=reference)
    if pairing.get("reference_sha256") != ref_info["sha256"]:
        raise ValueError("Matcher did not consume the verified RELEASE reference")
    del reference
    # Run the same relocation and missing-reference accounting without installing a candidate.
    image, trial = emit_images(donor, native, pairing, prelink["roots"])
    del image
    reviewed = json.loads((results / "reviewed-abi.json").read_text())
    summary = compare(baseline, trial, reviewed, pairing)
    (results / "release-comparison.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"With reference: {summary['remaining_targets']} targets, {summary['remaining_references']} references; "
          f"{len(summary['newly_matched'])} gained, {len(summary['newly_unresolved'])} lost, "
          f"{len(summary['changed_reviewed_bindings'])} previously reviewed bindings changed")


if __name__ == "__main__":
    main()
