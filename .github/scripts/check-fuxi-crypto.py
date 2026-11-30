"""Inspect the staged fuxi kernel and baseline-checked fileset from the core checkout."""
import hashlib
import hmac
import json
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path("kits/XnuPrelink").resolve()))
from fileset_layout import split_references
from kc_image import Image


def inspect_field(container, image, details, *, verify_digest):
    fields = [s for s in image.sections if s["name"] == "__fips_hmacs"]
    text = [s for s in image.sections if (s["segment"], s["name"]) == ("__TEXT_EXEC", "__text")]
    details.update(fields=fields, text_sections=text)
    if len(fields) != 1 or fields[0]["size"] != 32 or len(text) != 1 or not text[0]["size"]:
        raise ValueError(f"Unexpected corecrypto layout: {len(text)} code sections, "
                         f"HMAC field sizes {[s['size'] for s in fields]}")
    stored = container.read(fields[0]["va"], 32)
    actual = hmac.digest(bytes(1), container.read(text[0]["va"], text[0]["size"]), "sha256")
    details.update(stored_hmac=stored.hex(), calculated_hmac=actual.hex(),
                   matches=hmac.compare_digest(stored, actual))
    if verify_digest and not details["matches"]:
        raise ValueError("Stored HMAC does not match the executable text")


def audit_native(image, record, details):
    cpu_subtype = struct.unpack_from("<I", image.data, 8)[0] & 0xffffff
    if (image.kind, cpu_subtype) != (2, 2) or record["mode"] != "native-only":
        raise ValueError("Expected the staged native arm64e MH_EXECUTE")
    if record["native_sha256"] != details["sha256"]:
        raise ValueError("Staged native hash differs from the build record")
    # The emitter computes a new digest over the relocated .noctf text.
    inspect_field(image, image, details, verify_digest=False)
    details["split_seg_v2_references"] = sum(1 for _ in split_references(image))
    details["source_bootstrap_defined"] = any(
        "_source_corecrypto14_bootstrap" in names for names in image.symbols().values())
    if not details["split_seg_v2_references"] or not details["source_bootstrap_defined"]:
        raise ValueError("Expected split-segment v2 references and the defined source bootstrap")
    raw = Path(record["native"])
    if raw.suffix != ".noctf" or hashlib.sha256(raw.read_bytes()).hexdigest() != details["sha256"]:
        raise ValueError("Prelink input differs from the staged .noctf file")
    sealed_path = raw.with_suffix("")
    sealed = Image(sealed_path.read_bytes())
    seal_record = json.loads(Path(str(sealed_path) + ".crypto-hmac.json").read_text())
    details["sealed_build_output"] = result = {}
    inspect_field(sealed, sealed, result, verify_digest=True)
    if (hashlib.sha256(sealed.data).hexdigest() != seal_record["kernel_sha256"]
            or result["stored_hmac"] != seal_record["hmac_sha256"]):
        raise ValueError("Sealed build output differs from the upstream seal record")


def audit_fileset(image, record, details):
    sys.path.insert(0, str(Path("scripts").resolve()))
    from unixnu.kernel import check_prelink_regressions
    policy_dir = Path("out/fuxi") / os.environ["PROFILE"] / "fuxi/tree/scripts/policies"
    policy = json.loads((policy_dir / os.environ["PROFILE"] / "prelink-regression.json").read_text())
    if (image.kind != 12 or record["format"] != "MH_FILESET" or not record["candidate_written"]
            or not record["allow_missing"] or record["stub_symbol"] != "_unixnu_fileset_unmapped"
            or record["inputs"]["kernelcache_sha256"] != policy["kernelcache_sha256"]
            or record["candidate_sha256"] != details["sha256"]):
        raise ValueError("Fileset type, policy inputs or candidate digest mismatch")
    check_prelink_regressions(record, policy)
    for name in ("com.apple.kernel", "com.apple.kec.corecrypto"):
        details[name] = {}
        inspect_field(image, Image(image.data, image.entries[name][1]), details[name], verify_digest=True)


def main():
    mode = sys.argv[1]
    check = {"native": audit_native, "fileset": audit_fileset}[mode]
    directory = Path("out/fuxi") / os.environ["PROFILE"] / "fuxi/kernel"
    details = {}
    try:
        data = (directory / "kernel.macho").read_bytes()
        details["sha256"] = hashlib.sha256(data).hexdigest()
        check(Image(data), json.loads((directory / "kernel.json").read_text()), details)
        details["passed"] = True
    except Exception as error:
        details.update(passed=False, error=str(error))
        raise
    finally:
        report = json.dumps(details, indent=2) + "\n"
        (Path("../results") / f"{mode}-crypto.json").write_text(report)
        print(report, flush=True)


if __name__ == "__main__":
    main()
