"""Select vnode descriptor bindings whose native definition matches the donor ABI."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path("kits/XnuPrelink").resolve()))
from kc_image import Image


def matches(image, fixups, address, expected):
    name = fixups.get(address + 8)
    arguments = fixups.get(address + 24)
    if not name or not arguments:
        return False
    scalars = (image.read(address, 4) + image.read(address + 16, 4)
               + image.read(address + 32, 20) + image.read(address + 56, 8))
    offsets = [*expected["argument_offsets"], -1]
    packed = struct.pack(f"<{len(offsets)}i", *offsets)
    return (image.cstring(name[0]) == expected["name"]
            and scalars.hex() == expected["scalar_bytes"]
            and image.read(arguments[0], len(packed)) == packed)


def object_matches(image, fixups, definitions, address, expected):
    if "points_to" in expected:
        pointer = fixups.get(address)
        return pointer is not None and definitions.get(expected["points_to"]) == {pointer[0]}
    if "smr_pointer" in expected:
        slots = definitions.get(expected["smr_pointer"], set())
        return (len(slots) == 1 and fixups.get(next(iter(slots)), (None,))[0] == address
                and image.read(address, 16) == struct.pack("<QQ", 2, 2))
    if expected == {"zero_int": True}:
        sec = image.section(address)
        return sec is not None and (sec["name"] in ("__common", "__bss")
                                    or image.read(address, 4) == bytes(4))
    raise ValueError("Unknown fuxi data object check")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--fixture", type=Path, default=Path(".github/fuxi/fileset-fuxi-24A446-symbols.json"))
    parser.add_argument("--report", type=Path, default=Path("../results/vnode-layout.json"))
    args = parser.parse_args()
    if args.native is None:
        native = json.loads(Path("../results/native.json").read_text())
        raw = Path(native["native"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != native["native_sha256"]:
            raise ValueError("Native build record differs from input")
    else:
        raw = args.native.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    image = Image(raw)
    fixups = image.fixups()
    fixture = args.fixture
    rules = json.loads(fixture.read_text())
    targets = {e["native_symbol"]: set() for e in rules["data"] if "vnode_layout" in e}
    for entry in rules["data"]:
        check = entry.get("native_object_check")
        if check:
            targets[entry["native_symbol"]] = set()
            for key in ("points_to", "smr_pointer"):
                if key in check:
                    targets[check[key]] = set()
    for address, names in image.symbols().items():
        for name in names:
            if name in targets:
                targets[name].add(address)
    kept, status, objects = [], {}, {}
    for entry in rules["data"]:
        if "vnode_layout" in entry:
            name = entry["native_symbol"]
            addresses = targets[name]
            if len(addresses) != 1:
                status[name] = "absent" if not addresses else "ambiguous"
                continue
            if not matches(image, fixups, next(iter(addresses)), entry["vnode_layout"]):
                status[name] = "layout differs"
                continue
            status[name] = "verified"
        if check := entry.get("native_object_check"):
            name = entry["native_symbol"]
            addresses = targets[name]
            matched = len(addresses) == 1 and object_matches(image, fixups, targets, next(iter(addresses)), check)
            objects[name] = "verified" if matched else "absent, ambiguous or layout differs"
            if not matched:
                continue
        kept.append(entry)
    report = {"native_sha256": digest, "descriptors": status, "objects": objects}
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    # Filter this build's private copy before computing the matcher signature.
    if len(kept) != len(rules["data"]):
        rules["data"] = kept
        fixture.write_text(json.dumps(rules, indent=2) + "\n")
    print(f"Verified {sum(v == 'verified' for v in status.values())}/{len(status)} vnode layouts")


if __name__ == "__main__":
    main()
