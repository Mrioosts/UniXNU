"""Select vnode descriptor bindings whose native definition matches the donor ABI."""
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


def main():
    results = Path("../results")
    native = json.loads((results / "native.json").read_text())
    raw = Path(native["native"]).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != native["native_sha256"]:
        raise ValueError("Native build record does not match the prelink input")
    image = Image(raw)
    fixups = image.fixups()
    fixture = Path("kits/XnuPrelink/fixtures/fileset-fuxi-24A446-symbols.json")
    rules = json.loads(fixture.read_text())
    targets = {e["native_symbol"]: set() for e in rules["data"] if "vnode_layout" in e}
    for address, names in image.symbols().items():
        for name in names:
            if name in targets:
                targets[name].add(address)
    kept, status = [], {}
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
        kept.append(entry)
    report = {"native_sha256": digest, "descriptors": status}
    (results / "vnode-layout.json").write_text(json.dumps(report, indent=2) + "\n")
    # Only the runner's copy of the fixture is filtered; matching stays strict.
    if len(kept) != len(rules["data"]):
        rules["data"] = kept
        fixture.write_text(json.dumps(rules, indent=2) + "\n")
    print(f"Verified {sum(v == 'verified' for v in status.values())}/{len(status)} vnode layouts")


if __name__ == "__main__":
    main()
