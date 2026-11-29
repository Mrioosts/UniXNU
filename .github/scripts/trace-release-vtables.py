"""Replay the former fuxi rules with RELEASE and keep evidence for the lost table votes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    build = Path("out/fuxi") / os.environ["PROFILE"] / "fuxi"
    location = build / "kernel"
    # A native-only record may coexist with the strict failure report.
    failed = location / "kernel.failed.json"
    strict = json.loads((failed if failed.exists() else location / "kernel.json").read_text())
    pairing = json.loads((location / "kernel.map.json").read_text())
    donor = Path(strict["kernelcache"]).read_bytes()
    native = Path(strict["native"]).read_bytes()
    reference = (build / "tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf").read_bytes()
    inputs = {"kernelcache_sha256": digest(donor), "native_sha256": digest(native), "entry": "com.apple.kernel"}
    if (pairing["inputs"] != inputs or strict["inputs"] != inputs
            or pairing["reference_sha256"] != digest(reference) or strict["reference_sha256"] != digest(reference)):
        raise ValueError("Strict report, map and replay inputs disagree")
    kit = build / "tree/kits/XnuPrelink"
    name = "fileset-fuxi-24A446-symbols.json"
    rules = json.loads((Path(".github/fuxi") / name).read_text())
    batch = [r for r in rules["functions"] if r.get("review_run") == "46219415249"]
    # Keep the historical control stable if subsequent reviews add other rules.
    old = {**rules, **{kind: [r for r in rules[kind] if not r.get("review_run")]
                       for kind in ("functions", "data")}}
    control = (json.dumps(old, indent=2) + "\n").encode()
    if digest(control) != "ff6d17248ab73ed5166e6a1c19abf00082da66fca1613c850504224e160fb3eb":
        raise ValueError("Historical control fixture changed")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for module in kit.glob("*.py"):
            shutil.copyfile(module, root / module.name)
        shutil.copytree(kit / "fixtures", root / "fixtures")
        (root / "fixtures" / name).write_bytes(control)
        sys.path.insert(0, str(root))
        from fileset_match import match_images
        from kc_image import Image
        replay = match_images(donor, native, reference_data=reference)

    stock = Image(donor)
    stock_fixups = stock.fixups()
    image = Image(native)
    native_fixups = image.fixups()
    symbol_addresses = {}
    for address, names in image.symbols().items():
        for symbol in names:
            symbol_addresses.setdefault(symbol, set()).add(address)
    eligible = {"refs", "vtable-layout", "vtable-user", "metaclass-vtable"}
    tables = {}
    for rule in batch:
        if "vtable_evidence" not in rule:
            continue
        table = rule["vtable_evidence"]
        orig = int(table["original"], 16)
        native_table, = symbol_addresses[table["symbol"]]
        method, = symbol_addresses[rule["native_symbol"]]
        offset = 16 + 8 * table["slot"]
        left = stock_fixups[orig + offset]
        right = native_fixups[native_table + offset]
        if left[0] != int(rule["original"], 16) or right[0] != method or left[1:] != right[1:]:
            raise ValueError(f"Table slot contradicts reviewed identity: {rule['native_symbol']}")
        if table["symbol"] not in tables:
            mapped = replay["data"].get(table["original"], {})
            collisions = []
            for slot in range(table["slot_count"]):
                off = 16 + 8 * slot
                member = stock_fixups[orig + off]
                other = native_fixups[native_table + off]
                if member[1:] != other[1:]:
                    raise ValueError(f"PAC layout differs for {table['symbol']} slot {slot}")
                match = replay["functions"].get(hex(member[0]))
                if match and int(match["native"], 16) != other[0]:
                    collisions.append(dict(slot=slot, method=match["how"], candidate=match["name"]))
            tables[table["symbol"]] = {
                "baseline_table_method": table["origin_method"], "reference_table_mapping": mapped,
                "eligible_for_slot_votes": mapped.get("native") == hex(native_table) and mapped.get("how") in eligible,
                "other_owners_of_native_table": [o for o,v in replay["data"].items()
                                                 if v["native"] == hex(native_table) and o != table["original"]],
                "contradictory_slots_in_final_map": collisions, "targets": [],
            }
        tables[table["symbol"]]["targets"].append({
            "symbol": rule["native_symbol"], "slot": table["slot"],
            "control_binding": replay["functions"].get(rule["original"]),
            "current_binding": pairing["functions"].get(rule["original"]),
        })
    output = {"inputs": inputs, "reference_sha256": digest(reference), "tables": tables}
    Path("../results/release-vtable-trace.json").write_text(json.dumps(output, indent=2) + "\n")
    print(f"Replayed {sum(len(t['targets']) for t in tables.values())} targets across {len(tables)} verified native tables")


if __name__ == "__main__":
    main()
