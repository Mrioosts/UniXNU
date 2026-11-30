"""Summarize the reviewed fuxi ABI targets against this run's actual native executable."""
import hashlib
from collections import Counter, defaultdict
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path("kits/XnuPrelink").resolve()))
from kc_image import Image


def main():
    location = Path("out/fuxi") / os.environ["PROFILE"] / "fuxi/kernel"
    results = Path("../results")
    rules = json.loads((Path(".github/fuxi") / "fileset-fuxi-24A446-symbols.json").read_text())
    native = json.loads((results / "native.json").read_text())
    data = Path(native["native"]).read_bytes()
    image = Image(data)
    digest = hashlib.sha256(data).hexdigest()
    mapping = json.loads((location / "kernel.map.json").read_text())
    if digest != native["native_sha256"] or mapping["inputs"] != dict(rules["inputs"], native_sha256=digest):
        raise ValueError("Native kernel, donor identity and map must refer to this run")
    reference = location.parent / "tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf"
    provenance = json.loads(reference.with_suffix(".json").read_text())
    if provenance["inputs"]["mode"] != "lto" or mapping.get("reference_sha256") != provenance["sha256"]:
        raise ValueError("Strict map did not use the built RELEASE/LTO reference")
    starts = set(image.function_starts())
    definitions = {}
    for address, names in image.symbols().items():
        for name in names:
            definitions.setdefault(name, set()).add(address)
    layouts = json.loads((location / "vnode-layout.json").read_text())
    if layouts["native_sha256"] != digest:
        raise ValueError("Data object verification used another native executable")
    checked = {**layouts["descriptors"], **layouts["objects"]}
    pairs = []
    for group in ("functions", "data"):
        for entry in rules[group]:
            name = entry["native_symbol"]
            addresses = definitions.get(name, set())
            if group == "functions":
                addresses = addresses & starts
            target = next(iter(addresses)) if len(addresses) == 1 else None
            found = mapping[group].get(entry["original"], {})
            pairs.append({"symbol": name, "original": entry["original"],
                          "native_definitions": [hex(a) for a in sorted(addresses)],
                          "bound": (target is not None and found.get("native") == hex(target)
                                    and checked.get(name, "verified") == "verified"),
                          "layout_check": checked.get(name),
                          "method": found.get("how")})
    summary = {"native_sha256": digest, "reviewed": len(pairs), "bound": sum(p["bound"] for p in pairs),
               "entries": pairs}
    summary["reference_sha256"] = provenance["sha256"]
    failed = location / "kernel.failed.json"
    record = json.loads((failed if failed.exists() else location / "kernel.json").read_text())
    if record.get("inputs") == mapping["inputs"] and "missing" in record:
        remaining = defaultdict(Counter)
        for kind in ("missing", "stubbed"):
            groups = record[kind]
            summary[kind + "_references"] = sum(sum(g.values()) for g in groups.values())
            for owner, group in groups.items():
                remaining[owner].update(group)
        summary.update(remaining_targets=len({a for group in remaining.values() for a in group}),
                       remaining_references=sum(sum(group.values()) for group in remaining.values()),
                       remaining_by_kext={k: {"targets": len(g), "references": sum(g.values())}
                                          for k, g in remaining.items()})
    (results / "reviewed-abi.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"{summary['bound']} of {summary['reviewed']} reviewed symbols match their native definitions")
    if "remaining_targets" in summary:
        print(f"Prelink: {summary['remaining_targets']} remaining targets, "
              f"{summary['missing_references']} missing and {summary['stubbed_references']} stubbed references")


    if summary["bound"] != summary["reviewed"]:
        raise ValueError("Some reviewed symbols did not bind to their unique native definitions; see reviewed-abi.json")


if __name__ == "__main__":
    main()
