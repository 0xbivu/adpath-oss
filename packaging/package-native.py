#!/usr/bin/env python3
"""Package a native candidate and the supplied hardware-target build inventories."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile


def license_rows(path: Path):
    inventory = json.loads(path.read_text(encoding="utf-8"))
    if inventory.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path.name} must be a CycloneDX JSON inventory")
    for component in inventory.get("components", []):
        licenses = []
        for choice in component.get("licenses", []):
            identifier = choice.get("license", {})
            value = choice.get("expression") or identifier.get("id") or identifier.get("name")
            if value:
                licenses.append(value)
        yield (
            path.name,
            component["name"],
            component.get("version", ""),
            " | ".join(licenses) or "UNDECLARED",
        )


def add_file(archive, path, mode):
    entry = zipfile.ZipInfo(path.name)
    entry.create_system = 3
    entry.external_attr = (0o100000 | mode) << 16
    entry.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(entry, path.read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new package directory")
    parser.add_argument("--bom", action="append", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.target):
        parser.error("invalid target name")
    if len({item.name for item in args.bom}) != len(args.bom):
        parser.error("inventory filenames must be unique")

    executable = args.binary.resolve(strict=True)
    result = subprocess.run(
        [executable, "--json", "version"], capture_output=True, check=True, text=True, timeout=10
    )
    version = json.loads(result.stdout)["version"]
    if not re.fullmatch(r"[A-Za-z0-9.+-]+", version):
        raise ValueError("unexpected version reported by candidate binary")

    rows = sorted({row for bom in args.bom for row in license_rows(bom)})
    args.output.mkdir(parents=True, exist_ok=False)
    license_inventory = args.output / "dependency-licenses.tsv"
    license_inventory.write_text(
        "Inventory\tComponent\tVersion\tDeclared license\n" +
        "".join("\t".join(row) + "\n" for row in rows),
        encoding="utf-8",
        newline="\n",
    )
    source = Path(__file__).resolve().parent.parent
    archive_path = args.output / f"adpath-{version}-{args.target}.zip"
    with zipfile.ZipFile(archive_path, mode="x", compresslevel=6) as archive:
        add_file(archive, executable, 0o755)
        add_file(archive, source / "LICENSE", 0o644)
        add_file(archive, source / "docs/deployment/standalone.md", 0o644)
        add_file(archive, license_inventory, 0o644)
        for bom in sorted(args.bom):
            add_file(archive, bom, 0o644)

    with archive_path.open("rb") as archive:
        digest = hashlib.file_digest(archive, "sha256").hexdigest()
    (args.output / "SHA256SUMS").write_text(
        f"{digest}  {archive_path.name}\n", encoding="utf-8", newline="\n"
    )
    print(f"{archive_path.name} packaged with {len(rows)} dependency license entries")


if __name__ == "__main__":
    main()
