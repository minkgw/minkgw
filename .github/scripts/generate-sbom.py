#!/usr/bin/env python3
"""Write an SPDX 2.3 SBOM of the crates that a release binary contains.

Usage: generate-sbom.py PACKAGE TARGET OUTPUT-FILE

The crates come from `cargo tree`, without build dependencies and procedural
macros, because these are not part of the binary. Tools that read `cargo
metadata` or `Cargo.lock` also list optional crates that are never compiled,
such as another TLS library.
"""
import datetime
import json
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
REPOSITORY = "https://github.com/minkgw/minkgw"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
LINE = re.compile(r"(?P<name>\S+) v(?P<version>\S+)(?: \((?P<source>[^)]*)\))?\t(?P<license>.*)")


def parse_tree(tree: str) -> list[tuple[str, str, str]]:
    """Return the sorted unique (name, version, license) of `cargo tree` output."""
    crates = set()
    for line in filter(None, tree.splitlines()):
        match = LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"unexpected line from cargo tree: {line!r}")
        # Before SPDX expressions, crates.io used "/" for OR.
        crate_license = re.sub(r"\s*/\s*", " OR ", match["license"])
        crates.add((match["name"], match["version"], crate_license or "NOASSERTION"))
    return sorted(crates)


def spdx(binary: str, target: str, crates: list[tuple[str, str, str]], lock: dict, created: str, revision: str) -> dict:
    """Return the SPDX document for `binary`, whose crates are locked in `lock`."""
    locked = {(package["name"], package["version"]): package for package in lock["package"]}
    packages, relationships, root = [], [], None
    for name, version, crate_license in crates:
        source = locked[name, version].get("source")
        package = {
            "SPDXID": "SPDXRef-crate-" + re.sub(r"[^A-Za-z0-9.-]", "-", f"{name}-{version}"),
            "name": name,
            "versionInfo": version,
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": crate_license,
            "copyrightText": "NOASSERTION",
            "downloadLocation": "NOASSERTION",
        }
        if source == CRATES_IO:
            package["downloadLocation"] = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
            package["checksums"] = [
                {"algorithm": "SHA256", "checksumValue": locked[name, version]["checksum"]}
            ]
            package["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:cargo/{name}@{version.replace('+', '%2B')}",
                }
            ]
        elif source is None:
            package["downloadLocation"] = f"git+{REPOSITORY}@{revision}"
        else:
            package["downloadLocation"] = source
        packages.append(package)
        if name == binary:
            root = package["SPDXID"]
    if root is None:
        raise ValueError(f"cargo tree does not list {binary}")
    relationships.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root})
    for package in packages:
        if package["SPDXID"] != root:
            relationships.append(
                {"spdxElementId": root, "relationshipType": "CONTAINS", "relatedSpdxElement": package["SPDXID"]}
            )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{binary}-{target}",
        "documentNamespace": f"{REPOSITORY}/sbom/{revision}/{binary}-{target}",
        "creationInfo": {"created": created, "creators": ["Organization: minkgw", "Tool: generate-sbom.py"]},
        "packages": packages,
        "relationships": relationships,
    }


def main(args: list[str]) -> int:
    if len(args) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    package, target, output = args

    def run(*command: str) -> str:
        return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout

    tree = run(
        "cargo", "tree", "--locked", "--package", package, "--target", target,
        "--edges", "normal,no-proc-macro", "--prefix", "none", "--no-dedupe", "--format", "{p}\t{l}",
    )
    crates = parse_tree(tree)
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    created = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = spdx(package, target, crates, lock, created, run("git", "rev-parse", "HEAD").strip())
    pathlib.Path(output).write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    print(f"{output}: {len(crates)} crates")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
