#!/usr/bin/env python3
"""Generate a deterministic synthetic native ADPath dataset and independent totals."""

import argparse
import json
from pathlib import Path


def write_dataset(path: Path, cohorts: int) -> None:
    def entity(prefix, kind, suffix, environment, **attributes):
        return {
            "id": f"{prefix}.{suffix}",
            "name": suffix,
            "kind": kind,
            "environment": environment,
            "authority": "synthetic.example",
            "evidence": "Synthetic identity record",
            **attributes,
        }

    def relationship(prefix, name, source, target, kind, status="observed"):
        return {
            "id": f"{prefix}.{name}",
            "from": f"{prefix}.{source}",
            "to": f"{prefix}.{target}",
            "kind": kind,
            "status": status,
            "evidence": "Synthetic relationship record",
        }

    def entities():
        for index in range(cohorts):
            prefix = f"qa{index:06}"
            ad = "active_directory"
            cloud = "entra_id"
            yield entity(prefix, "user", "person", ad, enabled=True)
            yield entity(prefix, "group", "group", ad, privileged=False)
            yield entity(prefix, "group", "admins", ad, privileged=True)
            yield entity(prefix, "computer", "asset", ad, criticality="critical")
            yield entity(prefix, "user", "cloud-person", cloud, enabled=True)
            yield entity(prefix, "user", "guest", cloud, guest=True)
            yield entity(prefix, "directory_role", "role", cloud, privileged=True)

    def relationships():
        for index in range(cohorts):
            prefix = f"qa{index:06}"
            yield relationship(prefix, "membership", "person", "group", "member_of")
            yield relationship(prefix, "nesting", "group", "admins", "member_of")
            yield relationship(prefix, "admin", "admins", "asset", "administers")
            yield relationship(prefix, "unverified", "person", "admins", "member_of", "unknown")
            yield relationship(prefix, "link", "person", "cloud-person", "hybrid_link")
            yield relationship(prefix, "assignment", "guest", "role", "role_assignment")

    def write_records(output, records):
        for index, record in enumerate(records):
            if index:
                output.write(",")
            output.write(json.dumps(record, separators=(",", ":")))

    metadata = {
        "schema_version": 1,
        "id": f"qa-scale-{cohorts}",
        "name": f"Synthetic hybrid dataset with {cohorts} cohorts",
        "captured_at": "2026-06-01T00:00:00Z",
        "source": "ADPath synthetic scale generator",
    }
    with path.open("x", encoding="utf-8", newline="\n") as output:
        output.write(json.dumps(metadata, separators=(",", ":"))[:-1])
        output.write(',"entities":[')
        write_records(output, entities())
        output.write('],"relationships":[')
        write_records(output, relationships())
        output.write("]}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cohorts", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new native JSON file")
    args = parser.parse_args()
    if not 1 <= args.cohorts <= 14_000:
        parser.error("--cohorts must be between 1 and 14,000 for this dataset profile")
    write_dataset(args.output, args.cohorts)
    print(json.dumps({
        "cohorts": args.cohorts,
        "input_bytes": args.output.stat().st_size,
        "entities": 7 * args.cohorts,
        "relationships": 6 * args.cohorts,
        "observed_relationships": 5 * args.cohorts,
        "access_components": 3 * args.cohorts,
        "findings": 4 * args.cohorts,
        "findings_by_severity": {
            "informational": args.cohorts,
            "medium": 2 * args.cohorts,
            "high": args.cohorts,
        },
    }, sort_keys=True))


if __name__ == "__main__":
    main()
