#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "REPOSITORY.json"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def main() -> int:
    try:
        data = json.loads(CONTRACT.read_text(encoding="utf-8"))
        require(data.get("schema_version") == 1, "schema_version must be 1")
        repo = data["repository"]
        require(repo["full_name"] == "taylorfrey529-ai/reaper-debian-repo", "repository identity drift")
        require(repo["repository_id"] == "1362017734", "repository id drift")
        require(repo["visibility"] == "private", "repository must remain private")
        require(repo["default_branch"] == "main", "default branch drift")
        consumer = data["consumer"]
        require(consumer["repository"] == "taylorfrey529-ai/reaper-golden-master", "consumer repository drift")
        require(consumer["branch"] == "full-os-mutable-layer", "consumer branch drift")
        compat = data["compatibility"]
        require(compat["os"] == "Debian GNU/Linux", "OS drift")
        require(compat["release"] == "13", "release drift")
        require(compat["codename"] == "trixie", "codename drift")
        require(compat["architectures"] == ["amd64"], "architecture drift")
        require(compat["suites"] == ["trixie"], "suite drift")
        require(compat["components"] == ["main"], "component drift")
        dist = data["distribution"]
        require(dist["transport"] == "authenticated_snapshot_sync", "transport drift")
        require(dist["apt_consumption"] == "local_file_repository", "APT consumption drift")
        require(dist["local_root"] == "/mnt/data/reaper-apt-repository", "local root drift")
        require(dist["github_credentials_in_apt_configuration_allowed"] is False, "GitHub credentials may not be stored in APT config")
        signing = data["signing"]
        require(signing["required"] is True, "repository signing must remain mandatory")
        require(signing["secret_key_material_allowed_in_repository"] is False, "secret signing keys may not be committed")
        require(signing["signed_by_scope_required"] is True, "Signed-By scoping must remain mandatory")
        security = data["security"]
        for key in (
            "unsigned_packages_allowed",
            "unsigned_release_metadata_allowed",
            "silent_snapshot_replacement_allowed",
            "github_token_storage_in_repository_allowed",
        ):
            require(security[key] is False, f"security invariant weakened: {key}")
        require(security["trust_root_changes_require_consumer_candidate"] is True, "consumer candidate gate required for trust-root changes")
        require(security["package_source_provenance_required"] is True, "package provenance must remain required")
        require(data["status"] in {"bootstrap", "signed-authority", "snapshot-admitted"}, "invalid repository status")
        if data["status"] == "bootstrap":
            require(signing["status"] == "pending-admission", "bootstrap signing state must remain pending")
            require(signing["key_fingerprint"] is None, "bootstrap must not claim an admitted signing fingerprint")
            require(data["pending_gate"] == "signing-key-admission-and-first-signed-snapshot", "bootstrap pending gate drift")
    except (OSError, KeyError, json.JSONDecodeError, ValueError) as exc:
        print(f"repository verification failed: {exc}", file=sys.stderr)
        return 1
    print("Private Debian repository bootstrap verification PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
