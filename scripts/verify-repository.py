#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "REPOSITORY.json"
SNAPSHOT = ROOT / "SNAPSHOT.json"
MANIFEST = ROOT / "SNAPSHOT.sha256"
MANIFEST_SIG = ROOT / "SNAPSHOT.sha256.asc"
FPR = "EAE567EB437C007F46A58BDCA76356FF985B3F3B"
PUB_SHA = "7dc135b64febe59163cd293718cb02e2a2b3ad9ffe7ec01ecf9d9c93ec10e077"
MANIFEST_SHA = "51be57e06807e179f13da827fd0ca91041d384960866f6180682ff51faf19d56"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def run_ok(*args: str) -> None:
    p = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode:
        raise ValueError(f"command failed ({p.returncode}): {' '.join(args)}: {p.stderr.strip()}")


def main() -> int:
    try:
        data = json.loads(CONTRACT.read_text())
        require(data["schema_version"] == 1, "schema drift")
        require(data["repository"] == {
            "full_name": "taylorfrey529-ai/reaper-debian-repo",
            "repository_id": "1362017734",
            "visibility": "private",
            "default_branch": "main",
            "role": "private_debian_package_distribution_authority",
        }, "repository identity drift")
        require(data["consumer"]["repository"] == "taylorfrey529-ai/reaper-golden-master", "consumer drift")
        require(data["consumer"]["branch"] == "full-os-mutable-layer", "consumer branch drift")
        require(data["compatibility"] == {
            "os": "Debian GNU/Linux", "release": "13", "codename": "trixie",
            "architectures": ["amd64"], "suites": ["trixie"], "components": ["main"],
        }, "compatibility drift")
        dist = data["distribution"]
        require(dist["transport"] == "authenticated_snapshot_sync", "transport drift")
        require(dist["apt_consumption"] == "local_file_repository", "APT mode drift")
        require(dist["local_root"] == "/mnt/data/reaper-apt-repository", "local root drift")
        require(dist["github_credentials_in_apt_configuration_allowed"] is False, "APT GitHub credential invariant weakened")
        require(dist["direct_network_apt_authentication_allowed"] is False, "direct authenticated APT transport forbidden")
        signing = data["signing"]
        require(signing["required"] is True and signing["secret_key_material_allowed_in_repository"] is False, "signing invariant weakened")
        require(signing["signed_by_scope_required"] is True, "Signed-By requirement weakened")
        security = data["security"]
        for key in ("unsigned_packages_allowed", "unsigned_release_metadata_allowed", "silent_snapshot_replacement_allowed", "github_token_storage_in_repository_allowed"):
            require(security[key] is False, f"security invariant weakened: {key}")
        require(security["trust_root_changes_require_consumer_candidate"] is True, "consumer candidate gate removed")
        require(security["package_source_provenance_required"] is True, "provenance requirement removed")

        if data["status"] == "bootstrap":
            require(signing["status"] == "pending-admission" and signing["key_fingerprint"] is None, "bootstrap signing state drift")
            require(data["pending_gate"] == "signing-key-admission-and-first-signed-snapshot", "bootstrap gate drift")
            print("Private Debian repository bootstrap verification PASSED")
            return 0

        require(data["status"] == "snapshot-admitted", "invalid repository status")
        require(signing["status"] == "active" and signing["key_fingerprint"] == FPR, "signing authority drift")
        pub = ROOT / signing["public_key_path"]
        require(pub.is_file() and sha256(pub) == PUB_SHA == signing["public_key_sha256"], "public key drift")
        require(sha256(MANIFEST) == MANIFEST_SHA == data["snapshots"]["current_snapshot_manifest_sha256"], "snapshot manifest drift")
        snap = json.loads(SNAPSHOT.read_text())
        require(snap["snapshot_id"] == "2026-09-09.1" == data["snapshots"]["current_snapshot_id"], "snapshot id drift")
        require(snap["signing_key_fingerprint"] == FPR, "snapshot key drift")
        require(snap["consumer_trust_root_installed"] is False, "snapshot may not claim live trust root")
        require(snap["consumer_live_package_installed"] is False, "snapshot may not claim live package install")
        require(data["pending_gate"] == "consumer-trust-root-candidate-approval-and-live-install", "pending gate drift")

        listed: set[str] = set()
        for line in MANIFEST.read_text().splitlines():
            digest, rel = line.split(maxsplit=1)
            rel = rel.lstrip("*")
            path = ROOT / rel
            require(path.is_file() and sha256(path) == digest, f"snapshot member drift: {rel}")
            listed.add(rel.removeprefix("./"))
        require("SNAPSHOT.json" in listed and "keys/reaper-debian-repo.gpg" in listed, "snapshot binding incomplete")
        pkg = snap["package"]
        require(pkg["deb_path"] in listed, "package not bound by snapshot")
        deb = ROOT / pkg["deb_path"]
        require(sha256(deb) == pkg["deb_sha256"], "package hash drift")
        require(sha256(ROOT / "dists/trixie/Release") == snap["release_sha256"], "Release drift")
        require(sha256(ROOT / "dists/trixie/InRelease") == snap["inrelease_sha256"], "InRelease drift")
        require(sha256(ROOT / "dists/trixie/Release.gpg") == snap["release_gpg_sha256"], "Release.gpg drift")
        require(sha256(ROOT / "dists/trixie/main/binary-amd64/Packages") == snap["packages_sha256"], "Packages drift")
        packages = (ROOT / "dists/trixie/main/binary-amd64/Packages").read_text()
        require(f"SHA256: {pkg['deb_sha256']}" in packages and f"Filename: {pkg['deb_path']}" in packages, "Packages does not bind package")
        run_ok("gpgv", "--keyring", str(pub), str(MANIFEST_SIG), str(MANIFEST))
        run_ok("gpgv", "--keyring", str(pub), str(ROOT / "dists/trixie/InRelease"))
        run_ok("gpgv", "--keyring", str(pub), str(ROOT / "dists/trixie/Release.gpg"), str(ROOT / "dists/trixie/Release"))
        meta = [
            subprocess.check_output(["dpkg-deb", "-f", str(deb), field], text=True).strip()
            for field in ("Package", "Version", "Architecture")
        ]
        require(meta == [pkg["name"], pkg["version"], pkg["architecture"]], "package metadata drift")
    except (OSError, KeyError, json.JSONDecodeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"repository verification failed: {exc}", file=sys.stderr)
        return 1
    print("Private Debian repository signed snapshot verification PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
