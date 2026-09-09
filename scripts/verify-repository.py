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
        require(signing["status"] == "active" and signing["key_fingerprint"] == FPR, "signing authority drift")
        security = data["security"]
        for key in ("unsigned_packages_allowed", "unsigned_release_metadata_allowed", "silent_snapshot_replacement_allowed", "github_token_storage_in_repository_allowed"):
            require(security[key] is False, f"security invariant weakened: {key}")
        require(security["trust_root_changes_require_consumer_candidate"] is True, "consumer candidate gate removed")
        require(security["package_source_provenance_required"] is True, "provenance requirement removed")
        require(data["status"] == "snapshot-admitted", "invalid repository status")
        require(data["pending_gate"] == "consumer-bind-and-install-reaperctl-0.2.0-1", "pending gate drift")

        pub = ROOT / signing["public_key_path"]
        require(pub.is_file() and sha256(pub) == PUB_SHA == signing["public_key_sha256"], "public key drift")
        manifest_sha = data["snapshots"]["current_snapshot_manifest_sha256"]
        require(manifest_sha == "9c14b692ade5ea52a3a8e0460e584cc363ae1cbd864cb6439f81b8753cf6f647", "current manifest identity drift")
        require(sha256(MANIFEST) == manifest_sha, "snapshot manifest drift")
        require(data["snapshots"]["current_snapshot_id"] == "2026-09-09.2", "snapshot contract id drift")
        require(data["snapshots"]["previous_snapshot_id"] == "2026-09-09.1", "previous snapshot id drift")
        require(data["snapshots"]["previous_snapshot_manifest_sha256"] == "51be57e06807e179f13da827fd0ca91041d384960866f6180682ff51faf19d56", "previous snapshot evidence drift")

        snap = json.loads(SNAPSHOT.read_text())
        require(snap["snapshot_id"] == data["snapshots"]["current_snapshot_id"], "snapshot id drift")
        require(snap["signing_key_fingerprint"] == FPR, "snapshot key drift")
        require(snap["consumer_trust_root_installed"] is True, "consumer trust-root continuity drift")
        require(snap["consumer_live_packages"] == ["reaper-workspace-status=1.0.0-1"], "consumer package continuity drift")
        require(snap["pending_gate"] == "publish-and-bind-snapshot-2026-09-09.2", "snapshot pending gate drift")

        listed: set[str] = set()
        for line in MANIFEST.read_text().splitlines():
            digest, rel = line.split(maxsplit=1)
            rel = rel.lstrip("*")
            path = ROOT / rel
            require(path.is_file() and sha256(path) == digest, f"snapshot member drift: {rel}")
            listed.add(rel.removeprefix("./"))
        require("SNAPSHOT.json" in listed and "keys/reaper-debian-repo.gpg" in listed, "snapshot binding incomplete")
        require(sha256(ROOT / "dists/trixie/Release") == snap["release_sha256"], "Release drift")
        require(sha256(ROOT / "dists/trixie/InRelease") == snap["inrelease_sha256"], "InRelease drift")
        require(sha256(ROOT / "dists/trixie/Release.gpg") == snap["release_gpg_sha256"], "Release.gpg drift")
        require(sha256(ROOT / "dists/trixie/main/binary-amd64/Packages") == snap["packages_sha256"], "Packages drift")
        require(sha256(ROOT / "dists/trixie/main/binary-amd64/Packages.gz") == snap["packages_gz_sha256"], "Packages.gz drift")

        expected = {
            "reaper-workspace-status": ("1.0.0-1", "all", "a2f5fa8679720368b30377d10a541f8dd95cddfa9d8e5b39e6b433f0e346fe8b"),
            "reaperctl": ("0.2.0-1", "all", "5fe9b91748c600e85623d8341a8ad619e62f7f80c5c4bfce40d3ac39e71361d9"),
        }
        packages = snap["packages"]
        require({p["name"] for p in packages} == set(expected), "package set drift")
        packages_text = (ROOT / "dists/trixie/main/binary-amd64/Packages").read_text()
        for pkg in packages:
            version, architecture, digest = expected[pkg["name"]]
            require((pkg["version"], pkg["architecture"], pkg["deb_sha256"]) == (version, architecture, digest), f"package identity drift: {pkg['name']}")
            require(pkg["deb_path"] in listed, f"package not bound by snapshot: {pkg['name']}")
            deb = ROOT / pkg["deb_path"]
            require(sha256(deb) == digest, f"package hash drift: {pkg['name']}")
            require(f"SHA256: {digest}" in packages_text and f"Filename: {pkg['deb_path']}" in packages_text, f"Packages index missing binding: {pkg['name']}")
            meta = [subprocess.check_output(["dpkg-deb", "-f", str(deb), field], text=True).strip() for field in ("Package", "Version", "Architecture")]
            require(meta == [pkg["name"], version, architecture], f"package metadata drift: {pkg['name']}")
        ctl = next(p for p in packages if p["name"] == "reaperctl")
        require(ctl["source_repository"] == "taylorfrey529-ai/reaper-golden-master", "reaperctl source repository drift")
        require(ctl["source_commit"] == "0e657d7f76665a1ea9b61f7426f8c82986d83c43", "reaperctl source commit drift")
        require(ctl["build_commit"] == "466bef73a53f89e08fa8d07d9f166203d101c62f", "reaperctl build commit drift")
        require(ctl["build_run_id"] == "34296813002", "reaperctl build run drift")

        run_ok("gpgv", "--keyring", str(pub), str(MANIFEST_SIG), str(MANIFEST))
        run_ok("gpgv", "--keyring", str(pub), str(ROOT / "dists/trixie/InRelease"))
        run_ok("gpgv", "--keyring", str(pub), str(ROOT / "dists/trixie/Release.gpg"), str(ROOT / "dists/trixie/Release"))
    except (OSError, KeyError, json.JSONDecodeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"repository verification failed: {exc}", file=sys.stderr)
        return 1
    print("Private Debian repository signed multi-package snapshot verification PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
