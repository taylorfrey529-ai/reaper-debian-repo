# reaper-debian-repo

Private Debian package-distribution authority for the REAPER 7.79 workspace.

This repository is intentionally separate from `taylorfrey529-ai/reaper-golden-master`.

- `reaper-golden-master` owns continuation policy, Golden Master locks, mutation receipts, package-install policy, and admitted source/snapshot identities.
- `reaper-debian-repo` owns Debian package payloads, package indexes, signed Release metadata, immutable package-repository snapshots, and package provenance.

## Target

- OS: Debian GNU/Linux 13 (trixie)
- Architecture: amd64
- Suite: `trixie`
- Component: `main`
- Consumer transport: authenticated private-GitHub snapshot sync
- APT transport on the workstation: local `file:` repository

The workstation must not place GitHub credentials in APT configuration. An authenticated sync step retrieves an admitted snapshot from this private repository and places it at:

```text
/mnt/data/reaper-apt-repository
```

APT then consumes that snapshot locally with repository trust scoped by `Signed-By=`.

## Trust model

The GitHub repository being private controls who may retrieve repository content. It does **not** replace Debian repository signatures.

Every admitted package snapshot must include:

- `Packages`/compressed package index;
- `Release`;
- `InRelease`;
- `Release.gpg`;
- SHA-256 package/index hashes;
- source/provenance records;
- an immutable snapshot manifest.

Unsigned packages or unsigned Release metadata are not admitted. Secret signing-key material must never be committed here.

## Bootstrap state

The repository is currently in `bootstrap` state. No signing key or package snapshot is admitted yet. `REPOSITORY.json` is the authority for this state and names the next gate as `signing-key-admission-and-first-signed-snapshot`.

Until that gate passes, this repository is structurally bound to the workspace but is **not an APT trust root** and must not be added to `/etc/apt` as trusted package input.
