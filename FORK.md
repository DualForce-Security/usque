# DualForce-Security fork of usque

This is a security-maintained fork of [Diniboy1123/usque](https://github.com/Diniboy1123/usque).

- **Release branch:** `df-release`
- **Releases:** GPG-signed tags named `v<upstream>-df<n>`

## Why this fork exists

Upstream `v4.2.1` (commit `6aa03fc`) received an independent security audit, completed on 2026-12-07.

- **Malicious code:** the audit found none. That covers trojans, backdoors, telemetry, hidden listeners and changes to the host.
- **Vulnerabilities:** it confirmed known vulnerabilities and weak defaults that already have fixes proposed as upstream pull requests, which have not been merged yet.

This fork ships the audited code plus exactly those fixes, so they can be used today.

The full audit, including the findings that remain open and how to mitigate them, is in [SECURITY-AUDIT.md](SECURITY-AUDIT.md).

## Differences from upstream `v4.2.1`

| Commit | Upstream PR | Change |
|---|---|---|
| `Update Go 1.26 and HTTP/2 dependencies…` | [#144](https://github.com/Diniboy1123/usque/pull/144) | Go 1.26.11, `golang.org/x/net` v0.60.0 (with `x/crypto` v0.57.0, `x/sys` v0.48.0, `x/text` v0.42.0). Fixes the 20 reachable Go vulnerabilities; `govulncheck` reports 0 reachable. |
| `Align Docker builder and documented minimum…` | [#144](https://github.com/Diniboy1123/usque/pull/144) | Dockerfile and README require Go 1.26.11. |
| `Fix config receiver semantics and permissions` | [#136](https://github.com/Diniboy1123/usque/pull/136) | `config.json` (private key and access token) is written with mode `0600` instead of being world-readable. |
| `httpproxy: fix proxy lifecycle and hop-by-hop headers` | [#137](https://github.com/Diniboy1123/usque/pull/137) | `http-proxy` no longer forwards `Proxy-Authorization` (the proxy credentials) or other hop-by-hop headers to destination servers. |

- **Authorship:** each fix is cherry-picked with its original author kept, and `-x` records the upstream commit it came from.
- **No other code changes:** nothing else in usque's code differs from upstream.

## Verifying a release

**Signing key:** releases are tagged and signed with this OpenPGP key:

```
Dmitry Slinkov <dmitry@df-sec.com>
ed25519 102592C8100801FE1E6BD3B660444C92C5740FB7
```

**Pinned hashes:** each GitHub release lists the commit, the tree, and the reproducible linux/amd64 binary SHA-256. Check them against the values you received through a separate channel, not only against this repository.

```
git clone https://github.com/DualForce-Security/usque && cd usque
git verify-tag v4.2.1-df1
git checkout --detach v4.2.1-df1
git rev-parse HEAD HEAD^{tree}          # compare with the pinned values
export GOTOOLCHAIN=local GOFLAGS=-mod=readonly   # Go 1.26.11
go mod verify
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags="-s -w -buildid= -X github.com/Diniboy1123/usque/cmd.version=v4.2.1-df1" -o usque .
sha256sum usque                         # compare with the pinned value
```

## Updating

When upstream merges these fixes or releases a new version, this fork will be re-based onto the new upstream release. **Every new fork release gets a fresh review first.**

- The upstream GitHub Actions release workflow is **disabled** in this fork. It downloads GoReleaser unpinned.
- Releases are built and signed manually, following the procedure above.
