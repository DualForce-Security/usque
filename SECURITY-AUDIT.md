# Security audit of usque v4.2.1

| | |
|---|---|
| **Target** | upstream [`Diniboy1123/usque`](https://github.com/Diniboy1123/usque) `v4.2.1`, commit `6aa03fc97d12848dce34eedbd187fb1077b5d1ea` |
| **Fork release** | [`v4.2.1-df1`](https://github.com/DualForce-Security/usque/releases/tag/v4.2.1-df1), commit `adc44157bcfa15edb3be99ea4851c43f6b195b44` |
| **Audited by** | DualForce-Security |
| **Date** | 2026-12-03 to 2026-12-07 |
| **Type** | Manual source review plus automated checks. No dynamic testing. |

## Verdict

**No trojan, backdoor, telemetry or other malicious behaviour was found.** The code does what it documents. The only changes it makes to a host are the ones the operator explicitly configures:

- it writes `config.json`;
- it opens the listeners the operator asks for;
- in `nativetun` mode, it creates its own interface.

The issues found are **known vulnerabilities in the Go toolchain and libraries**, plus **unsafe defaults and hardening gaps** in the implementation. Several of them are fixed in the `v4.2.1-df1` release of this fork, using pull requests that were already open upstream. The rest need configuration by the operator, and are listed below with what to do.

## Checks for malicious behaviour (all clean)

| Area | Result |
|---|---|
| Source integrity | Audited tree identical to upstream; `git fsck` clean; no hooks; the only committed binary (a PNG) has nothing appended |
| Network destinations | Only `api.cloudflareclient.com`, the Cloudflare MASQUE endpoints from the API response (plus `162.159.198.2` for HTTP/2), `cloudflareok.com/test` (connectivity probe, `portfw` only), and Quad9 DNS. No telemetry, analytics or update check |
| Listening ports | Only what the operator configures (proxy port, `portfw -L` / `-R`) |
| Running other programs | Only user-supplied `--on-connect` / `--on-disconnect` hooks (run directly, without a shell) and Windows `netsh` for interface setup. No compiled third-party package imports `os/exec` |
| Host changes | No services, startup entries, cron jobs, firewall or DNS changes |
| Hidden code | No `cgo`, `unsafe`, `go:linkname`, `go:embed`, `go:generate` or assembly in first-party code. `init()` functions in dependencies are trivial. `_docs/research/` is never compiled into the binary |
| Key material | The P-256 private key is generated locally with `crypto/rand`. Only the public key is sent to Cloudflare, and the key is never logged |
| Dependencies | `go mod verify` passes. The `connect-ip-go` fork (9 commits over upstream `d741d41`) contains protocol code only, and its module zip is byte-identical to git commit `66cba32` |
| TLS endpoint pinning | Sound. Go rejects empty certificate lists before the callback runs, CertificateVerify proves the server holds the pinned key, and no session cache is configured. The pin is trust-on-first-use from `register`, so the integrity of `config.json` protects the tunnel |

## Findings

**Status** refers to the `v4.2.1-df1` release of this fork.

| ID | Severity | Finding | Status in v4.2.1-df1 |
|---|---|---|---|
| H-1 | High | Proxy modes (`socks`, `http-proxy`, `l4-*`) bind to `0.0.0.0` by default. Authentication is on only if **both** `-u` and `-w` are set; with only one, it is silently off | **Open.** Always pass `-b 127.0.0.1` and both `-u` and `-w`, and firewall the port |
| H-2 | High | 20 known Go vulnerabilities reachable as upstream ships it (Go 1.26.3, `x/net` v0.56.0, `x/text` v0.38.0). They include HTTP/2 and TLS denial of service, `crypto/x509` trust of compromised intermediates (GO-2026-6809), and HTTP/1 desync after CONNECT (GO-2026-6605, -6613) | **Fixed** (upstream PR [#144](https://github.com/Diniboy1123/usque/pull/144)): Go 1.26.11, `x/net` v0.60.0. govulncheck reports 0 reachable. Note that `x/net` v0.57.0 alone is not enough |
| M-1 | Medium | `config.json` (private key and API access token) is created world-readable (0644) | **Fixed** (PR [#136](https://github.com/Diniboy1123/usque/pull/136)): written as `0600` |
| M-2 | Medium | `http-proxy` copies `Proxy-Authorization` (the proxy credentials) onto requests to destination servers | **Fixed** (PR [#137](https://github.com/Diniboy1123/usque/pull/137)): hop-by-hop headers are stripped |
| M-3 | Medium | The upstream release pipeline downloads GoReleaser unpinned and unverified, actions are pinned to tags, and binaries are unsigned | **Mitigated in this fork**: Actions are disabled, and releases are built reproducibly, with a signed tag and signed `SHA256SUMS` |
| M-4 | Medium | `nativetun` calls `ReadPacketZeroCopy(true)`, so every packet from the tunnel peer is written to the TUN device. Host services on `0.0.0.0` can be reached from the WARP side, for example by other Zero Trust devices | **Open.** Prefer `portfw` or the proxy modes. Otherwise, drop inbound NEW connections and forwarding on the TUN interface |
| M-5 | Medium | Unofficial client that identifies itself as "WARP for Android"; essentially one maintainer; a personal fork in the packet path; Cloudflare terminates the tunnel | **Inherent.** Treat the tunnel as untrusted transport, encrypt application traffic end to end, and keep a fallback path |
| L-1 | Low | Proxy credentials are passed as CLI flags, so they are visible in `ps` and `/proc` | **Open.** Mount `/proc` with `hidepid=2` |
| L-2 | Low | HTTP proxies have no server timeouts; credentials are compared in non-constant time | **Open** |
| L-3 | Low | Unchecked `Peers[0]` and slice indexing during `register` / `enroll` make a malformed API response panic; the `APIError` type assertion in `enroll` never matches | **Open** |
| L-4 | Low | The pin callback returns `nil` (accepts) on an empty certificate list. Go rejects that case earlier, so it cannot be reached today, but it should fail closed | **Open** |
| L-5 | Low | The `connect-ip-go` HTTP/2 capsule parser buffers without limit up to the announced length, and truncates lengths on 32-bit targets. Only a peer holding the pinned key could exploit this | **Open** |
| L-6 | Low | `--insecure` disables pinning entirely; hooks inherit the full process environment | **Open.** Never use `--insecure` |
| L-7 | Info | No test suite | **Partly addressed**: PRs #136 and #137 add tests |
| L-8 | Info | DNS defaults to plaintext UDP/53 to Quad9; the Dockerfile uses an unpinned `alpine:latest` | **Open** |

## Method and limitations

- **Done:**
  - Read all first-party source (about 5.8k lines) and the build, CI and release configuration.
  - Read the full diff of the `connect-ip-go` fork against its upstream.
  - Read the authentication path of `txthinking/socks5`.
  - Searched all 1,069 compiled third-party files for exec, network dials, file writes, `init()` and embedded URLs.
  - Ran `go mod verify`, `go vet`, builds for Linux, Windows and macOS, and govulncheck (database of 2026-11-24, re-run on 2026-12-07).
  - Confirmed the pinning behaviour against the Go `crypto/tls` source.
  - Reviewed PRs #144, #136 and #137 line by line before including them.
- **Not done:**
  - No dynamic analysis or traffic capture.
  - No fuzzing.
  - No line-by-line review of quic-go, gVisor, wireguard-go, the `golang.org/x/*` modules, cobra or netlink. Their checksums were verified.
- **Scope:** the audit covers only the commits named above. **Re-audit every new version**, and recompute and verify the hashes yourself rather than trusting this file. See [FORK.md](FORK.md) for the verification procedure.
