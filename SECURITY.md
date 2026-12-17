# Security Policy

## Supported versions

AOTopsy is a static analysis tool. Security-relevant fixes land on the latest release line.

| Version | Supported |
|---------|-----------|
| Latest `v1.x` release | ✅ |
| `develop` (rolling) | Best-effort |
| Older tags | ❌ |

## Reporting a vulnerability

Report suspected vulnerabilities — especially anything where a **malicious `libapp.so`
could crash, hang, or achieve code execution in the parser** — privately via GitHub
Security Advisories ("Report a vulnerability" on the repository **Security** tab). Please
do not open a public issue for exploitable parser bugs. Include the input snapshot (or a
minimized reproducer) and the command used.

AOTopsy ingests untrusted binaries by design. The snapshot parser is being hardened with
Go native fuzzing (`go test -fuzz`) and property invariants so that malformed or
unknown-format input fails safely rather than desyncing or crashing.

## Verifying release binaries

Every [release](https://github.com/BroNils/aotopsy/releases) ships a `SHA256SUMS.txt`.
Verify the archive you downloaded before running it:

```bash
# 1. download the archive + SHA256SUMS.txt from the release, then:
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Releases cut by the automated pipeline (`.github/workflows/release.yml`) additionally
ship a **keyless Sigstore signature** of the checksum file and a **SLSA build-provenance
attestation** for each binary — no stored keys, bound to the GitHub Actions build via
OIDC. Verify them with:

```bash
# checksum-file signature (cosign v2+):
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp 'https://github.com/BroNils/aotopsy/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS.txt

# build provenance of a downloaded release archive, checksum file, or SBOM
# (release.yml attests dist/*.tar.gz, dist/*.zip, dist/SHA256SUMS.txt, dist/*.sbom.json):
gh attestation verify ./aotopsy_<version>_<os>_<arch>.tar.gz --repo BroNils/aotopsy
gh attestation verify ./SHA256SUMS.txt --repo BroNils/aotopsy
```

## Responsible use

AOTopsy runs entirely offline and does not transmit analyzed binaries or extracted data
anywhere. Use it on software you own, or that you are authorized to analyze: your own
apps, malware samples you are investigating, or targets inside the scope of a bug bounty
program or vulnerability disclosure policy.

- Do not use it to analyze software you have no right to analyze, to circumvent licensing,
  DRM, or anti-cheat, or to gain unauthorized access to anything. The maintainers do not
  support or endorse such use.
- Laws and license terms about reverse engineering differ by jurisdiction and by product.
  Checking them before you start is the operator's responsibility.
- Report vulnerabilities you find in someone else's app to its vendor, following their
  disclosure policy.
- Secrets, keys, or endpoints recovered from any binary are the operator's responsibility
  and must not be committed to this repository.
- Test binaries (`samples/`) are never committed or redistributed. Do not open issues or
  pull requests that attach application binaries you do not have the right to share.
