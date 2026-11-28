# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities—especially cryptographic flaws, Noise XX handshake bugs, signature verification bypasses, or Tor/I2P local-IP egress leaks—privately via GitHub Security Advisories on `Foadsf/aethermesh`.

Do not open public issues for unpatched security vulnerabilities.

## Cryptographic & Privacy Design

- **Node Identity:** Ed25519 (`ed25519-dalek`) stored in `data_dir/identity.bin` (`0600` on Unix).
- **Direct E2E Encryption:** `Noise_XX_25519_ChaChaPoly_BLAKE2s` (`snow`).
- **Envelope Integrity:** Ed25519 signature over canonical `postcard` bytes excluding per-hop mutable `ttl`.
- **File Integrity:** Content-addressed BLAKE3 hashes verified upon reassembly.
- **Anonymous Egress Boundary:** `MeshEngine` strips `lan_addrs`, `known_lan_peers`, and `iroh_id` from Tor/I2P beacons and refuses to relay local `Payload::Beacon` frames onto anonymous overlays.
- **Release Provenance:** All official GitHub Releases include `SHA256SUMS.txt` and Sigstore SLSA build provenance attestations (`actions/attest-build-provenance`).
