<!--
SPDX-FileCopyrightText: 2026 Teremoq contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# C1 synthetic TLS fixtures

These fixed DER files are byte-for-byte copies of the existing public I1 test
fixtures. They contain a synthetic CA and server identity used only by real
QUINN/rustls admission tests. The private key is public test material and must
never be used by a deployed endpoint. Tests do not generate certificates at
runtime, log certificate contents, or assign production identity to them.

Every binary has an adjacent REUSE sidecar. `SHA256SUMS` records the exact
provenance hashes.
