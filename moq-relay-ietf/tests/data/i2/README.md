<!--
SPDX-FileCopyrightText: 2026 Teremoq contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# I2 synthetic TLS fixtures

These five DER files are byte-for-byte copies of the public I1 test fixtures in
`moq-native-ietf/tests/data`. They are copied inside the package boundary so an
isolated `moq-relay-ietf` source package can compile its tests without reading a
sibling crate.

The CA, server identity, and client-A identity are synthetic and intended only
for QUINN/rustls tests. **The private keys are public test material and must
never be used by a deployed endpoint.** Tests consume fixed bytes and do not
generate certificates at runtime. Each binary has an adjacent REUSE sidecar and
the exact provenance hashes are recorded in `SHA256SUMS`.
