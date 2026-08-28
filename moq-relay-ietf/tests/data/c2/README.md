<!--
SPDX-FileCopyrightText: 2026 Teremoq contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# C2 synthetic TLS fixtures

These fixed PEM fixtures are deterministic encodings of the synthetic public
C1 CA and server identity. They are used only for real loopback QUINN/rustls
C2 tests. The private key is public test material and must never be used by a
deployed endpoint.

`SHA256SUMS` records each PEM file and the SHA-256 of its decoded DER source.
The decoded hashes match `moq-native-ietf/tests/data/c1` at the immutable C1
base. Tests do not generate certificates at runtime or log their contents.
