<!--
SPDX-FileCopyrightText: 2026 Teremoq contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# I1 test-only certificates

These DER files form a deliberately public, non-production test CA, one server
identity, and two client identities. The private keys have no use outside the
local QUINN/rustls tests and must never be reused for a deployed endpoint.

The fixtures were generated once with OpenSSL 3.5.5 and are consumed as fixed
bytes, so running the tests does not require OpenSSL or network access. The
certificate chains use P-256/SHA-256, server/client EKUs, and a ten-year test
validity window beginning 2026-08-26. Every binary has a REUSE sidecar declaring
`MIT OR Apache-2.0`.

SHA-256 inventory:

```text
ea33add88bed4676c51baa4f8da9df33d04e99cecf7d0846a756e23b0f66461b  ca.cert.der
e75cc0d4f020259b4b86d5b722762cbd7aba9b219a8d3234a8b5c5af3e214eb2  client-a.cert.der
416263df93ab7f326f2d82f198fcdf9da850a55e5564ca964c3eceb7976bd288  client-a.key.der
f937ec8405325952b04b09a132b2070222e788b9d69be5e14d50dc0fa0e0c0d3  client-b.cert.der
67269f66b312230be8eccf707bf86f5729f15dd9e002f5f6f329388408eda67a  client-b.key.der
053a80b61f971f0601d83305ec6139fbcd7ed2f78c541078ac6e68a7e6da16bc  server.cert.der
1d02d7ec66886fc2bb2cc3104851e1c182d7980e946d8df2e8f0f3ae33c30436  server.key.der
```
