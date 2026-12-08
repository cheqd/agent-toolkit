# cheqd agent toolkit

> ## ⚠️ DRAFT — early exploration, not reviewed or stable
>
> The core, A2A and AP2 bindings below are built and tested, including cross-language (TS/Python) conformance runs, a threat model and a fuzzing pass — but the public API is not frozen and may change completely.
>
> **Do not depend on this.** The three TypeScript packages are on npm as betas (`0.2.0-beta`), under the names in the table below. Their earlier names, `@cheqd/agent-identity`, `@cheqd/agent-identity-a2a` and `@cheqd/agent-identity-ap2`, are deprecated. The Python packages are not on PyPI. Nothing has had an independent security review.
>
> This is an early exploration, not a cheqd product.

DID-anchored identity, delegation and per-request proof for agentic protocols.

## Packages

| Package | Responsibility | Status |
|---|---|---|
| [`@cheqd/agent-toolkit`](./packages/core) | DID resolution, reciprocal `did:web` ↔ `did:cheqd` linkage, DID-Linked Resource policy, credential status, key resolution | Built, beta |
| [`@cheqd/agent-toolkit-a2a`](./packages/a2a) | A2A binding: client interceptor, server executor gate, canonical request shape | Built, beta |
| [`@cheqd/agent-toolkit-ap2`](./packages/ap2) | AP2 binding: `cnf` key continuity, authorised-secondary-key tier, open/closed mandate chain verification | Single-hop case built, beta |
| [`conformance/`](./conformance) | Shared vectors | Built |

The two bindings both depend on the core and not on each other, so an AP2 consumer never installs the A2A SDK.

## Python port

[`python/packages/`](./python/packages) ports the TypeScript packages above, package boundary for package boundary, using Poetry/Ruff/pytest (matching `cheqd/acapy-plugins`' convention, not invented here). The core and AP2 packages are fully ported. The A2A package covers the same proofs, gate and client, but not the gRPC gate (`createVerifyingGrpcUserBuilder`) or Agent Card signing (`signAgentCard`):

| Package | Status |
|---|---|
| [`cheqd-agent-toolkit`](./python/packages/core) | Fully ported, including the decision-6 `eddsa-jcs-2022` proof-based status-list path (`status_list_resolver.py`/`eddsa_jcs_status.py`/`revocation.py`/`statuslist_bits.py`) — initially skipped for lack of a Python `@kya-os/mcp` to adapt to, then built by reading its TypeScript source directly and confirmed against a real signed, gzip-compressed status list — see `docs/design-decisions.md` D10. |
| [`cheqd-agent-toolkit-ap2`](./python/packages/ap2) | Fully ported, using PyPI's `sd-jwt` for the SD-JWT-VC/KB-JWT crypto layer in place of `@sd-jwt/core` — see D11. Cross-language conformant with the TS package (D19 — found and fixed one real bug: `transaction_data_hash` wasn't computed over canonical JSON, so the two languages' hashes never agreed): `conformance/cross-language-ap2-sd-jwt.mjs` + `python/packages/ap2/conformance_cross_language.py` run both directions, including tamper rejection, on every push. |
| [`cheqd-agent-toolkit-a2a`](./python/packages/a2a) | **Ported except for the gRPC gate and Agent Card signing, and wired to the real `a2a-sdk`.** Both from-spec proof engines (`org.kya-os/proof.v1` and `org.kya-os/response-proof`, read directly from `@kya-os/mcp`'s source — D13/D14) are confirmed interoperable with the real `@kya-os/mcp` reference implementation by an actual cross-language conformance run, not just internally consistent (D16 — found and fixed two real bugs this surfaced). A subsequent line-by-line audit against the TS source found and fixed a third bug (D17): the response-proof nonce cache's TTL was floored too low relative to the TS reference. An ES256 signer and the RFC 9421 HTTP Message Signature sibling (`http_sig.py`) have since been added, both confirmed cross-language interoperable with `@kya-os/mcp` with zero new bugs found. The trust extension, a working gate + client interceptor (`gate.py`/`client.py`), and `proto_bridge.py` (the `MessageToDict`/`ParseDict` bridge to the real `a2a.types.SendMessageRequest`/`Task`/`Message` protobuf classes) are all tested end-to-end against real proto round trips — this found and fixed one real gap (a `google.protobuf.Struct` number-type coercion issue in the strict proof parser). The wiring-layer gap this used to leave open — a real TypeScript-client-to-Python-server conformance run, not just Python-to-Python — is now closed and kept permanently in CI (D18): `conformance/cross-language-a2a-wire.mjs` + `python/packages/a2a/conformance_cross_language.py` run both directions, including tamper rejection, on every push. See D12–D18. |

## What this builds on

No new cryptography is proposed. The proof profile, its canonicalisation and its conformance vectors already exist upstream and would be reused unchanged:

- **[`@kya-os/mcp`](https://github.com/decentralized-identity/kya-os-mcp)** — the [DIF TAAWG](https://identity.foundation/working-groups/trusted-agents.html) reference implementation of the `org.kya-os/proof.v1` holder-of-key profile: RFC 8785 (JCS) canonicalisation, SHA-256 request binding, detached JWS alongside an RFC 9421 HTTP Message Signature, RFC 7638 `cnf` thumbprint fusion, and a published conformance vector suite with an independent Python verifier.
- **[`@a2a-js/sdk`](https://github.com/a2aproject/a2a-js)** — `CallInterceptor` on the client, the `AgentExecutor` decorator on the server, `A2A-Extensions` header negotiation, and a pluggable key-resolution seam on `verifyAgentCardSignature`.

Neither would be forked. Both would be pinned.

## Related

- [`cheqd/agent-identity-a2a`](https://github.com/cheqd/agent-identity-a2a) — the A2A extension specification and reference sample, kept separate so it stays contributable to the A2A project without carrying AP2 work or build tooling.

## Development

```bash
npm install
npm run build
npm run lint      # ESLint, also run in CI via Super Linter
npm run format    # Prettier --check; `format:write` to fix - not CI-gated yet, see .prettierrc.json
```

## Contributing

This project uses a [Developer Certificate of Origin](./DCO). Sign off your commits with `git commit -s` — see [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[Apache 2.0](./LICENSE)
