## Brief/Intro
An unguarded verify-callback path in the ULN/ULN-Connection stack allows any external address to trigger an outbound callback from `ulnConnection` back to the caller, even when the caller is not a configured DVN. This enables low-cost griefing that repeatedly forces `uln`/`ulnConnection` to pay for outbound internal messages, draining balances and degrading availability until replenished.

## Vulnerability Details
When `Uln::OP::ULN_VERIFY` is invoked, the ULN forwards the request to the `ulnConnection` and sets `dvnAddress = getCaller()` (the external caller):

```468:476:msglibs/ultralightnode/uln/handler.fc
actions~pushAction<call>(
    ulnConnectionAddress,
    UlnConnection::OP::ULN_CONNECTION_VERIFY,
    md::ExtendedMd::build(
        $md,
        $storage.Uln::getDefaultUlnReceiveConfig(),
        getCaller()
    )
);
```

Inside `ulnConnectionVerify`, the code correctly identifies that a non-configured DVN should not be accepted, and sets a failure status (e.g., `DVN_NOT_CONFIGURED`). However, the callback is emitted unconditionally to `dvnAddress` regardless of configuration status:

```346:383:msglibs/ultralightnode/ulnConnection/handler.fc
if (
    (nonce < firstUnexecutedNonce)
    | (nonce >= (firstUnexecutedNonce + UlnConnection::MAX_HASH_LOOKUPS))
) {
    statusCode = UlnConnection::ULN_CONNECTION_VERIFY_FAILED::NONCE_OUT_OF_RANGE;
} elseifnot (_isDvnConfigured(dvnAddress, $ulnReceiveConfigOApp, $defaultUlnReceiveConfigOApp)) {
    statusCode = UlnConnection::ULN_CONNECTION_VERIFY_FAILED::DVN_NOT_CONFIGURED;
} else {
    lz::Attestation::validate($attestation);
    setContractStorage(
        UlnConnection::utils::setHashLookup(...)
    );
    actions~pushAction<event>(UlnConnection::event::PACKET_VERIFIED, $extendedMd);
}
actions~pushAction<call>(
    dvnAddress,
    UltraLightNode::OP::ULN_CONNECTION_VERIFY_CALLBACK,
    md::MdObj::build(
        md::VerificationStatus::build(nonce, statusCode),
        getInitialStorage()
    )
);
```

On TON, even zero-value internal messages cost fees paid by the sender. Because the `call` action above does not attach value, the connection pays for the callback. An arbitrary external caller can therefore invoke `ULN_VERIFY` (permissionless in ULN) and force the `ulnConnection` to emit a callback back to the caller each time, burning the connection’s balance and potentially the ULN’s balance for the forward. Tests verify status and storage but do not assert balance effects on callbacks to non-DVNs, so this slipped past test coverage.

Mitigation (code-level):
- Only emit the callback when `_isDvnConfigured(...)` is true (move the callback into the success branch or add an explicit guard), or
- Require a minimum `msg_value` to cover the callback cost; skip callback when underfunded.

## Impact Details
Impact: Medium — Griefing (no profit motive, but damages protocol/users)

- Repeated calls to `ULN_VERIFY` by a non-DVN force the connection to send outbound callbacks, consuming balance for each attempt.
- Sustained spam can drain `ulnConnection` (and possibly `uln`) balances, causing stalled verification/commit flows until topped up (liveness degradation). This is not a permanent DoS by itself, but practically impactful and operationally costly.
- The attacker does not need to be a configured DVN and does not need to bear the outbound callback cost, making the attack asymmetrically cheap compared to the defender’s cost.

## References
- LayerZero v2 docs: `https://docs.layerzero.network/v2`
- ULN forward of verify (caller becomes dvnAddress):
  - `msglibs/ultralightnode/uln/handler.fc` (see citation above)
- ULN-Connection verify handler and unconditional callback:
  - `msglibs/ultralightnode/ulnConnection/handler.fc` (see citation above)

## Proof of Concept
Preconditions: Target deployment has a ULN and its `ulnConnection` live. Attacker knows the `uln` and `ulnConnection` addresses.

Steps:
1) Attacker crafts an attestation-like object (contents don’t matter) and builds `md::MdAddress(ulnConnectionAddress, attestation)`.
2) Attacker sends `Uln::OP::ULN_VERIFY` (external) to `uln` with that `MdAddress`.
3) ULN forwards to `ulnConnectionVerify`, setting `dvnAddress = getCaller() = attacker`.
4) `ulnConnectionVerify` computes `DVN_NOT_CONFIGURED` but still emits `ULN_CONNECTION_VERIFY_CALLBACK` to `attacker`.
5) Repeat N times. Each attempt makes `ulnConnection` pay for an outbound callback, draining its balance and degrading service.

Expected result: The connection’s balance decreases with each iteration. Once sufficiently drained, legitimate verification/commit operations fail until funds are replenished.

