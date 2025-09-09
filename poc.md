## Brief/Intro

A logic flaw in `UlnConnection::ulnConnectionVerify` allows any caller to force an outbound verification callback to an arbitrary address even when that address is not a configured DVN. Because `Uln` forwards the verify request with `dvnAddress = getCaller()`, the connection emits a callback to the attacker and pays the outbound fee each time. Repeated calls drain the `UlnConnection`/`ULN` balances and can deny service by exhausting funds required for legitimate traffic.

## Vulnerability Details

- Where it originates (caller becomes DVN address via forward):

```text
actions~pushAction<call>(
    ulnConnectionAddress,
    UlnConnection::OP::ULN_CONNECTION_VERIFY,
    md::ExtendedMd::build(
        $md,
        $storage.Uln::getDefaultUlnReceiveConfig(),
        getCaller()        // dvnAddress = caller
    )
);
```

- In `ulnConnectionVerify`, non-configured DVNs set a failure status, but the callback is emitted unconditionally after the branch:

```text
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

- On TON, zero-value internal messages still cost fees from the sender’s balance. The verify forward and the unconditional callback do not enforce funding checks, so the connection (and often the ULN) pays for each outbound callback even when the caller is not a configured DVN.
- Net effect: an attacker can repeatedly invoke `Uln::OP::ULN_VERIFY` targeting any `ulnConnection`, causing it to emit and fund a callback to the attacker, burning balance and creating a denial of service for legitimate traffic.

Bypasses/variants:
- A bounce-amplification variant points `dvnAddress` to a contract that reverts/bounces, still burning the sender’s fees and potentially increasing cost per attempt.
- Even if you only callback on “success”, misconfiguration attacks could attempt to become "configured"; gating callbacks to configured DVNs still mitigates because the attacker cannot forge `getCaller()`.

Why tests didn’t catch this:
- Unit tests typically assert status codes and storage mutations, not value/gas semantics of callback emission. No test asserts balance deltas on the connection/ULN for callbacks to non-DVNs.

Recommended mitigation:
- Only emit the callback when `_isDvnConfigured(...)` returns true (move the callback into the `else` branch or guard it explicitly).
- Alternatively, require a minimum `msg_value` that covers the callback cost and skip callback when underfunded.
- Optional: add rate-limiting or staking for permissionless `ULN_VERIFY` entrypoints.

## Impact Details

Selected impact: Medium — Griefing (no direct profit motive but damage to users/protocol).

- Direct losses: continuous burn of `ulnConnection`/`ULN` balances proportional to the per-callback fee. An attacker can loop to deplete operational funds.
- Operational impact: service degradation or outage for legitimate verification traffic once balances are low, effectively a denial of service until replenishment.
- Ecosystem impact: upstream OApps relying on the connection can experience delays/failures. If treasury-funded, this becomes an ongoing cost sink.

Note: While the DoS may persist until balances are replenished, it does not permanently corrupt state or steal funds; the dominant harm is economic drain and service interruption, consistent with the program’s Medium (Griefing) category.

## References

- TON internal messages and fees (sender-pays model): [TON smart contract messages](https://docs.ton.org/develop/smart-contracts/messages)
- Relevant components: `Uln::pushAction`, `UlnConnection::ulnConnectionVerify`, `_isDvnConfigured`, `UltraLightNode::ULN_CONNECTION_VERIFY_CALLBACK` (see project source).

## Proof of Concept

Environment prerequisites:
- Target `ulnConnection` and `ULN` are funded with some TON to cover outbound messages.
- Attacker controls a lightweight contract `GriefDVN` that accepts any inbound message (or deliberately bounces to amplify cost).

Attack steps:
1. Attacker invokes `Uln::OP::ULN_VERIFY` with arbitrary body, pointing to the target `ulnConnection`. Because `dvnAddress = getCaller()`, the forwarded verify sets `dvnAddress` to the attacker’s address.
2. Inside `ulnConnectionVerify`, `_isDvnConfigured(...)` returns false, `status = DVN_NOT_CONFIGURED`, but the callback is still emitted to `dvnAddress` unconditionally.
3. Repeat step 1 in a loop to drain funds; each iteration causes the `ulnConnection` (and possibly `ULN`) to pay the callback fee.

Minimal pseudo-code driver (attacker):

```text
for (uint32 i = 0; i < N; i++) {
    Uln::op(Uln::OP::ULN_VERIFY, targetUlnConnection, body = randomBytes());
    // No value attached; connection still pays for the outbound callback
}
```

Expected observation:
- Event/logs show `ULN_CONNECTION_VERIFY_CALLBACK` emitted to the attacker each iteration with `DVN_NOT_CONFIGURED` status.
- Target `ulnConnection` balance decreases by approximately the per-callback fee × N (plus forwarding overhead), causing eventual service failure for legitimate traffic.

