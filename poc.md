## Brief/Intro
This report documents a verify-callback spam/griefing vulnerability in the ULN connection verify flow. The `ulnConnectionVerify` routine unconditionally emits a callback to `dvnAddress` even when the caller is not a configured DVN. Because zero-value internal messages still charge fees to the sender on TON, an attacker can repeatedly trigger callbacks to arbitrary addresses (e.g., themselves), draining the ULN/connection balances and causing operational DoS due to balance depletion.

## Vulnerability Details
The vulnerability stems from two behaviors in the verify pipeline:

1) The ULN forwards `ULN_VERIFY` with `dvnAddress = getCaller()` (i.e., the caller becomes the callback recipient):

```text
actions~pushAction<call>(
    ulnConnectionAddress,
    UlnConnection::OP::ULN_CONNECTION_VERIFY,
    md::ExtendedMd::build(
        $md,
        $storage.Uln::getDefaultUlnReceiveConfig(),
        getCaller()             // dvnAddress = caller
    )
);
```

2) In `ulnConnectionVerify`, the callback is emitted unconditionally, even if the caller is not a configured DVN. The code sets a failure `statusCode` for non-configured DVNs but still performs the callback action:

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

On TON, even zero-value internal messages charge forwarding fees to the sending contract. The callback above does not gate on DVN configuration nor on available funds. An attacker can thus:

- Call `Uln::OP::ULN_VERIFY` to any `ulnConnection` with minimal value
- Cause the ULN to forward and set `dvnAddress = getCaller()` (attacker)
- Have `ulnConnectionVerify` set `DVN_NOT_CONFIGURED` but still emit the callback to the attacker’s address
- Repeat this to continuously burn the ULN/connection balances via outbound callback fees

This results in a griefing/DoS vector against the ULN/connection’s balances and availability.

## Impact Details
- Selected impact: Medium — Griefing (no direct theft, but attacker imposes cost and service degradation)
- Loss channels:
  - ULN/connection balances are repeatedly debited to pay callback forwarding fees to arbitrary `dvnAddress` values controlled by the attacker.
  - If balances are depleted, execution becomes unavailable until refilled, creating a sustained DoS against affected connections.
- Scope of effect:
  - Any `ulnConnection` reachable by `Uln::OP::ULN_VERIFY` calls can be targeted.
  - The attacker does not need to be a configured DVN and does not need to attach value beyond the minimal forwarding requirement; the cost is borne primarily by the ULN/connection on the outbound callback.
- Why this matches the selected impact:
  - The attack primarily burns the protocol’s funds and reduces availability without transferring value to the attacker beyond potential bounce side-effects. This is classic griefing/DoS rather than direct theft.

## References
- Relevant components: `Uln::OP::ULN_VERIFY`, `UlnConnection::ulnConnectionVerify`, `UltraLightNode::OP::ULN_CONNECTION_VERIFY_CALLBACK`
- TON internal message fee model (for rationale on zero-value messages incurring sender costs)

## Proof of Concept
High-level steps (realistic):

1) Attacker calls `Uln::OP::ULN_VERIFY` with any body, targeting the victim `ulnConnection`. Value can be minimal; the ULN/connection will fund the outbound callback.
2) ULN forwards, setting `dvnAddress = getCaller()` (attacker contract address).
3) `ulnConnectionVerify` computes `DVN_NOT_CONFIGURED` for the attacker, but still emits the callback to `dvnAddress` unconditionally.
4) Each callback burns fees from the `ulnConnection` (and likely the ULN for the forward). The attacker loops to drain balances and degrade service.

Minimal attacker pseudo-contract (illustrative):

```text
contract Attacker {
    // Repeatedly trigger verify to elicit callbacks from victim connection
    function grief(address uln, bytes body, uint256 times) external {
        for (uint256 i = 0; i < times; i++) {
            // Minimal value; ULN/connection pays outbound callback fees
            uln.call{value: minimal}(
                Uln::OP::ULN_VERIFY,
                body
            );
        }
    }

    // Optional: bounce/accept to amplify sender costs
    receive() external payable { /* accept or revert to bounce */ }
}
```

Expected result: Each loop iteration causes the victim `ulnConnection` to emit a callback to the attacker, charging the victim for message forwarding and progressively draining its balance. Once depleted, the connection’s operations are effectively DoS’d until re-funded.

Remediation (code-level):
- Only emit the callback if `_isDvnConfigured(...)` is true (i.e., move the callback into the configured branch), or explicitly guard with `_isDvnConfigured(...)` before the callback.
- Alternatively, require a minimum `msg_value` that covers callback cost and skip callback when underfunded.
- Optionally add rate limiting or staking for `ULN_VERIFY`. The cleanest fix is gating callbacks to configured DVNs.

