## TON/FunC Smart Contract Audit Prompt (for msglibs/ultralightnode)

In the world of smart contracts on TON and FunC/TVM, dangerous vulnerabilities often aren't the result of broken code — they're caused by contracts working exactly as written, but violating economic, async, or protocol assumptions.

### Mindset Shift

- **Read for intent**: Your job isn’t just to catch missing guards. Read the code and understand the protocol invariants, then try to break them.
- **Prefer exploration over pattern matching**: Live in the codebase; simulate user and adversary flows. Async messaging, bounce paths, and state transitions hide edge cases.
- **Tests are treasure maps**: Study `*/tests/*.fc`. What’s covered reveals what devs worry about; what’s missing reveals unexplored attack paths.

### Methodology

1) **Enumerate Entry Points (TON-specific)**
- Public entry points in FunC/TVM:
  - `recv_internal(slice in_msg, ...)`
  - `recv_external(slice in_msg)`
  - `recv_ticktock(int when)`
  - Constructor/StateInit logic
  - Bounce paths for failed outbound messages
- Indirect entry points:
  - Message opcode multiplexers (first 32 bits/ID) in internal/external message bodies
  - Code upgrade hooks (contracts that can update code/data via `set_code`/`set_data`/builders)
  - Admin/config setters exposed via `ulnManager`, `ulnConnection`, `uln`
  - Frontend/offchain-controlled message bodies and signatures

2) **Trace Execution Flows**
For every entry point/opcode:
- Follow all internal calls, library calls, and sends (`send_raw_message`) including mode flags and value flows.
- Map:
  - **Access control gates** (pubkey checks, admin addresses, role dictionaries)
  - **Authority transitions** (admin changes, worker registrations, fee lib selection)
  - **Value movement** (grams/Jettons in/out, reserves, `msg_value`, refunds, fee accrual)
  - **State transitions** (dict updates, persistent data cells, overwrites, clears)
  - **Async edges** (what happens on bounce; what invariants must hold if the next message never arrives)
- Ask:
  - What assumptions are implicit? Do we prove them on-chain?
  - What if messages arrive out-of-order, get bounced, or are replayed?
  - What if the counterparty is malicious or non-cooperative?

3) **Hunt by Intent**
Pick a vulnerability class and walk each flow with targeted questions. Example: For “Missing Access Control,” ask at every state write and every send — who can trigger this, and should they be able to?

### Exploit Categories (prioritize impact)

#### Critical Impact Classes

1) **Direct Theft of Funds (grams/Jettons)**
- Unsafe send modes that forward all remaining balance or ignore critical errors
- Withdrawals without proper admin/role checks (including via specific opcodes)
- Logic errors allowing draining of contract balance/reserve
- Mishandled Jetton transfers and callbacks (e.g., `on_token_transfer`-like flows if present)

2) **Permanent Freezing or Loss of Funds**
- Insufficient reserving leading to storage rent depletion and state deletion
- Paused/locked states with no unpause path or blocked by broken access control
- Irrecoverable state due to dict key collisions/overwrites or lost admin keys
- Bounce handling that traps value or prevents recovery

3) **Protocol Insolvency / Economic Failure**
- Mispriced fees, rounding/truncation errors in fee libraries causing deficits
- Async sequencing that allows double-accounting or missed debits/credits
- Failure to maintain invariants across multi-message workflows
- Reliance on external price feeds or worker libs without proper bounds/validation

#### Other High-Impact Vulnerabilities

- **Replay of external messages**: Missing nonce/seqno, timestamp or state binding; weak signature domain separation
- **Missing accept/gas gating**: Accepting expensive external messages before authentication, enabling gas griefing
- **Async reentrancy via message choreography**: State updated assuming no adversarial bounce/response, enabling order-dependent exploits
- **Unchecked return semantics via send modes**: Ignoring failures, sending all balance, or paying fees from balance unintentionally
- **Access control flaws**: Incorrect pubkey/address checks, workchain mis-match, role dict gaps
- **Dictionary misuse**: Key collisions, stale entries, unbounded iterations causing compute failure
- **Cell/slice parsing bugs**: Under/overreads, assuming optional refs exist, incorrect bit widths/opcode parsing
- **Arithmetic**: Overflow/underflow in custom big-int math, fee math precision loss
- **Time/block assumptions**: Assuming timestamps/heights provide unpredictability or strict ordering
- **DoS via gas/rent**: Unbounded loops, large dict scans, message floods, or paths that deplete balance/rent
- **Broken upgradeability**: Unprotected code/data upgrade paths; layout incompatibilities between versions

### Deliverables
For each entry point/opcode and external interface:
- **Potential vulnerabilities** or explicitly state none found
- **Impact Category**: Critical (Theft/Insolvency/Frozen Funds), High (Access Control/DoS/Logic), Medium/Low
- **Exploit Path**: Step-by-step chain of messages/state writes to exploit
- **Attack Scenario**: Realistic sequence with adversarial addresses, message bodies, and timing
- **Suggested Mitigation**: Code-level fix, invariant enforcement, defense-in-depth, mode/accept changes

### Example Red Flags Checklist (TON/FunC)

- **Access Control**: Are admin/worker pubkeys/addresses verified? Are role dicts well-scoped?
- **Message AuthN**: Are external messages signed and bound to correct domain/seqno? Replay protected?
- **Accept/Gas**: Is `tvm_accept`/accept logic called only after authentication and cheap prechecks?
- **Async/Bounce**: What happens if outbound messages bounce? Are invariants preserved under bounce/no-response?
- **Sends/Modes**: Do any sends unintentionally forward all balance or ignore errors?
- **Value Accounting**: Are `msg_value`, reserves, and refunds handled correctly under all paths?
- **Dictionaries**: Are key schemas collision-safe? Are iterations bounded?
- **Parsing**: Are opcodes, bit widths, refs, and optionals validated before use?
- **Upgradeability**: Who can change code/data? Are migrations safe? Is layout compatible?
- **Loops/Compute**: Any unbounded loops or large scans risking compute phase failure?

### Codebase-Specific Focus (ultralightnode)

- **Components**: `uln`, `ulnConnection`, `ulnManager`, `workerFeeLibs` (including DVN/Executor/PriceFeed fee libs), and `msgdata` types/events.
- **Entry Points**: Enumerate opcodes used by ULN send/receive, verification, and management handlers. Verify that only authorized actors can:
  - Register/modify workers and fee libraries
  - Update verification or send configs
  - Initiate cross-domain sends or confirmations
- **Fee Libraries**: Validate fee math precision, caps/floors, and adversarial inputs. Ensure fee libs cannot be swapped to malicious versions without strong admin controls and event trails.
- **Value Flow**: Track grams from inbound messages through reserves to outbound sends. Ensure no mode forwards unintended balances or pays fees from reserves unexpectedly.
- **Async Invariants**: For multi-message flows (send → verify → deliver), ensure partial progress cannot be abused to double-spend, double-execute, or skip verification on bounce/no-response.
- **Permissions**: Cross-check `ulnManager`/`ulnConnection` authority transitions, admin updates, and worker operations. Confirm workchain-aware address checks.
- **Tests**: Mine `*/tests/*.fc` for missing cases: bounce handling, malformed opcodes, zero-value sends, oversized payloads, fee miscalculation edges, and malicious fee lib substitutions.

### Final Advice

- **Challenge assumptions**: Prove every invariant in code. Async systems fail at edges.
- **Worst-case thinking**: Assume adversaries control timing, bouncing, inputs, and counterparties.
- **Defense in depth**: Validate early, bound loops, reserve carefully, and prefer safe send modes.

