# HVM contract execution

[Mainnet](../fullnode/mainnet/src/execution/transaction_rules.rs) binds a shared [HvmConfig](src/machine/config.rs) and creates one [HvmTx](src/machine/transaction.rs) per transaction. A contract action or an account callback that needs HVM initializes the [Machine](src/machine/instance.rs). Ordinary transfers and AST scopes leave it cold.

[Wire formats](wire/src/lib.rs) are available without execution. The `actions` feature adds [contract and host action declarations](wire/src/action_sets.rs). Mainnet and the development chain select [`bind: hvm::bind_actions`](src/action/bindings.rs) when composing their action sets. A chain can supply its own `exec` and `extended` mappings. The `program` feature adds the Host ABI, bytecode, IR and static verification. [HVM API](../fullnode/hvm-api/src/lib.rs) exposes contract queries and simulations through the chain adapter.

## Address roles

Supply the same `ChainPolicy` to the VM configuration, ledger and state.
Bind `VmPolicy::bind_versions(chain, 8, 9)` for version-based contract and script addresses or implement `VmAddressPolicy` and call `VmPolicy::Custom(Arc::new(configured_vm)).bind(chain)`. The VM owns the names of its two rules. Rebinding creates another snapshot and leaves earlier bindings unchanged. Custom policies can distinguish addresses by payload and must supply stable IDs covering all parameters. Wire admission applies to every derived address. A signer-only chain has no VM binding. See [payload rules](../fullnodetest/hvm-tests/wire/tests/address_extension.rs) and [payment routing](../fullnodetest/hvm-tests/src/machine/tests/extension.rs).

## Follow one main call

Start with [main_call_leg_zero_return_faces](../fullnodetest/hvm-tests/src/machine/tests/contracts.rs). Two short programs differ by one byte. Returning zero succeeds. Returning one reverts. The difference is decided after the interpreter finishes.

| Question | Read in order |
| --- | --- |
| Which request arrived? | The generated action dispatcher calls [main_call](src/action/mod.rs) with a concrete HvmTx. It checks the marks and transaction type before [execute_main_call](src/action/main_call.rs). |
| What does the entry borrow? | [VmEntry](src/machine/entry/mod.rs) borrows the ledger, the transaction gas meter and [Runtime](src/machine/runtime/mod.rs). [enter](src/machine/entry/invoke.rs) selects the entry kind. A [standalone entry](src/machine/entry/standalone.rs) owns its runtime. |
| Who owns the meter? | [with_entry](src/machine/entry/scope.rs) tracks reentry depth and settles the base charge against the transaction gas meter, including failed calls. |
| How does the code run? | [run_program](src/backend.rs) always enters the shared [call stack](src/backend/driver.rs). It [prepares a frame](src/frame/prepare.rs) and runs the [instruction loop](exec/src/builtin/mod.rs). |
| Where did the value come from? | [Dispatch](exec/src/builtin/mod.rs) selects [PU8](exec/src/builtin/values.rs) to push an immediate and [RET](exec/src/builtin/control.rs) to return it. [Step settlement](src/gas/settlement.rs) runs after the handler. |
| Who decides success? | [enter](src/machine/entry/invoke.rs) applies the [zero-return rule](src/machine/entry/returns.rs). [Simulation](src/machine/config.rs) calls run_main_body directly to inspect the value and costs. |

## Distinguish the three lifetimes

- **Transaction** — [HvmTx](src/machine/transaction.rs) takes volatile snapshots of an initialized machine and drains [deferred callbacks](src/machine/runtime/deferred.rs). A snapshot restores [globals, contract memory, intents and pending callbacks](src/machine/runtime/volatile.rs). The transaction’s P2SH witnesses and [contract cache, gas and log totals](src/machine/runtime/warm.rs) survive that restore.
- **Entry** — A main call, a reserved contract callback or a P2SH script starts a call stack. A [host action](src/backend/host_actions.rs) can trigger a [transfer hook](src/machine/hooks/mod.rs) and reenter the machine. The [driver](src/backend/driver.rs) uses the [VmEntry services](src/machine/host.rs) to handle host instructions.
- **Function** — A [Frame](src/frame/mod.rs) owns its [operand stack](exec/src/work/stack.rs), [locals](exec/src/work/locals.rs) and [heap](exec/src/work/heap.rs). A nested [contract call](src/backend/contract_calls.rs) stays inside the entry. CODE_CALL replaces the running code in place.

## Program execution

Run [verify-hvm-backend.sh](../fullnodetest/scripts/verify-hvm-backend.sh) to test removal of the built-in interpreter in a temporary copy.

[HvmConfig::bind](src/machine/config.rs) selects an [Executor](exec/src/run.rs) once. Mainnet enables `hvm/builtin` and binds [Builtin](exec/src/builtin/mod.rs). An alternative chain can enable only `hvm/execute` and supply its own executor. The [test backend](../fullnodetest/hvm-tests/test-backend/src/lib.rs) supports a limited set of fixtures and is for tests only.

The [driver](src/backend/driver.rs) prepares an image for each activation, including code replacement. The frame owns the code handle. An executor borrows the bytes through [Run::code()](exec/src/run.rs) and passes this slice to operand readers such as `work.read_u8(code)`. It resumes at the byte offset in [Work](exec/src/work/mod.rs) and runs until a return, a program error or an unconsumed host opcode. HVM handles the host operation once, with the active frame's permissions. Calls and [reentry](../fullnodetest/hvm-tests/src/machine/tests/extension.rs) keep the same executor. A resumed caller reuses its image. HVM retains the ledger, entry fees, gas settlement and return checks.

## Host calls and account operations

Mainnet and the development chain require the complete [standard ABI](wire/src/catalog/standard.rs). Other chains can check `assert_bindings` at compile time and require an explicit set with [HostTable::bind](src/hosts.rs). Read the active catalog through `HvmConfig::host_catalog`. HVM checks the chain address policy at startup and rejects unrecognized payers before scheduling any receiver.

The HVM driver checks frame permissions before passing the borrowed body to the action handler. The returned account operation uses [the same hook order](src/machine/transaction.rs) as an external transfer. [Reentry](src/machine/host.rs) uses the active entry and its intent scope.

[Block initialization and settlement](src/budget/lifecycle/) and [contract storage fees](src/action/fees.rs) use the same [transient discount quota](src/budget/transient.rs). Action and block errors retain their respective classifications.

## Contract updates and snapshots

[Admission](src/contract/admission.rs) reads linked records and checks calls against the proposed code. The [update action](src/action/update.rs) then asks the current contract to authorize the edit. On success, [Runtime](src/machine/runtime/mod.rs) stores the new record and edition together and evicts that contract.

[The loader](src/contract/loader.rs) reads the ledger edition before consulting the [cache](src/contract/cache.rs). Missing editions fail before touching the cache. A changed revision, size or hash frees the old slot before the capacity check. Only a verified and fully charged load enters the cache. This check also handles ledger rollback after a new version has been loaded.

## Gas settlement

The [schedule](src/gas/schedule.rs) selects the base fee for each entry. [Entry scope](src/machine/entry/scope.rs) settles it once, including on failure. In [settlement](src/gas/settlement.rs), direct charges check each bucket before summing the charges. Instruction steps first check the sum and cumulative additions, then the limits. Both paths charge the transaction gas meter before publishing the new buckets. Only a step applies a rebate, even when the rebate is zero. [Regression tests](../fullnodetest/hvm-tests/src/backend/tests/gas_settlement.rs) cover simultaneous errors and rebate failures.

## Find an implementation

| Task | Files |
| --- | --- |
| Review a deployment or update | [Deploy](src/action/deploy.rs) · [Update](src/action/update.rs) · [Inheritance](src/contract/admission.rs) · [Static calls](src/contract/static_calls.rs) · [Fees](src/action/fees.rs) |
| Trace a transfer from a script address | [Register proof](src/action/p2sh.rs) → [Choose hook](src/machine/hooks/mod.rs) → [Check witness and authorize](src/machine/hooks/p2sh.rs) |
| Look up an opcode | [Wire definition](wire/src/rt/bytecode/mod.rs) → [Instruction family](exec/src/builtin/mod.rs) → [Dynamic prices](src/gas/schedule.rs) |
| Follow a storage write | [Storage opcodes](src/backend/services/storage.rs) → [Slot reads](src/state/storage/read.rs) → [Slot mutations](src/state/storage/write.rs) → [Rent calculations](src/state/storage/rent.rs) · [Record layout](src/state/storage/mod.rs) · [Keys](src/state/keys.rs) |
| Follow a container operation | [Create](exec/src/builtin/container/create.rs) · [Inspect](exec/src/builtin/container/read.rs) · [Edit](exec/src/builtin/container/edit.rs) → [Mutate](exec/src/builtin/container/mutation.rs) |
| Read a native call | NTFUNC with [concatenated bytes](src/native/functions/concat.rs) or [packed values](src/native/functions/packed.rs) · [NTENV](src/native/environment.rs) · [NTCTL](src/native/control/mod.rs) → [Intent runtime](src/intent/mod.rs) |
| Follow arithmetic | [Stack operands](exec/src/builtin/arithmetic.rs) · [FIN kernels](exec/src/finance/mod.rs) · [Wide integers](exec/src/math/wide.rs) · [RV64IM](src/calc.rs) |
| Find regression tests | [Machine](../fullnodetest/hvm-tests/src/machine/tests/) · [Interpreter](../fullnodetest/hvm-tests/src/backend/tests/) · [Native functions](../fullnodetest/hvm-tests/src/native/functions/tests.rs) · [Control operations](../fullnodetest/hvm-tests/src/native/control/tests.rs) · [State](../fullnodetest/hvm-tests/src/state/tests.rs) |

## Public entry points

Use [machine](src/machine/mod.rs) for transaction setup and [Machine](src/machine/instance.rs) to run a program. [Frame](src/frame/mod.rs) holds a single function’s working state. The original hvm::space and hvm::machine::deferred paths remain available through re-exports. [gas](src/gas/mod.rs) owns metering. [vmwire](wire/src/rt/mod.rs) defines bytecode, values, verification and IR re-exported through `hvm::rt`. [hvm-codegen](codegen/src/lib.rs) generates execution bytes from VmIR for the VM and compiler. Its [contract module](codegen/src/contract/) shares admission and loading. See the [IR design](../fitshc/IR-ARCHITECTURE.md) for the working boundaries.

Direct calls by signature are standalone tools with an owned runtime. They do not warm the transaction cache or charge a contract load fee. Transaction calls use the [edition-aware loader](src/contract/loader.rs).

## Observe a failed execution

Before a transaction simulation, call `tx.set_diag_level(VmDiagLevel::Full)` and save the handle from [tx.observe()](src/machine/transaction.rs). Read `handle.take()` after execution. Each take reports VM gas since the previous take, including failed entries and deferred callbacks. An AST revert clears the discarded failure and preserves gas charges. Only the transaction meter determines the final charge after rebates. Standalone tools can read [Machine::take_exit_observation](src/machine/instance.rs) directly. Validation can reject a request before the first VM entry, leaving no observation.

[ExitObservation](src/diag.rs) carries the outer entry's `u16` code. Read `chain` from the innermost failed entry outward. Compare codes using [ItrErrCode](wire/src/rt/error.rs) and `sys_code()`. Code zero represents an exit without an instruction code, such as rejection of a nonzero return. `trap` records the guest instruction and its value. `host` records the originating action kind and the original error, including failures from transfer callbacks. The same failure can carry both. If a gas settlement error becomes primary, the superseded trap and action are discarded.

For local tools, [run_sandbox](src/machine/instance.rs) borrows a ledger, a gas meter and an optional [ExternalLib](src/tools.rs) for one invocation. Only slots claimed by the external implementation bypass on-chain resolution. The caller controls state access and the gas budget. Debug logs require explicit opt-in on that machine.

## Local checks

Keep base, protocol and hvm under the same parent. Run from hvm.

```sh
python3 ../fullnodetest/scripts/test-workspace.py hvm test --locked
python3 ../fullnodetest/scripts/test-workspace.py hvm test --locked --features builtin
cargo fmt -p hvm -- --check
```

## RV64 execution

[vmwire](wire/src/rt/calc) validates kernel containers. The
[contract loader](src/contract/mod.rs) prepares an [rv64](rv64/src/lib.rs)
function object once and reuses it on calls. A default x86-64 build runs
the interpreter followed by AOT on the same thread. The result, exit
status, cycle count, registers and memory must agree. A disagreement
rejects execution with `CalcEngineMismatch`. Only one call is charged.
A host deadline is reported separately.

Other architectures use the interpreter. Building `fullnode`, `fitshc`,
`hvm` or `rv64` with `--features close-rv64-aot` also selects that path.
Both execution modes use the same guest format and verification rules.

```sh
python3 ../fullnodetest/scripts/test-workspace.py hvm test -p rv64
python3 ../fullnodetest/scripts/test-workspace.py hvm test -p rv64 --features close-rv64-aot
python3 ../fullnodetest/scripts/test-workspace.py hvm test -p hvm --features builtin
python3 ../fullnodetest/scripts/test-workspace.py hvm test -p hvm --features builtin,close-rv64-aot
```
