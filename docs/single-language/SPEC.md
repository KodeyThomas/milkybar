# Milkybar unified language specification

**Draft 0.3 · Proposed future behaviour · Source files `.mb`**

This is the reference for implementing the unified language. It defines what a program means. The [migration plan](09-migration.md) defines when to implement each part. For behaviour available today, see the [current language and commands](../../README.md).

| If you are implementing… | Start with | Required example or check |
|---|---|---|
| P3–P4, diagnostics and parsing | [Source](#source), [grammar](#grammar), [expressions](#expressions) | C01, C05, C06 |
| P5–P6, resolution and checking | [Names](#names), [types](#types), [effects](#effects) | C02–C04, C07 |
| P7–P8, protocol plans and lowering | [Protocols](#protocols), [execution](#execution) | C01, C08–C09 |
| P9–P10, user-visible results | [Outcomes](#outcomes), [conformance](#conformance) | Both versions of Approval |
| Later language features | [Algebra](#algebra), [events](#events), [properties](#properties) | C10–C18 and [the complete target example](#quota) |
| Role helpers and communication | [Effect vocabulary](#effect-vocabulary), [stateful helpers](#stateful-helpers), [messages](#message-and-storage-lifetimes) | C19–C26 |
| Mathematical libraries | [Supported domains](#supported-mathematical-domains), [rings and fractions](#rings-and-fractions), [linear algebra](#vectors-and-matrices), [polynomials](#polynomials) | C27–C36 |
| Property coverage and composition | [Claims](#choose-the-scope-of-a-claim), [dispatch](#one-event-at-a-time), [diagnostics](#required-diagnostics) | C37–C42 |
| Widths, role families, sampling and formats | [Draft 0.3 decisions](#draft-03-decisions) | C43–C62 |

## Status

**S1.** A rule identifier such as **N3** is stable within this draft series. A requirement applies to conforming implementations of its scope. Examples illustrate rules. If a planning document and this draft disagree about future language behaviour, follow the numbered rule and flag the discrepancy. Existing compatibility tests continue to govern legacy behaviour. Do not change them to match a proposal.

| Scope | Contract |
|---|---|
| **Preview** | Minimum interoperable subset for P10. The grammar and Approval cases below define the required surface. |
| **Target** | Additional semantics of the future language. A preview may report these features as unsupported. |
| **Legacy** | Existing protocol-only and implementation-only programs retain their accepted forms, diagnostics, observable behaviour and limitations on their existing paths. |
| **Excluded** | Outside this language version. Do not silently substitute an approximation or a backend-specific extension. |

**S2.** Unmarked rules apply to Preview and Target wherever the construct exists. Feature availability is separate from program validity. An implementation must distinguish invalid source, unsupported features, profile limits and an incomplete check. It must never silently discard an item, property, role, effect or goal.

**S3.** For a language change, cite the rule and case IDs in the change description. Add a regression test at the first stage that can observe the behaviour. Changes to meaning must update the rule, the example and the expected observation together. Keep implementation status in the [release checklist](10-release.md).

### How to use a rule

For a proposed `increment` helper, resolve the field under N5, check its type under T1–T4, verify permission under E4–E7, then check commit and rollback under V1. A type-correct helper can still fail the effect check. A permitted call can still roll back. Preserve these as separate observations.

| Question | Authority |
|---|---|
| Can the parser accept this spelling? | Grammar and the construct's Target syntax |
| Is this legal in this scope? | Names, types and effects |
| Which changes become observable? | Protocols, execution and events |
| What can the tool claim? | Properties and outcomes |

The Preview grammar is closed. Target examples give the additional forms they exercise. A Target feature does not become part of the Preview merely because an example uses it. Examples are independent unless a dependency is explicitly named. Standard mathematical types and their associated operations are shown in scope. Fragments inside a role or test use the context stated next to them.

## Approval

The following is a complete **Preview** root, `approval.mb`. All names refer to declarations in this file unless the two-file variant is used.

```milkybar
fn accepted(enabled: bool) -> bool {
    return enabled;
}

protocol Approval {
    role Client {}
    role Server {}

    step submit {
        Client { let enabled = true; }
        Client -> Server: enabled;
        Server { let ok = accepted(enabled); }
    }

    verify Server { assert ok; }
}

test "enabled requests pass" {
    assert(accepted(true));
}
```

**A1.** The unit test and the server resolve the same function. Under ordinary delivery the client emits one byte `01` in hexadecimal, the server binds its own `enabled` to true and computes `ok = true`. Verification succeeds. Testing runs one root test. Running the protocol executes no test bodies.

**A2.** For the two-file case replace the function in the root with `import "rules.mb" as rules;` and change **both** calls to `rules::accepted(...)`. Place this complete module beside the root.

```milkybar
pub fn accepted(enabled: bool) -> bool {
    return enabled;
}

test "library self check" {
    assert(accepted(true));
}
```

Both variants produce the same message and verification result. Testing the importing root still runs exactly one test. Testing `rules.mb` as the root runs its one library test.

### Follow a value through the program

| Point | Owner and binding | Value | What can go wrong |
|---|---|---|---|
| Initialization | Client's `enabled` | `true` | The server has no such binding yet |
| Send | Client's snapshot | `01` | An unbound sender value is a static error |
| Ordinary delivery | Server's new `enabled` | `true` | A missing input blocks the entry |
| Local call | Parameter of `accepted` | Copy of Server's value | A private imported definition fails resolution |
| Verification | Server's `ok` | `true` | A false result rejects at the assertion |

**A3.** Repeat with a supplied delivery of `00`. The client still sent `01`. The server calls `accepted(false)` and verification rejects. The independent root test still passes. This distinguishes a changed input from a changed function body.

## Source

**L1.** Source is UTF-8. An identifier matches `[A-Za-z_][A-Za-z0-9_]*` and is case-sensitive. ASCII whitespace and `//` through the next line ending or end of file separate tokens. Inside quoted strings they are data. Use longest matching punctuation, including `->`, `::`, `==` and `!=`. Contextual words such as `role` introduce declarations only in the corresponding grammar position. Preview reserves `import`, `as`, `pub`, `fn`, `bool`, `return`, `test`, `let`, `assert`, `true` and `false`. Other words are contextual. Retain legacy identifiers on legacy paths.

**L2.** A source site is a logical file and a half-open range of zero-based UTF-8 byte offsets within it. Boundaries must be valid character boundaries. New mixed-file diagnostics use one-based lines and Unicode scalar columns. CRLF is one line break. A tab is one scalar. Preserve the [legacy JSON v1 conventions](../../crates/milkybar-cli/README.md) on their existing paths. Imported errors name the imported file. A diagnostic involving a call and its definition retains both sites.

**L3.** Preview strings are double-quoted, single-line UTF-8 with `\"` and `\\` escapes. They name tests and import paths. **Target** byte literals use `b"..."` with printable ASCII and the additional escapes `\n`, `\t` and `\xNN` for two hexadecimal digits. A numeric suffix fixes an integer literal's type. In new mixed code, require an explicit numeric suffix for hexadecimal integers and a byte literal for bytes. Legacy hexadecimal spellings retain their original interpretation.

### Literal decisions

| Source fragment | Interpretation in a mixed file |
|---|---|
| `"a//b"` | One string containing two slashes |
| `b"AB"` | Two bytes, hexadecimal `41 42` |
| `b"\x41"` | One byte, hexadecimal `41` |
| `0x41u8` | Integer 65 of type `u8` |
| `0x41` | Ambiguous spelling, reject and suggest the two explicit forms |
| `0x100u8` | Integer out of range, point to the entire literal |

**L4. Target.** A byte literal carries its exact length. An expected `Bytes<N>` or `[u8; N]` may contextualize it only when the lengths agree. Without an expected type it has type `Bytes<N>` for a supported nonzero N. An empty literal requires a buffer or zero-length array context. A byte literal cannot initialize an integer.

## Grammar

**G1.** This EBNF gives the required Preview subset. Quoted terminals are literal. Braces repeat zero or more times, brackets mark optional parts and parentheses group alternatives. `id` and `string` are defined by L1–L3. Commas denote concatenation. Consume the entire input.

```ebnf
module     = { import }, { item } ;
import     = "import", string, "as", id, ";" ;
item       = function | protocol | test ;
function   = [ "pub" ], "fn", id, "(", [ params ], ")", "->", "bool",
             "{", { local }, "return", expr, ";", "}" ;
params     = id, ":", "bool", { ",", id, ":", "bool" } ;
test       = "test", string, "{", { binding }, check, { local }, "}" ;
protocol   = "protocol", id, "{", role, { role }, step, { step }, { verify }, "}" ;
role       = "role", id, "{", "}" ;
step       = "step", id, "{", action, { action }, "}" ;
action     = id, "{", local, { local }, "}" | id, "->", id, ":", id, ";" ;
verify     = "verify", id, "{", check, { check }, "}" ;
local      = binding | check ;
binding    = "let", id, [ ":", "bool" ], "=", expr, ";" ;
check      = "assert", expr, ";" ;
expr       = conjunction, { "||", conjunction } ;
conjunction = equality, { "&&", equality } ;
equality   = unary, { ( "==" | "!=" ), unary } ;
unary      = "!", unary | atom ;
atom       = "true" | "false" | id | "(", expr, ")" | call ;
call       = id, [ "::", id ], "(", [ args ], ")" ;
args       = expr, { ",", expr } ;
```

**G2.** `assert(x);` and `assert x;` are the same statement. The first uses a parenthesized expression. The arrow following a function's closing parameter list introduces a return type. An arrow between role names introduces a send. A syntax error does not authorize a retry under a different language.

**G3. Target.** Modules additionally admit the existing implementation declarations `const`, `table`, `field` and `struct`, plus types, traits, implementations and properties defined below. Functions and role computations share expressions, typed bindings, local mutation, assertions, `if` and bounded `for`. Ordinary functions use explicit `return` for values. Preserve tail expressions in legacy protocol helpers. Existing protocol declarations, verification forms, threat declarations and goals remain scoped to protocols. A function cannot contain a role, step or protocol declaration.

### Target declaration order

**G4. Target.** In a function header the order is name, optional generic parameters, parameters, optional result, optional effect list, then preconditions and postconditions. Omission of the result means `()`. An effect list is a nonempty comma-separated list of distinct names from E4. Contracts each consume one boolean expression. A following clause or the opening body brace ends the expression.

```milkybar
fn square(x: u64) -> u64
    requires x <= 100u64
    ensures result <= 10000u64
{
    return x * x;
}
```

| Construct | Legal location | Invalid use |
|---|---|---|
| `import` | Module prefix | Nested inside a role |
| `fn` | Module, trait, implementation or role | Nested in a step |
| `role` | Protocol body, or module scope for an event-role template under H5 | Inside an ordinary function |
| `effects(state)` | Role helper signature | Module function seeking a caller's state |
| `requires`, `ensures` | Function header | Executable statements in its body |
| `property`, `test` | Module item | Inside a protocol step |

A module function with the same body as a role helper still obeys module scope. Moving the declaration can change which names and effects are legal.

## Names

**N1.** Each file is a module. Import paths end in `.mb`, use forward slashes and resolve relative to the importing file. The `std/` prefix selects the embedded library. Absolute import paths, escaping the standard library and import cycles are errors. Normalize path components before comparing module identities. An import diamond loads a shared declaration once. Loading a module does not run it.

**N2.** Module declarations are visible throughout their module. Reject duplicate item names, duplicate import aliases and collisions between an alias and an item. A qualified call `alias::f` requires an exported function. A private function is callable within its defining module. Imported tests, properties and protocols never become implicit root execution targets. Preview permits at most one protocol per module.

**N3.** Resolve local values in the innermost enclosing lexical scope, then parameters or the current role's bindings, then visible module values. A binding starts after its initializer. Duplicate parameters or declarations in the same scope are errors. An ordinary function cannot capture role state or caller locals. A send introduces an independent receiver binding under the transmitted name. Reading another role's binding directly inside a role is invalid.

**N4.** Resolve calls to definition identities before evaluation. Check arity, argument types, return type and permissions at each use. Direct and indirect recursion are rejected. A test and protocol using the same definition must agree on its types and arithmetic even if compiled into different artifacts.
### Who owns a name?

**N5. Target.** A function declared directly in a role is a private helper of that role. Calls from the role or its other helpers bind to the current role instance. The helper may name that role's declared fields under E5. It cannot capture a step local. Pass such values as parameters. A role helper cannot be exported, passed as a value, imported or called from a different role. Reject a helper name that collides with a visible module function or role field.

```milkybar
fn double(x: u64) -> u64 {
    return x + x;
}

protocol Example {
    role Desk {
        state public total: u64 = 3u64;

        fn doubled_total() -> u64 effects(state) {
            return double(total);
        }
    }
    role Viewer {}

    step report {
        Desk { let amount = doubled_total(); }
        Desk -> Viewer: amount;
    }

    verify Viewer { assert amount == 6u64; }
}
```

Here `double` can be called from a test. `doubled_total` requires a Desk entry. Writing `Desk.doubled_total()` in Viewer is invalid. A caller cannot supply an arbitrary desk by spelling its name.

## Types

**T1.** Preview has `bool` with exactly `true` and `false`. Assertions and conditions require `bool`. No value has implicit truthiness. An annotation must agree with the initializer. An unannotated binding gets the initializer's type. Bindings are immutable unless explicitly mutable. Evaluation passes values by copy, including across calls and deliveries. Storage optimizations must preserve this behaviour.

**T2. Target.** Type identity, data visibility, module visibility, owner, lifetime and wire representation are separate. Two declarations remain distinct even with identical storage. A transparent alias shares its underlying type. The declarations below permit `OrderId(7u64)` to initialize `order` and forbid passing it as a `CustomerId`. Use `order.value` for explicit projection.

```milkybar
type Count = u64;
type OrderId = distinct u64;
type CustomerId = distinct u64;
```

| Target family | Meaning |
|---|---|
| `u8`, `u16`, `u32`, `u64`, `u128`, `u256` | Fixed-width unsigned integers. The corresponding `iN` types use signed two's-complement ranges. |
| `field F = 97u256;` | Named field using the existing validated field declaration rules. A second declaration has a different identity even with the same modulus. |
| `[T; N]` | Exactly N values of T, including zero elements when N is zero. The array length is part of the type. |
| `Bytes<N>`, `bytes` | Fixed protocol bytes and a variable buffer respectively. Legacy `Bytes` means `Bytes<32>`. Check lengths before conversion. Arrays and buffers never convert implicitly. |
| `struct`, `enum` | Named products and tagged alternatives. Construct every required field exactly once. A match must cover every variant and all arms must agree on result type. |
| `Option<T>`, `Result<T, E>` | Library variants with explicit presence and success cases. A returned error value does not automatically reject the caller. |
| `()` | Unit, the sole result of a function that returns no value. |

**T3. Target.** The compiler must distinguish a valid mathematical value from one that fits the selected executable profile. A target may reject an unsupported width, storage layout or capacity. It must identify the requested type and relevant limit. No silent narrowing, padding or capacity increase. Existing `Counter` retains its checked increment and protocol-specific operations. Its storage width grants no implicit conversion to `u64`.

### Constructing and inspecting values

**T4. Target.** Structures have named fields. Use `Name { field: value }` to construct a complete value and `value.field` to read a field. A variant is constructed with a qualified name and its declared payload. Match evaluates its subject once. Bindings introduced by an arm exist only in that arm. Reject duplicate or absent cases. A variant without a payload takes no parentheses.

```milkybar
type OrderId = distinct u64;
struct Order { id: OrderId, quantity: u8 }
enum Decision { Accepted(OrderId), Declined }

fn was_accepted(d: Decision) -> bool {
    return match d {
        Decision::Accepted(id) => true,
        Decision::Declined => false,
    };
}
```

| Proposed operation | Result |
|---|---|
| `Order { id: OrderId(7u64), quantity: 2u8 }` | A complete order |
| `Decision::Accepted(OrderId(7u64))` | An accepted decision carrying the same nominal type |
| `Decision::Accepted(7u64)` | Type error at the payload |
| `Order { id: OrderId(7u64) }` | Missing `quantity` |
| A match with the declined arm deleted | Non-exhaustive match, identify `Declined` |

**T5. Target.** A bounded collection `Vec<T, N>` has runtime length from 0 through N and a compile-time maximum N. `Vec::empty()` takes its type from context. `push(xs, value)` returns `Result<Vec<T, N>, CapacityError>`. At capacity it returns an error and leaves the input unchanged. `get(xs, i)` returns `Option<T>`. Direct indexing outside the current length traps. Never expose unused capacity as elements.

### Wide integers

**T6. Target.** The VM word stays 256 bits. The language accepts `UInt<B>` and `Int<B>` for a compile-time bit count B. Use 8, 16, 32, 64 or 128, or any multiple of 256 starting at 256. At native widths these are aliases of `uN` and `iN`. Above 256 use the generic spelling exclusively. `UInt<512>` is valid and `u512` is an unknown type unless explicitly defined as a user alias. The sign and width are part of type identity. Unsuffixed decimal literals take the expected width under X3.

```milkybar
type Total = UInt<512>;

fn accumulate(total: Total, delta: u64) -> Total {
    return total + (delta as Total);
}
```

**T7. Target.** Use the same checked arithmetic, explicit wrapping and failure rules as for native widths. `UInt<B>` ranges from zero through 2ᴮ − 1. `Int<B>` ranges from −2ᴮ⁻¹ through 2ᴮ⁻¹ − 1. A cast preserves the mathematical value if representable and otherwise fails under X3. In particular, casting a negative value to an unsigned type cannot reinterpret its bits. Wire size is exactly B/8 bytes under R6. A value passed to the VM occupies B/256 words for B above 256. Word layout never changes the wire format. A wider integer declaration does not extend the allowed modulus of a named field.

**T8. Target.** Precision is chosen at compile time. Each unified profile declares `max_integer_bits`. The default is 4,096 and the researcher profile uses 65,536. A custom profile must supply a multiple of 256 in that inclusive range from 256 through 65,536. Check the width before allocating or evaluating constants. Check aggregate size, frame capacity, memory and gas independently. Wide operations charge the same execution budget as the rest of the program. No separately metered arbitrary-precision heap library or unbounded `Integer` type is part of this Target.

| Example | Required outcome |
|---|---|
| `UInt<256>` passed to a `u256` parameter | Same type |
| `UInt<257>` | Invalid width on every profile |
| `UInt<4352>` under default | Valid type, exceeds the 4,096-bit profile limit |
| The same type under researcher | Passes the width check, still subject to other limits |
| `Int<1024>` with value −1 | 128 bytes of `ff` on the wire |

This gives authors a predictable storage cost before execution. Library collections can use existing bounds without consulting a second allocator.

## Expressions

**X1.** Evaluate operands, aggregate members and arguments once in source order. For `&&` skip the right side when the left is false. For `||` skip it when the left is true. An unexecuted branch is still type-checked. Equality requires compatible operands and returns `bool`. Assignment is a statement.

**X2. Target.** The precedence table runs from tightest to loosest. Postfix operations and binary operators associate left, prefix operators associate right. Parentheses override precedence. The Preview grammar uses the same order for its operators.

```text
call   index   slice   member
!   ~   unary -
as
*   *%   /   %
+   -   +%   -%   ++
<<   >>
&
^
|
<   <=   >   >=
==   !=
&&
||
```

**X3. Target.** Unsuffixed decimal integers take the expected numeric type or default to `u64`. Reject out-of-range literals. Integer operands have the same type except for shifts. Checked arithmetic and narrowing casts reject overflow in constant evaluation and trap on overflow at runtime. The operators `+%`, `-%` and `*%` wrap to the operand width. Integer division truncates toward zero. Remainder has the sign of the dividend when nonzero. A zero divisor traps. Signed minimum divided by −1 overflows. Keep the [existing unsigned shift and indexing rules](../../lib/lang/README.md). Fixed byte concatenation `++` adds lengths with a checked size bound.

**X4. Target.** `let mut` permits reassignment of an initialized local of the same type. A block introduces lexical scope. An `if` evaluates only the selected branch. A loop `for i in lo..hi` evaluates each bound once, visits increasing values starting at lo and excludes hi. An empty or reversed range runs zero iterations. The index is immutable. Only values definitely initialized on every path may be read. A return exits its own function.

### Evaluation examples

**X5. Target.** Failed constant evaluation is a source error. In executable code a checked operation whose failure depends on a runtime argument traps at that operation. An optimization must preserve the order and location of observable failures. An unselected expression is type-checked without executing it.

```milkybar
fn quotient_or_zero(n: u64, d: u64) -> u64 {
    if d == 0u64 {
        return 0u64;
    }
    return n / d;
}
```

| Expression or invocation | Observation |
|---|---|
| `quotient_or_zero(8u64, 0u64)` | Returns zero, no division executes |
| `quotient_or_zero(9u64, 2u64)` | Returns four |
| `2u8 + 3u8 * 4u8` | Fourteen |
| `false && helper()` | No call, but `helper` must resolve to a boolean function |
| `x + 1u8` with runtime `x = 255u8` | Overflow trap |
| `x +% 1u8` with the same input | Zero |
| `1u8 + 1u64` | Static type error before arithmetic |

**X6. Target.** Test loops at both bounds. For `for i in 2..5` the body observes 2, 3 and 4. Changing either original bound inside the body cannot change those iterations. Changing `i` is invalid. An empty range never executes an assertion inside the loop.

## Effects

**E1.** Ordinary functions are pure with respect to external state. Local mutation, deterministic computation and assertions are allowed. An assertion can reject and an arithmetic operation can trap. A pure function can do either. A role calling that function retains the same failure semantics.

**E2.** Permissions apply transitively. A wrapper cannot grant permission to an imported function. A missing effect summary cannot be treated as pure. At a prohibited call, identify the caller and the operation requiring permission.

| Operation | Ordinary function | Role computation | Test or property |
|---|---|---|---|
| Compute, inspect parameters, assert | Yes | Yes | Yes |
| Read or change persistent fields | No | Own declared fields only | No |
| Draw randomness | No | Explicit declared draw only | No implicit draw |
| Communicate | No | Declared send, receive or handler only | No |
| Observe time | No | Supplied logical event only | No |

**E3. Target.** `pub` exports a name. `public` and `secret` classify data. Exporting a function leaves all input and output labels intact. Preserve secret dependencies through calls, returns, structures, storage and assignments. Apply the existing [secret-flow checks](../../crates/milkybar-lang/src/secrecy.rs) before executable publication. A public sink requires public data or an explicit permitted release with its source site. A role's permission to send cannot authorize an implicit release.

### Effect vocabulary

**E4. Target.** Pure is the default. The checker distinguishes access to the outside world from the possibility of failure. It infers assertion and trap sites separately from permissions. `effects(...)` declares an upper bound on the external permissions a role helper may use. It never grants access that the enclosing entry lacks.

| Effect | Meaning | How it enters a program |
|---|---|---|
| Pure | Deterministic computation over arguments and constants | Omit the effect list |
| Random | Consume the next explicit draw from the host | `random(T)` at a role draw site |
| State | Read or modify persistent data of the current role instance | Direct role access or `effects(state)` |
| Send | Stage an outgoing typed message | A step send or a handler's `send` statement |
| Receive | Consume a delivered message before computation | A step delivery or a handler parameter |
| Time | Read the current event's logical timestamp | `now()` in a handler or `effects(time)` helper |
| Assert | Check a condition and reject on false | Inferred from `assert`, including called functions |

Only `state` and `time` are valid names inside a helper's effect list in this draft. Keep random draws and communication visible at the protocol boundary. Pass drawn values or received messages into ordinary functions as arguments. `pure` and `assert` are summary categories, never permission names. `effects()`, `effects(send)` and `effects(state, state)` are invalid.

### Pure by default

```milkybar
fn square(x: u64) -> u64 {
    return x * x;
}
```

`square(4u64)` returns 16. An overflowing call traps. Neither call consumes a draw or changes state. A function can be pure and still reject an argument with `assert`. This is why a checker must track failure independently of purity.

### Stateful helpers

**E5. Target.** A role helper declaring `effects(state)` receives access only to the active instance's staged fields. Reading a field requires the permission even when the helper never writes. A helper assignment to a persistent field is shorthand for `set` within that helper. The effect declaration cannot make a parameter mutable. A helper call is part of the enclosing entry's transaction. Returning from it never commits state.

```milkybar
protocol Tickets {
    role Desk {
        state public counter: u64 = 0u64;

        fn increment() -> u64 effects(state) {
            counter = counter + 1u64;
            return counter;
        }
    }
    role Client {}

    step issue {
        Desk {
            let ticket = increment();
            assert ticket <= 2u64;
        }
        Desk -> Client: ticket;
    }

    verify Client { assert ticket > 0u64; }
}
```

From a fresh setup the first two sessions issue 1 and 2. The third stages 3 and rejects. The desk still holds 2, no third ticket is delivered and the client's third verification cannot pass.

**E6. Target.** Compute required permissions for the entire call graph, including both branches of a conditional. Check each body against its own declared permissions and each call against the callee's declared requirements. Infer the read set, write set and possible failures separately. Reject shadowing of a persistent field inside a role helper. In new Target code allow at most one update to the same field on a control-flow path through an entry, including through helper calls. Reject a potentially repeated update in a loop unless at most one iteration is established. Existing legacy update rules stay unchanged.

| Context | May access | Must reject |
|---|---|---|
| Pure wrapper | Arguments, constants and other pure functions | Calling `increment()`, even in an untaken branch |
| Desk step | Its own persistent fields, explicit draws, ordinary and state helpers | Calling a time helper outside event dispatch |
| Receive or timeout handler | Its own fields, explicit draws under H15, current logical time, ordinary functions and declared helpers | Waiting for another receive or drawing inside a helper |
| Verification | Final values and pure computations | Writes, draws, communication and time-dependent helpers |
| Test, contract or property | Explicit test values and pure computations | Capturing live protocol state |

**E7. Target.** A handler's `now()` returns the supplied logical time as a `u64`. Reading it twice during one dispatch yields the same value. A helper reading both a field and the timestamp declares `effects(state, time)`. A role draw consumes exactly one value at the executed draw site. This holds in a role declaration, a step and a handler. Skipped draws consume nothing. A rejected entry never rewinds a consumed draw or delivered event. Replay uses the original ordered input stream. H15 fixes that stream and its order for event protocols. Preserve the established draw order of legacy protocols.

**E8. Target.** If a permission check fails, report the caller, its allowed set, the missing permission and the declaration or operation requiring it. For a pure wrapper calling `increment`, point first to the call, relate the declaration and identify the owning role. Never infer permission by editing the caller's signature automatically.

## Protocols

**R1.** A protocol owns named roles, steps and verification blocks. Role names are unique within the protocol. Step names are unique within the protocol. Every sender, receiver and verifier names a declared role. A role's top-level step bindings remain available to that role through subsequent steps and verification in the same session. Names local to nested blocks do not escape. A second binding with the same name in one role's session scope is invalid.

**R2.** A send takes a snapshot of a bound value at the send position. The receiver binds the value actually delivered, after decoding. A boolean occupies one byte, `00` or `01`. Every other encoding or length is invalid. A missing required input blocks its dependent entry. An invalid encoding rejects before the receiving computation. Neither case constructs a default value.

**R3.** Setup runs once. Steps run in declaration order, then role verification, then any legacy global verification. Each role's part of a step forms entries with zero or more receives followed by computation and sends. A receive after computation or a send begins another entry for that role. Preserve source order within each role, delivery dependencies and existing [entry boundaries](../../crates/milkybar-proto/README.md). Approval has a client send entry, a server receive-and-compute entry and a server verification entry.

**R4. Target.** Role declarations initialize long-lived bindings. A session starts from setup values with committed persistent fields overlaid. For example, `state public count: u64 = 0u64;` declares a persistent field. Update it in its own role with `set count = count + 1u64;`. Reads after an update within an entry see the staged value. Only explicitly persistent changes survive into the next session. Keep legacy `knows`, `state`, `set` and channel restrictions.

### Message and storage lifetimes

| Declaration or action | Visible to | Ends or changes when |
|---|---|---|
| Function parameter | Current call | Function returns or fails |
| Inner block binding | Lexically nested code | Block exits |
| Top-level step binding | Same role, subsequent actions and verification | Session ends |
| Received value | Receiving role after successful decoding | Session ends |
| Setup binding | Declaring role and explicit allowed imports | Fresh setup |
| Persistent field | Owning role instance | A successful update commits or setup restarts |
| Outgoing message | Receiver after delivery | Captured by value at its send site |

**R5. Target.** In new sequential code, send a previously bound name with `A -> B: value;`. There is one sender, one destination and one declared value type. A receiver cannot overwrite an existing binding with a second delivery under the same name. Use separate bindings for separate steps. A send inside a local conditional or loop is invalid in a sequential step. Use an event handler for conditional communication.

**R6. Target.** The default wire representation of new message values is independent of VM storage. Use the following encodings in declaration order. A decoder must consume the entire payload before exposing any value. Declared legacy codecs take precedence for legacy types.

| Type | Bytes on the wire | Invalid input |
|---|---|---|
| `bool` | One byte as in R2 | Any other value |
| Fixed integer | Exactly width divided by eight, big-endian, signed values in two's complement | Wrong length |
| Fixed array | Concatenated element encodings | Missing element or trailing data |
| Distinct wrapper | Underlying representation, with the declared endpoint type | Incompatible endpoint types, even at equal widths |
| Struct | Fields in declaration order, without padding | Missing or invalid field |
| Enum | Zero-based four-byte big-endian variant index followed by its payload | Unknown index or invalid payload |
| Bounded vector | Four-byte big-endian element count followed by that many elements | Count exceeds capacity or remaining input is too short |

```milkybar
struct Receipt { number: u16, paid: bool }
```

A receipt with number 258 and `paid = true` encodes as `01 02 01`. Both `01 02 02` and `01 02 01 00` reject. Reject unbounded layouts, recursive layouts and capacities above the count representation at compilation. A mathematical type without a specified codec must be converted explicitly to a supported message type.

## Execution

**V1.** A role entry consumes its state, delivered inputs and explicit draws. Successful completion commits pending state and releases its outbox together. An assertion failure rejects the entry and ends that role's participation in the session. Discard all pending writes and sends of a rejected, blocked, trapped or exhausted entry. Earlier successful entries stay committed, including when a later verification fails.

**V2.** A trap ends the affected execution with its cause. Resource exhaustion is reported separately. A missing prerequisite prevents dependent assertions from running. A skipped verification is never a success. Report original source sites for executed failures, including the failing expression in a called function.

**V3.** Given identical source, target, execution options, seed, initial state and ordered external inputs, repeated executions must produce identical observable values, entry order and outcomes. Interpreter and VM must agree on these observations for supported programs with sufficient resources. Their resource units can differ. Do not use host time, hash-map iteration order or checkout paths to choose program behaviour.
### What survives an entry?

**V4. Target.** The host distinguishes the following outcomes. Never reconstruct a value for an unexecuted action.

| Outcome | Pending writes and sends | Prior commits | Dependent checks |
|---|---|---|---|
| Success | Publish together | Retained | May run |
| Rejection | Discard | Retained | Skip when prerequisites are absent |
| Blocked input | No computation begins | Retained | Skip |
| Arithmetic or indexing trap | Discard | Retained | Stop execution |
| Resource exhaustion | Discard | Retained | Stop and record the exhausted limit |

For an entry that starts with count 4, stages 5, stages a message and then fails an assertion, the observable count is 4 and the outbox is empty. Move the failing assertion into a later verification entry and the observable count becomes 5. The already delivered message remains delivered. This difference is part of the language contract.

## Algebra

**M1. Target.** Type parameters range over semantic types. A constant size parameter `const N: usize` is a nonnegative compile-time value independent of host pointer width. Infer it from the array length. Reject missing or inconsistent arguments. Check layout limits before allocating. A generic function body may use only operations guaranteed by its bounds.

```milkybar
trait Additive {
    fn zero() -> Self;
    fn add(a: Self, b: Self) -> Self;
}

fn sum<T: Additive, const N: usize>(xs: [T; N]) -> T {
    let mut acc = T::zero();
    for i in 0..N {
        acc = T::add(acc, xs[i]);
    }
    return acc;
}
```

**M2. Target.** An `impl Additive for T` supplies the declared functions with `Self` bound to T. The module must own the trait or the implementing type. Reject overlapping implementations. Resolve calls statically. Empty input invokes `zero` once. Nonempty input folds in ascending index order without reassociation. An interface asserts no mathematical identities. A missing implementation is a type error.

### Supported mathematical domains

**M3. Target.** Milkybar uses exact, typed arithmetic with explicit resource bounds. Choose the domain in the source. Never change domains to make an operation succeed. Keep scalar types in the compiler where literal checking and overflow depend on them. Put reusable structures and operations in ordinary Milkybar modules.

| Domain | Surface | Owner | Supported operations and limits |
|---|---|---|---|
| Boolean algebra | `bool` | Language | Negation, conjunction, disjunction, equality. No implicit integer conversion. |
| Bounded natural numbers | `u8` through `u256` | Language | Checked arithmetic, integer quotient and remainder, explicit wrapping and bit operations |
| Bounded signed integers | `i8` through `i256` | Language | Checked arithmetic, order and signed quotient and remainder |
| Named prime fields | `field F = 17u256;` | Language | Canonical values, field arithmetic, equality and explicit conversion under the existing validated modulus rules |
| Residue rings | `Residue<M>` | Library | Addition, subtraction, negation, multiplication and equality for a fixed integer modulus M ≥ 2. No general division. |
| Exact fractions | `Rational<I>` | Library | Normalized signed numerator and positive denominator in bounded signed type I. Fallible construction and arithmetic. |
| Fixed vectors | `Vector<T, N>` | Library | Addition, scalar multiplication and dot product with conforming element operations |
| Fixed matrices | `Matrix<T, R, C>` | Library | Addition, transpose, matrix product and matrix-vector application |
| Univariate polynomials | `Polynomial<T, N>` | Library | Bounded coefficient arrays, evaluation, addition and full product |
| User-defined structures | `struct`, `distinct`, `trait`, `impl` | User modules | Named operations and static dispatch, subject to the same effect and resource rules |

The first Target release excludes floating-point approximations, unbounded heap integers, unrestricted symbolic simplification, automatic equation solving and implicit promotion to a larger domain. A user may define additional bounded structures as library types. Their availability carries no automatic assurance about their laws.

### The domain determines the answer

**M4. Target.** Literal inference uses the expected type. A field literal must already be canonical. Explicit reduction and checked construction are different requests. Fields have equality without numeric ordering. Integer comparison, bit operations and wrapping syntax are invalid on fields. A named field may use the existing validated arithmetic operations. Field division by zero fails. Ordinary integer quotient and exact rational division remain distinct.

```milkybar
field F = 17u256;
field Other = 17u256;

fn advance(x: F) -> F {
    return x + 3;
}

test "field wrap" {
    let before: F = 16;
    assert(advance(before) == 2);
}
```

| Source or mathematical expression | Required observation |
|---|---|
| `16u8 + 3u8` | Integer 19 |
| `advance(before)` above | Field value 2 |
| `let bad: F = 17;` | Reject the literal at compile time |
| `let x: Other = 16;` followed by `advance(x)` | Reject the distinct type |
| `7u8 / 2u8` | Integer 3 |
| Rational 7 divided by rational 2 | Exact 7/2 |
| 7 divided by 2 in F | Field value 12, since doubling 12 in F gives 7 |
| Division in `Residue<12>` | No division operation, even for constant operands |

### Rings and fractions

**M5. Target.** A residue's modulus is part of its type. The first library accepts compile-time moduli from 2 through the maximum `u256` value. `Residue::reduce` accepts a `u256` and returns the canonical representative in `[0, M)`. `Residue::new` returns an error on a noncanonical input. The caller supplies the modulus through the expected type. A prime modulus does not give a residue type field operations.

```milkybar
test "clock arithmetic" {
    let hour: Residue<12> = Residue::reduce(11u256);
    let later: Residue<12> = Residue::reduce(3u256);
    let result = Residue::add(hour, later);
    assert(Residue::value(result) == 2u256);
}
```

`Residue<12>` and `Residue<24>` cannot be added. The library must return the mathematical residue even if the corresponding unchecked host addition would overflow. A profile unable to represent the operation must reject it explicitly.

**M6. Target.** `Rational::new(n, d)` returns `Result<Rational<I>, ArithmeticError>`. Reduce to lowest terms, with a positive denominator and a unique zero `0/1`. A zero denominator returns `ZeroDenominator`. Arithmetic returns a result, including `DivisionByZero` for division by a zero rational and `OutOfRange` when the canonical answer cannot fit. Canonicalize before deciding that the result is out of range. Equality compares normalized values.

| Example using `i8` components | Result |
|---|---|
| `Rational::new(6i8, -8i8)` | Success with −3/4 |
| `Rational::new(0i8, -5i8)` | Success with 0/1 |
| `Rational::new(1i8, 0i8)` | `ZeroDenominator` |
| 100/3 plus 100/3 | `OutOfRange` because the numerator 200 exceeds 127 |
| 100/3 times 3/100 | Success with 1/1, regardless of temporary width |

### Which laws may a generic function assume?

**M7. Target.** Interfaces describe callable operations. Mathematical laws are separate properties. Use the narrowest bound required by the implementation. Require pure methods in mathematical interfaces. Keep law names out of optimizer assumptions. In particular, checked integer addition can trap, so reassociating a sum can change its outcome.

| Interface | Required operations | Intended property to test separately |
|---|---|---|
| `Additive` | `zero`, `add` | Additive identity and associativity where defined |
| `AdditiveGroup` | `Additive` plus `neg` | Every value has an additive inverse |
| `Semiring` | `Additive` plus `one`, `mul` | Additive commutativity, multiplication identity, associativity, distributivity and zero absorption |
| `Ring` | `Semiring` and `AdditiveGroup` | Additive inverses and both distributive laws |
| `Field` | `Ring` plus a fallible inverse on nonzero values | Commutative multiplication, distinct zero and one, inverse for every nonzero value |

```milkybar
impl Additive for F {
    fn zero() -> Self { return 0; }
    fn add(a: Self, b: Self) -> Self { return a + b; }
}

test "reuse a generic sum" {
    let xs: [F; 3] = [16, 2, 4];
    assert(sum(xs) == 5);
}
```

This example uses the earlier `F`, `Additive` and `sum` declarations. A second field needs its own implementation. Checked integers can implement `Additive` with checked addition. A fallible operation returning `Result` does not satisfy a method returning `Self`. Do not silently unwrap errors to meet an interface.

### Vectors and matrices

**M8. Target.** A vector has N coordinates. A matrix has R rows and C columns. Dimensions are compile-time sizes. Use zero-based indexing, row-major array construction and the element's own scalar operations. Each dot product starts with zero and accumulates in increasing index order. For matrix multiplication evaluate output cells in row-major order. A zero inner dimension produces zeros. No implicit broadcasting, reshaping or transposition.

| Library operation | Type constraint | Result |
|---|---|---|
| `Vector::add(a, b)` | Two `Vector<T, N>` values, `T: Additive` | `Vector<T, N>` |
| `Vector::dot(a, b)` | Same length and scalar type, `T: Semiring` | T |
| `Matrix::transpose(a)` | `Matrix<T, R, C>` | `Matrix<T, C, R>` |
| `Matrix::apply(a, x)` | `Matrix<T, R, C>` and `Vector<T, C>`, `T: Semiring` | `Vector<T, R>` |
| `Matrix::mul(a, b)` | `Matrix<T, R, K>` and `Matrix<T, K, C>`, `T: Semiring` | `Matrix<T, R, C>` |

```milkybar
test "two totals" {
    let a: Matrix<u64, 2, 3> = Matrix::from_rows([[1, 2, 3], [4, 5, 6]]);
    let x: Vector<u64, 3> = Vector::from_array([1, 0, 2]);
    let actual = Matrix::apply(a, x);
    let expected: Vector<u64, 2> = Vector::from_array([7, 16]);
    assert(actual == expected);
}
```

The standard library supplies checked `Semiring` operations for unsigned integers. A two-coordinate input fails at the call because the matrix expects three. A matching shape with a different scalar type also fails. Report expected and actual types before emitting loops.

### Polynomials

**M9. Target.** `Polynomial<T, N>` stores exactly N coefficients in ascending power order. Require N ≥ 1. The maximum degree is N − 1. The zero polynomial has no degree, represented by `None`. Trailing zeros lower the degree without changing the type. Addition requires equal capacities. The full product of capacities N and M requires N + M − 1 slots. Reject a capacity that cannot be represented. Never truncate the product.

```milkybar
test "evaluate a quadratic" {
    let p: Polynomial<u64, 3> = Polynomial::from_coeffs([2, 3, 1]);
    assert(Polynomial::evaluate(p, 4u64) == 30u64);
}
```

This is 2 + 3x + x². Evaluate from the highest coefficient down with `acc = acc * x + coefficient`, starting at zero. Evaluate the multiplication before the addition, preserving checked arithmetic. A product accumulates each output coefficient in ascending left-index order. Evaluation and multiplication require `Semiring`. Equality compares all coefficients of equally typed values.

**M10. Target.** `usize` in these interfaces denotes a checked, target-independent compile-time size in the range 0 through 2⁶⁴ − 1. Compute shape expressions exactly before checking this range. Treat a size used as a runtime loop bound as `u64`. Validate element count, byte size and target capacity independently. A profile may limit storage without changing source-level arithmetic.

### How a library type participates

**M11. Target.** Use the existing `import "path.mb" as alias;` form to bring in a module. Use `alias::Type` or `alias::operation` to refer to public members. In examples, `Vector::dot` and similar names denote associated functions on the named type. Infer their type and size arguments from operands and the expected result. If more than one implementation could supply the operation, require an unambiguous qualified call or reject it. User types acquire operations through explicit implementations. Arithmetic symbols retain their built-in meanings.

| Desired abstraction | First implementation choice |
|---|---|
| Nonnegative counter with overflow detection | Checked unsigned integer |
| Cyclic value such as an hour | Residue ring with an explicit modulus |
| Ratio of quantities | Exact rational with a chosen component width |
| Fixed row of measurements | Vector whose length participates in type checking |
| Table of linear weights | Matrix with a fixed input and output shape |
| Bounded expression in one variable | Polynomial with a declared coefficient capacity |

Avoid assuming that an array of bytes, a vector of numbers and a polynomial with the same storage can substitute for one another. Require an explicit constructor so the author chooses the interpretation.

## Events

**H1. Target.** An event protocol declares handlers inside roles. A sequential protocol declares steps. Mixing the two scheduling forms within one protocol is invalid in this draft. Either form may declare verification blocks. H16 defines when an event protocol runs them. Handler inputs are typed and scoped to the handler. The following illustrates a role fragment within a protocol with a declared Coordinator.

```milkybar
role Worker {
    state public completed: u64 = 0u64;

    on receive(job: bool) from Coordinator {
        assert job;
        set completed = completed + 1u64;
        send completed to Coordinator;
    }

    on timeout {
        send completed to Coordinator;
    }
}
```

**H2. Target.** The host supplies a finite sequence of events containing logical time, destination instance, event kind and, for deliveries, source and typed payload. Sort by increasing logical time and then original input position. A timeout occurs only through an explicit event. The default replay mode never delivers outgoing messages automatically. H8 defines opt-in queued delivery. Neither mode retries events. Each event selects one matching handler and executes it as one entry under V1. Reject duplicate handlers for the same receiver, sender and payload type, or two timeout handlers on one receiver.

**H3. Target.** For a missing handler, report the unmatched event and stop. Reaching the event limit with pending events gives an incomplete result. An empty queue completes that supplied schedule only. Reusable role instances have separate storage and a finite declared instance bound. Composition must validate endpoint types and instance bounds before execution.

### One event at a time

**H4. Target.** Time is an unsigned logical tick. The input list position breaks ties, including a timeout and a delivery at the same tick. `now()` is the tick of the selected event. Invalid payloads reject the matched entry before invoking its body. Match on the declared envelope type, never on whether decoding happened to succeed.

| Supplied event | Worker count before | Handler | Count after | Outgoing count |
|---|---:|---|---:|---:|
| Tick 7, job true | 0 | Receive | 1 | 1 |
| Tick 7, timeout | 1 | Timeout | 1 | 1 |
| Tick 9, job true | 1 | Receive | 2 | 2 |
| Tick 10, job false | 2 | Receive rejects | 2 | No output |

For a fresh worker, reversing the first two inputs produces 0 then 1. Replaying the original order must recover the original observations. A timeout waiting in the supplied list is an input. A timeout created from wall-clock elapsed time is forbidden.

### When to choose a handler

Use steps for a known sequence of exchanges. Use events when the next operation depends on a delivered input or timeout. Use an ordinary function for a calculation shared by both. A handler cannot suspend midway through a state update. To wait for a reply, commit the pending status and handle the reply in a separate entry.

### Role families and composition

**H5. Target.** Compose event protocols by binding named peers of a reusable role template. A template has no identity, state or schedule until instantiated. A module may export a template with `pub`. A protocol is the unit of execution. Nested running protocols, dynamic role creation and shared mutable storage across instances are excluded.

```ebnf
template = [ "pub" ], "role", id, [ sizes ], "(", [ formals ], ")",
           [ "where", expr ], roleBody ;
sizes    = "<", sizeParam, { ",", sizeParam }, ">" ;
sizeParam = "const", id, ":", "usize" ;
formals  = formal, { ",", formal } ;
formal   = "peer", id, [ "[", size, "]" ] | "index", id ;
instance = "role", id, [ "[", size, "]" ], "=", id, [ "::", id ],
           [ "<", sizeArg, { ",", sizeArg }, ">" ], "(", [ bindings ], ")", ";" ;
sizeArg  = integer | id | "(", expr, ")" ;
bindings = id, "=", endpoint, { ",", id, "=", endpoint } ;
endpoint = id, [ "[", index, "]" ] ;
source   = "from", id, [ "[", index, "]" | "[", "*", "]", [ "as", id ] ] ;
send     = "send", expr, "to", id, [ "[", ( "*" | expr ), "]" ], ";" ;
update   = "set", id, [ "[", expr, "]" ], "=", expr, ";" ;
setupImport = "knows", id, [ "[", ( index | "*" ), "]" ], ".", id,
              "as", id, ":", type, ";" ;
```

`roleBody` is the event role body from H1, `size` is a positive constant `usize` expression, and `index` is a constant in range. Here `expr` and `type` are the Target forms. A `sizeArg` is a constant `usize` expression and may be zero unless it is used as a size. A `where` expression ends at the opening body brace, as in G4. `source` belongs to a receive handler, `send` and `update` to a handler body, and `setupImport` to a role body.

The `[*]` spelling names every member of a family. It is legal only in a handler's `from` clause (H10), a send destination (H12) and a setup import (H11). An unindexed role is a singleton. `Worker[1]` in a declaration creates a one-element family addressed as `Worker[0]`. Reject an unindexed family as a send destination. An unindexed family may bind only a formal peer family, such as `peer group[N]`, of the same size. Reject a singleton or a single member bound to a peer family.

```milkybar
pub role CounterWorker(peer desk) {
    state public count: u64 = 0u64;

    on receive(job: bool) from desk {
        assert job;
        set count = count + 1u64;
        send count to desk;
    }
}

protocol Pool {
    role Worker[2] = CounterWorker(desk = Desk);

    role Desk {
        state public last: u64 = 0u64;

        on receive(value: u64) from Worker[*] {
            set last = value;
        }

        on timeout {
            send true to Worker[0];
        }
    }
}
```

**H6. Target.** Resolve all instance names before peer bindings, so forward references are valid. Bind each formal peer exactly once, to a concrete endpoint or, for a peer family, to a whole family. A family may be bound to its own template's peer. A template body can name only its own fields and setup bindings, setup imports, size parameters, declared index, declared peers and lexical module definitions. The index takes no binding. Expand families by declaration order then ascending index. The profile limit is 1,024 total instances by default and 65,536 under researcher. Custom profiles declare `max_role_instances` from 1 through 65,536. Check the total before allocating state. Each instance has independent setup, persistent storage and rejection status.

**H7. Target.** Treat `from Worker[*]` as a receive for each instance other than the receiver itself. There is no route from an instance to itself. Validate every internal send against exactly one handler with matching source, destination and semantic payload type. Validate a send to `[*]` or to a computed index against every member it can reach. Reject overlapping wildcard and explicit handlers, missing named peers, out-of-range endpoints and incompatible types. An externally supplied delivery still has to match a declared handler. Distinct endpoint names do not make differently typed payloads interchangeable. In Pool, `Desk` accepts a `u64` from either worker. It cannot accept a `bool` on that route.

### Delivery policies

**H8. Target.** Select one policy before execution. Record it with the initial event list and positive event limit. The default limit is 10,000 dispatches. Both policies run the same handler bodies. Never choose a policy from the presence or absence of a supplied reply.

| Policy | Initial input | Committed send |
|---|---|---|
| `replay-v1`, default | H2 ordered events | Record the output only |
| `fifo-v1`, opt-in | Same ordered events | Record it and enqueue one delivery at the current tick |

Assign supplied events sequence numbers in original input order. Assign generated events consecutive numbers after all supplied numbers in commit order, then send order. Dispatch the smallest pair of logical tick and sequence number. Already queued events at the same tick precede new deliveries. New deliveries precede later ticks. A later sequence number never advances time on its own. No background clocks, inferred timeouts, random tie breaking or parallel dispatch.

**H9. Target.** Every attempted dispatch counts once, including an unmatched or rejected event. Stop on the first unmatched event, failed entry or exhausted resource, retaining earlier commits. Check for pending events before reporting the dispatch limit. An empty queue on the last permitted event is complete. Pending events at the limit yield an incomplete result with the next endpoint and tick. An undelivered outbox in replay mode is an observation, never a pending event.

With one Desk timeout at tick 7, replay emits one boolean and leaves both counters at zero. FIFO runs Desk, Worker[0], then Desk at tick 7. Worker[0] and Desk each finish at 1, while Worker[1] remains at zero. A limit of two stops before Desk processes the reply.

### Which participant is this?

**H10. Target.** A template may declare one formal `index name`. It is a constant `u64` holding the instance's position in its family, from zero. A singleton has index zero. It is readable in field initializers, handlers and role helpers without an effect. A handler written `from F[*] as name` binds the member index of the envelope's source as an immutable `u64` for that handler. Reject either name if it collides with a field, peer, import, parameter or visible module value.

**The sender index is a claim, not an identity.** It is the source written on the envelope. For a supplied event the host or the adversary wrote it. Matching a route proves only that the named member exists. Neither H7 validation nor FIFO delivery authenticates a supplied event. H11 says what an author must add.

```milkybar
pub role Numbered(index me, peer desk) {
    on timeout {
        send me to desk;
    }
}

protocol RollCall {
    role Worker[3] = Numbered(desk = Desk);

    role Desk {
        state public last: u64 = 0u64;

        on receive(claim: u64) from Worker[*] as who {
            assert claim == who;
            set last = who;
        }
    }
}
```

| Single event supplied to a fresh replay | Observation |
|---|---|
| Timeout to `Worker[2]` | Sends 2 to Desk, `last` stays 0 |
| Delivery to Desk, source `Worker[2]`, payload 2, no worker ever ran | Commits `last = 2` |
| Delivery to Desk, source `Worker[1]`, payload 2 | Rejects, `last` stays 0 |
| Delivery to Desk, source `Worker[3]` | Unmatched event |

The second row is the point. Comparing the payload with the index detects an inconsistent message, never a forged one.

**H11. Target.** To authenticate a sender, an author must do all of the following in the source.

1. Fix a verification key for each member before the run and select it by the sender index.
2. Sign or MAC a statement that covers a protocol label, the sender index, the whole payload and, where they can vary, the message kind, the receiver and the round. Cover a run identifier if a key outlives one run.
3. Assert the check before any update, send or release that depends on the message.
4. Keep the duplicate check of H14. A valid message can be delivered twice.

`knows F[*].name as keys: [T; N];` imports the public setup binding `name` from every member of F, in index order and including the importing instance. `knows p.name as key: T;` imports from one endpoint. The source must be a role-level `public` binding of type T. Reject an import of a `secret` or `state` binding. Evaluate all instances' own setup bindings first, then copy imports once. An initializer cannot read an import. Imports arrive out of band and are never network events, so their correctness is a trust assumption of the run.

The following changes authenticate the holders of [the reconstruction program](#worked-program-threshold-reconstruction). They use its declarations and `import "std/mbs_ed25519.mb" as ed;`, `import "std/hmac_sha256.mb" as hmac;` and `import "std/sha256.mb" as sha;`. First the shared definitions.

```milkybar
struct SignedShare { raw: u256, sig: [u8; 64] }

fn share_statement(member: u64, share: F) -> bytes {
    let label: [u8; 32] = b"milkybar/example/signed-share/v1";
    let mut head: [u8; 32] = [0u8; 32];
    head[0] = member as u8;
    head[1] = to_u256(share) as u8;
    let mut s = sha::sha256_init();
    s = sha::sha256_update_arr32(s, label);
    s = sha::sha256_update_arr32(s, head);
    return hmac::bytes32(sha::sha256_final(s));
}
```

Then the replacement body of `ShareHolder`.

```milkybar
secret sk: [u8; 32] = random([u8; 32]);
public vk: [u8; 32] = declassify(ed::mbs_ed25519_pk(sk), "published key");
state public share: F = dealt_share(me);

on timeout {
    let sig = ed::mbs_ed25519_sign(sk, share_statement(me, share));
    send SignedShare {
        raw: to_u256(share),
        sig: declassify(sig, "published signature"),
    } to combiner;
}
```

Finally `Collector` gains the import and checks the signature before its existing duplicate check.

```milkybar
knows holders[*].vk as keys: [[u8; 32]; N];

on receive(m: SignedShare) from holders[*] as j {
    let parsed = F::from_u256(m.raw);
    assert parsed.ok;
    assert ed::mbs_ed25519_verify(keys[j], share_statement(j, parsed.v), m.sig);
    assert !is_some(shares[j]);
    set shares[j] = Option::Some(parsed.v);
    if filled(shares) == T {
        set opened = Option::Some(secret_at_zero(shares));
    }
}
```

There is one message kind, one receiver and one round, and the keys are drawn afresh in each run, so the statement needs no more fields. One byte each suffices because an index is at most 15 and a share at most 16. A larger family or field must encode every byte. A forged delivery naming `Holder[4]` with share 0 and 64 zero signature bytes now rejects. So does one signed with another holder's key. Authentication identifies the member that signed. It does not make that member honest or its share correct.

### Sending to a family

**H12. Target.** `send e to F[*];` evaluates e once, then stages one message for each member of F in ascending index order. It omits the sending instance when that instance belongs to F. `send e to F[i];` evaluates e, then the `u64` index i, and stages one message. An index outside the family traps, or is a source error if it is constant. An executed send whose destination is the sending instance also traps. Record an instance's own contribution directly in its state. Handler sends may appear in conditionals and in loops bounded under H18. A sent value must be public or released under E3, so a received payload is public.

All staged messages belong to the entry's outbox. They commit together under V1 or none is released. Under FIFO they receive consecutive sequence numbers in stage order. The statement itself costs no extra dispatch. Each delivery costs one dispatch when it is attempted, so under FIFO a send by one member to its whole family of n adds n − 1. Under replay it adds none.

A family send is a set of separate messages, not an agreed broadcast. An adversary can deliver different values to different members, or to some and not others. A protocol that needs agreement must check it.

```milkybar
pub role Announcer<const N: usize>(peer group[N]) {
    state public heard: u64 = 0u64;

    on timeout {
        send now() to group[*];
    }

    on receive(tick: u64) from group[*] {
        set heard = heard + 1u64;
    }
}

protocol Notice {
    role Node[4] = Announcer<4>(group = Node);
}
```

| One timeout to `Node[1]` at tick 5 | Observation |
|---|---|
| Replay | One dispatch. Outputs of 5 to `Node[0]`, `Node[2]` and `Node[3]`, in that order |
| FIFO | Four dispatches. `heard` is 1, 0, 1, 1 by index |
| FIFO with limit 2 | Incomplete after `Node[0]`, next is `Node[2]` at tick 5 |
| Either policy with `assert false;` after the send | One dispatch, no outputs, nothing enqueued |

### Family sizes and thresholds

**H13. Target.** A template is general in its `const` size parameters. It states their constraints in one `where` clause, a pure boolean constant expression over those parameters and module constants. `where` is part of composition. Evaluate it for every instance declaration in every build and execution mode, unlike a runtime contract under F2. A protocol fixes each size with a constant expression in the source. No invocation option changes it. Compare sizes as `usize` in a `where` clause or a type. Elsewhere in a role or verification body a size constant is a `u64` value, as M10 does for loop bounds.

Check a composition in this order. Any failure is a source or profile error that allocates no state, consumes no draw and dispatches nothing.

1. Evaluate size arguments and family sizes. Overflow or a zero family size is an error.
2. Evaluate each `where` clause. A false or failed evaluation is an error at the instance declaration, related to the clause.
3. Compare each peer family's declared size with the bound family.
4. Check the total instance count and the limits of H18 against the profile.
5. Resolve routes under H7.

For `Collector<const N: usize, const T: usize>` below, `where 1 <= T && T <= N && N <= 16` covers the threshold and also keeps every evaluation point nonzero in the 17-element field. A member at point 17 would hold the secret itself.

| Instance declaration, with five holders | Result |
|---|---|
| `Collector<5, 3>(holders = Holder)` | Accepted |
| `Collector<5, 5>(holders = Holder)` | Accepted, every share is needed |
| `Collector<5, 0>(holders = Holder)` | `where` is false |
| `Collector<5, 6>(holders = Holder)` | `where` is false |
| `Collector<4, 3>(holders = Holder)` | Peer family size 4, bound family size 5 |

### One slot per sender

**H14. Target.** Collect one value per member in a fixed array of options, `[Option<T>; N]`, initialized to `[Option::None; N]`. This uses the array and variant rules T2 and T4. No separate collection type is needed. The bound is N and every slot has a value from setup on.

`set slots[i] = v;` stages the array with element i replaced and all others unchanged. The index is a `u64`. An index outside the array traps. Under E6 it is one update to the field `slots`, whatever the index. Later reads in the entry see the staged array.

A slot is empty exactly when it is `Option::None`. Assignment to a full slot is legal and replaces it, so a handler that must reject duplicates asserts that the slot is empty before assigning. A handler that must tolerate them tests the slot and does nothing. A rejection stops the run under H9, whereas a tolerated duplicate is an ordinary dispatch. Count full slots instead of keeping a separate counter, which could disagree. Filling an empty slot raises the count by exactly one. An equality test against the threshold made only after such an assignment therefore holds at most once in a run. A tolerating handler must skip that test for a duplicate.

| `slots: [Option<u8>; 3]` before | Delivery | Asserting handler | Tolerating handler |
|---|---|---|---|
| None, None, None | 7 from member 1 | None, 7, None | None, 7, None |
| None, 7, None | 7 from member 1 again | Rejects, slots unchanged | Commits, slots unchanged |
| None, 7, None | 8 from member 1 | Rejects, slots unchanged | Commits, slots unchanged |

### Draws in handlers

**H15. Target.** `random(T)` is legal as the complete initializer of a role-level binding or of a local binding in a handler body. It is invalid in a helper, an assertion, a larger expression, a verification block or a `where` clause. The drawn value is secret. Releasing it follows E3.

A run has one ordered stream of 64-byte draw slots. Each executed draw consumes the next whole slot, whatever its type, and derives its value from that slot alone. Setup draws come first, in the expansion order of H6 and then declaration order. Handler draws follow in dispatch order, then evaluation order within the entry. There is no stream per instance and no discarded candidate.

| Type | Value taken from the slot |
|---|---|
| `bool` | Low bit of the first byte |
| Fixed integer of B ≤ 512 bits | First B/8 bytes, decoded as in R6 |
| `Bytes<N>` or `[u8; N]`, 1 ≤ N ≤ 64 | First N bytes |
| Named field | All 64 bytes as an unsigned big-endian integer, reduced modulo the field's modulus |
| Distinct wrapper | The value for its underlying type |
| Existing group and primitive types | Their established derivation from the start of the slot |

Any other type is unsupported before execution. Draw its components separately. The field reduction differs from uniform by less than 2⁻²⁵⁶ because a modulus is below 2²⁵⁶.

A seeded run starts one fresh `sha256-ctr-drbg-v1` stream (F7), separate from any property's. Slot k is its bytes 64k through 64k + 63. The replay record holds the generator ID and seed, or the consumed slots in order. It reveals every secret the run drew, so treat it as secret. Replaying with too few recorded slots stops the run as an exhausted resource. Never substitute a default.

A handler that later rejects or traps keeps the slots of the draws it executed consumed. Its drawn values are discarded with its pending state and never published. Draws after the failing point were not executed and consume nothing. An unmatched event or invalid payload consumes nothing. Interpreter and VM must report the same consumed count for every entry, including failed ones.

```milkybar
role Sampler {
    state public kept: u64 = 0u64;
    state secret last: u8 = 0u8;

    on receive(keep: bool) from Desk {
        let first = random(u8);
        if keep {
            let second = random(u8);
            set last = second;
        }
        assert keep;
        set kept = kept + 1u64;
    }
}
```

For the all-zero seed the first bytes of slots 0 through 4 are 44, 151, 147, 21 and 183. As other types slot 0 is `false`, 11,316 as a `u16` and 9 in the 17-element field.

| Payloads in order | Slots consumed by each entry | Final state |
|---|---|---|
| true, true, false | 0 and 1, 2 and 3, then 4 before rejecting | `kept` 2, `last` 21, five slots consumed |
| false, true, true | 0 before rejecting, then the run stops | `kept` 0, `last` 0, one slot consumed |

### Accepting runs

**H16. Target.** An event protocol states acceptance with the existing `verify Role { ... }` block. The block names a declared role or family. For a family it runs once for every member. The body reads that instance's committed persistent fields, module definitions and pure functions. An unnamed global verification block is invalid in an event protocol.

A run is **complete** when its queue is empty and every dispatched entry succeeded. Only a complete run is verified. Run verification blocks in declaration order, then ascending index, each as an entry under V1. These entries are not dispatches and do not count against the event limit. A false assertion rejects that instance and skips its later blocks. Other instances are still verified. A trap or exhausted resource stops verification.

An instance **accepts** when the run is complete and all of its verification blocks succeed. A run is **accepting** when it is complete, at least one instance is verified and every verified instance accepts. Report both levels. When an adversary plays some members, read the results of the others. Satisfying the condition partway through a run is not acceptance.

| Run | Verification | Instance result | Run result | `execute` stage |
|---|---|---|---|---|
| Complete, every block succeeds | Runs | Accepts | Accepting | `passed` |
| Complete, some block is false | Runs | Accepts or rejects, each reported | Not accepting | `failed` |
| Complete, no `verify` declared | None | No claim | Complete without an acceptance condition | `passed` |
| Event limit reached with pending events | Skipped | Undecided | Incomplete, with next endpoint and tick | `incomplete` |
| Unmatched event, rejected entry or trap | Skipped | Undecided | Stopped, with dispatch number, endpoint and cause | `failed` |
| Resource exhausted | Skipped | Undecided | Stopped, with the limit | `limited` |

A trap or exhaustion during verification makes the run stopped, with the stage status of the matching row. Instances already decided keep their result and the rest are undecided. Stopped and incomplete runs keep earlier commits and report them as observations. Neither is ever an accepting run, and no instance accepts unless dispatch completed. Under O2 an accepting run is one execution, never a protocol verdict.

In `replay-v1` every prefix of the dispatch order is itself a complete schedule of a shorter event list. An analysis must therefore consider each prefix, so a later failure cannot hide an earlier acceptance. A FIFO run has no such property because its queue is not under the supplier's control.

### Steps and families

**H17. Target.** A sequential protocol cannot declare a family or instantiate a template. Reject it at the instance declaration, relate the first step and direct the author to handlers. A step has one named sender, one named receiver and one binding per message name (R5) in one fixed order (R3). A family would need indexed bindings, an entry order between members and a meaning for a member that never answers. Handlers already define all three. Write a fixed set of step participants as separate roles.

For example, `role Worker[2] = CounterWorker(desk = Desk);` in a protocol that also declares `step report { ... }` is invalid. Removing the step makes the declaration valid.

### Bounds

**H18. Target.** Every construct above has a bound known before execution. Check the static ones during composition. For a static maximum, add along a path, take the larger branch of a conditional and multiply by the iteration count of a loop. A loop containing a send or draw must have constant bounds.

| Construct | Bound |
|---|---|
| Instances | `max_role_instances` (H6) |
| Per-sender slots | N options in each instance that declares them, within the profile's layout limits |
| Setup imports | One value per member of the named family, copied once |
| Messages staged by one entry | Static maximum, at most `max_entry_sends`. A send to `[*]` counts each destination |
| Draws in one entry | Static maximum, at most `max_entry_draws`, 64 bytes each |
| Dispatches | The event limit L (H8) |
| Recorded messages | At most L × the largest static send count |
| Pending deliveries in FIFO | At most the supplied events plus the recorded messages |
| Draw slots in a run | Setup draws plus L × the largest static draw count |
| Verification entries | Verification blocks × members of the named role |

| Limit | Default | Researcher | Custom profile |
|---|---:|---:|---|
| `max_entry_sends` | 4,096 | 262,144 | 1 through 262,144 |
| `max_entry_draws` | 256 | 4,096 | 1 through 4,096 |

Under the defaults a run therefore records at most 10,000 × 4,096 = 40,960,000 messages. The commit-then-reveal program below dispatches 2n² − n events for n parties. Seventy parties need 9,730 dispatches and complete under the default limit. Seventy-one need 10,011 and are incomplete.

### Worked program: threshold reconstruction

This complete root reconstructs a secret from any T of N Shamir shares. The dealt polynomial is x² + 3x + 10 over the 17-element field, so the secret at zero is 10. It is written in the source to make the trace reproducible. A real dealer draws its coefficients. Member i holds the value at i + 1. Shares are public here because reconstruction opens them.

```milkybar
const HOLDERS: usize = 5;
const THRESHOLD: usize = 3;

field F = 17u256;

fn is_some<V>(slot: Option<V>) -> bool {
    return match slot {
        Option::Some(v) => true,
        Option::None => false,
    };
}

fn filled<V, const N: usize>(slots: [Option<V>; N]) -> u64 {
    let mut n = 0u64;
    for i in 0..N {
        if is_some(slots[i]) {
            n = n + 1u64;
        }
    }
    return n;
}

fn share_or_zero(slot: Option<F>) -> F {
    return match slot {
        Option::Some(v) => v,
        Option::None => 0,
    };
}

fn point(i: u64) -> F {
    return F::reduce((i + 1u64) as u256);
}

fn dealt_share(i: u64) -> F {
    let x = point(i);
    return (x + 3) * x + 10;
}

fn secret_at_zero<const N: usize>(shares: [Option<F>; N]) -> F {
    let mut total: F = 0;
    for i in 0..N {
        if is_some(shares[i]) {
            let mut num: F = 1;
            let mut den: F = 1;
            for j in 0..N {
                if j != i && is_some(shares[j]) {
                    num = num * point(j);
                    den = den * (point(j) - point(i));
                }
            }
            total = total + share_or_zero(shares[i]) * num / den;
        }
    }
    return total;
}

pub role ShareHolder(index me, peer combiner) {
    state public share: F = dealt_share(me);

    on timeout {
        send to_u256(share) to combiner;
    }
}

pub role Collector<const N: usize, const T: usize>(peer holders[N])
    where 1 <= T && T <= N && N <= 16
{
    state public shares: [Option<F>; N] = [Option::None; N];
    state public opened: Option<F> = Option::None;

    on receive(raw: u256) from holders[*] as j {
        let parsed = F::from_u256(raw);
        assert parsed.ok;
        assert !is_some(shares[j]);
        set shares[j] = Option::Some(parsed.v);
        if filled(shares) == T {
            set opened = Option::Some(secret_at_zero(shares));
        }
    }
}

protocol Reconstruct {
    role Holder[HOLDERS] = ShareHolder(combiner = Combiner);
    role Combiner = Collector<HOLDERS, THRESHOLD>(holders = Holder);

    verify Combiner { assert is_some(opened); }
}
```

The shares are 14, 3, 11, 4 and 16 by index. With FIFO and timeouts to `Holder[0]`, `Holder[2]` and `Holder[4]` at ticks 1, 2 and 3, the run is accepting.

| Dispatch | Tick | Event | Effect |
|---:|---:|---|---|
| 1 | 1 | Timeout to `Holder[0]` | Sends 14 |
| 2 | 1 | 14 from `Holder[0]` | One share |
| 3 | 2 | Timeout to `Holder[2]` | Sends 11 |
| 4 | 2 | 11 from `Holder[2]` | Two shares |
| 5 | 3 | Timeout to `Holder[4]` | Sends 16 |
| 6 | 3 | 16 from `Holder[4]` | Three shares, `opened` is 10 |

The adversary supplies these deliveries to Combiner under replay, one per tick, each on a fresh run.

| Supplied sources and shares | Result |
|---|---|
| `Holder[0]` 14, `Holder[2]` 11, `Holder[2]` 11, `Holder[4]` 16 | Stopped at dispatch 3 by the duplicate check. Two shares are kept, `opened` is None, the fourth event is not dispatched and nothing accepts |
| `Holder[0]` 14, `Holder[2]` 11 | Complete. Verification of Combiner is false, so not accepting |
| `Holder[0]` 14, `Holder[2]` 11, forged `Holder[4]` 0 | Complete and accepting, with the wrong secret 4 |
| Forged `Holder[4]` 0, then the genuine `Holder[4]` 16 | Stopped at dispatch 2. The forgery took the slot |

The last two rows follow from H10. The duplicate check stops one member from counting twice. It does not establish who sent a share. With the changes in H11 both forged deliveries reject at the signature check, before the slot is written.

### Worked program: commit then reveal

In this complete root each party commits to a drawn byte and opens it only after holding every commitment. The commitment covers the owner's index, so copying another party's commitment does not help.

```milkybar
import "std/sha256.mb" as sha;

const PARTIES: usize = 3;

type Commitment = distinct [u8; 32];
struct Opening { value: u8, blind: [u8; 32] }

fn is_some<V>(slot: Option<V>) -> bool {
    return match slot {
        Option::Some(v) => true,
        Option::None => false,
    };
}

fn filled<V, const N: usize>(slots: [Option<V>; N]) -> u64 {
    let mut n = 0u64;
    for i in 0..N {
        if is_some(slots[i]) {
            n = n + 1u64;
        }
    }
    return n;
}

fn commit_to(owner: u64, value: u8, blind: [u8; 32]) -> Commitment {
    let label: [u8; 32] = b"milkybar/example/commit-reveal/1";
    let mut head: [u8; 32] = [0u8; 32];
    head[0] = owner as u8;
    head[1] = value;
    let mut s = sha::sha256_init();
    s = sha::sha256_update_arr32(s, label);
    s = sha::sha256_update_arr32(s, head);
    s = sha::sha256_update_arr32(s, blind);
    return Commitment(sha::sha256_final(s));
}

fn holds(slot: Option<Commitment>, candidate: Commitment) -> bool {
    return match slot {
        Option::Some(c) => c == candidate,
        Option::None => false,
    };
}

fn open_value(value: u8) -> u8 {
    return declassify(value, "every commitment is fixed");
}

fn opening(value: u8, blind: [u8; 32]) -> Opening {
    return Opening {
        value: open_value(value),
        blind: declassify(blind, "every commitment is fixed"),
    };
}

pub role Member<const N: usize>(index me, peer group[N])
    where 2 <= N && N <= 256
{
    state secret mine: u8 = 0u8;
    state secret mask: [u8; 32] = [0u8; 32];
    state public commits: [Option<Commitment>; N] = [Option::None; N];
    state public values: [Option<u8>; N] = [Option::None; N];

    on timeout {
        assert !is_some(commits[me]);
        let v = random(u8);
        let r = random([u8; 32]);
        let own = declassify(commit_to(me, v, r), "hiding commitment");
        set mine = v;
        set mask = r;
        set commits[me] = Option::Some(own);
        send own to group[*];
        if filled(commits) == N {
            set values[me] = Option::Some(open_value(v));
            send opening(v, r) to group[*];
        }
    }

    on receive(c: Commitment) from group[*] as j {
        assert !is_some(commits[j]);
        set commits[j] = Option::Some(c);
        if filled(commits) == N {
            set values[me] = Option::Some(open_value(mine));
            send opening(mine, mask) to group[*];
        }
    }

    on receive(o: Opening) from group[*] as j {
        assert filled(commits) == N;
        assert !is_some(values[j]);
        assert holds(commits[j], commit_to(j, o.value, o.blind));
        set values[j] = Option::Some(o.value);
    }
}

protocol CommitReveal {
    role Party[PARTIES] = Member<PARTIES>(group = Party);

    verify Party { assert filled(values) == PARTIES; }
}
```

Both the timeout and the commitment handler test for the last commitment, because a party may receive the others' commitments before its own timeout. With FIFO, the all-zero seed and a timeout to each party at tick 0, the run takes 15 dispatches.

| Dispatches | Events | Effect |
|---|---|---|
| 1–3 | Timeouts to `Party[0]`, `Party[1]`, `Party[2]` | Each consumes two slots and sends two commitments. The values are 44, 147 and 183 |
| 4–6 | `Party[0]`'s commitment to 1 and 2, then `Party[1]`'s to 0 | Recorded |
| 7 | `Party[1]`'s commitment to 2 | `Party[2]` holds all three and opens 183 |
| 8 | `Party[2]`'s commitment to 0 | `Party[0]` opens 44 |
| 9 | `Party[2]`'s commitment to 1 | `Party[1]` opens 147 |
| 10–11 | Opening of 183 to 0 and 1 | Recorded |
| 12–13 | Opening of 44 to 1 and 2 | Recorded |
| 14–15 | Opening of 147 to 0 and 2 | Recorded, queue empty |

Every party holds 44, 147, 183 and accepts. The commitments begin `c46d2508`, `d1e95194` and `80181eee`. Six slots were consumed. With an event limit of 14 the run is incomplete with `Party[2]` next at tick 0. No party accepts, although `Party[0]` and `Party[1]` already hold all three values.

Under replay an adversary plays `Party[0]` and `Party[2]` against `Party[1]`. Each run starts with the all-zero seed and a timeout to `Party[1]` at tick 0, which draws 44. The adversary commits as `Party[0]` to value 9 with 32 blinding bytes of `11`, giving a commitment beginning `a453b971`. As `Party[2]` it commits to value 5 with bytes of `22`, giving `a30fb52e`.

| Deliveries to `Party[1]`, one per tick from tick 1 | Result |
|---|---|
| `Party[0]` commits, then opens 9 | Stopped at dispatch 3. Only two of three commitments are held and `Party[1]` has revealed nothing |
| Both commit, then `Party[0]` opens 10 with the same blinding bytes | Stopped at dispatch 4. The opening does not match and only `Party[1]`'s own value is recorded |
| `Party[0]` commits, `Party[2]` copies `Party[1]`'s commitment, then its opening | Stopped at dispatch 4. The recomputed commitment uses index 2 and does not match |
| Both commit, then open 9 and 5 | Complete after five dispatches. `Party[1]` accepts with 9, 44, 5. `Party[0]` and `Party[2]` never ran and reject, so the run is not accepting |

The third run reuses `Party[1]`'s own opening, which it sent at dispatch 3. A party that never opens leaves `Party[1]` rejecting in a complete run. As in the previous program, sources are unauthenticated. Add H11 before treating a recorded value as a particular party's choice.

## Properties

**F1. Target.** A test is one concrete execution. A property declares a predicate over typed inputs. Check its body with ordinary expression and effect rules. Run root tests in declaration order in isolated state. Neither importing a file nor executing a protocol implicitly runs tests or properties.

```milkybar
fn cap(x: u8) -> u8
    ensures result <= 10u8
{
    if x > 10u8 {
        return 10u8;
    }
    return x;
}

property small_cap(x: u8) {
    assert cap(x) <= 10u8;
}
```

**F2. Target.** A function may have boolean `requires` clauses followed by `ensures` clauses. Type-check contracts even when runtime contract evaluation is disabled. In contract mode evaluate preconditions before entering the body and postconditions on every normal return, in declaration order. Only a postcondition can name `result`. A false contract fails the invocation. Record the evaluation mode. Disabled contracts grant no evidence.

**F3. Target.** Enumerate bounded integer domains in increasing order, booleans false then true, and tuples in declaration order with the last input varying fastest. Count attempted and completed cases. A property-level input restriction excludes inadmissible inputs before execution. A failed function precondition inside the body is a failure, never a skipped case. A nonempty finite domain is exhaustive only after every admissible input completes successfully. Record the exact bounds. Sampling must report count and seed separately. A counterexample records the input and failing site.

### Choose the scope of a claim

| Construct | Evaluation point | Failure evidence |
|---|---|---|
| `assert condition;` | When execution reaches the statement | Condition site and current invocation |
| `test "name"` | One explicitly selected example | Test name and failure site |
| `requires condition` | Before executing the function body in contract mode | Calling site and failed precondition |
| `ensures condition` | On a normal return in contract mode | Return site and failed postcondition |
| `property name(...)` | Each admitted input in the declared domain | First failing tuple, coverage and source location |

**F4. Target.** A property may have one `where` expression between its parameter list and body. The expression is pure, boolean and evaluated once per candidate. Count attempted candidates, excluded candidates and completed admissible cases separately. The case budget limits attempted candidates, including exclusions. A failing or trapping filter is a failure. Exhausting a budget before the end is incomplete even when no case has qualified so far.

```milkybar
property bounded_square(x: u8) where x <= 15u8 {
    let y = x * x;
    assert y <= 225u8;
}
```

With an unrestricted `u8` candidate list and a budget of 256, the runner attempts 256 candidates, excludes 240 and completes 16. A budget of 16 reaches every qualifying value here but leaves 240 candidates unexamined. Report incomplete. Removing the filter makes input 16 trap at multiplication. The runner must preserve that trap as the failure.

**F5. Target.** Specify laws explicitly when testing a library interface. For a small domain, test the implementation's own operations. For example, the following property refers to the field and interface implementation in [Algebra](#algebra).

```milkybar
property additive_identity(x: F) {
    assert F::add(x, F::zero()) == x;
}
```

Enumerate a named field in increasing canonical representative order. The F example has 17 cases. A complete result covers this implementation and field only. It says nothing about a new `Additive` implementation.

### Reproducible sampling

**F6. Target.** Exhaustive enumeration is the default. Select sampling explicitly with a positive candidate count, a sampler ID and a seed. A runner may generate a seed once if omitted and must then report it. Use `uniform-v1` by default in sampling mode. Never switch from enumeration to sampling on a budget overrun. Both the generator and its result label are part of the contract.

| Input domain | `uniform-v1` choices |
|---|---|
| `bool` | False, then true |
| Fixed signed or unsigned integer | All representable values, lowest first |
| Named field or residue | Canonical representatives starting at zero |
| Enum with payload-free alternatives | Declaration order |
| Tuple, struct, fixed array or multiple parameters | Independent choices in declaration or index order |

Draw with replacement. For other domains, including variable-length collections, report unsupported sampling before the first attempt. Do not synthesize a distribution over serialized bytes. Implicit property inputs consume a separate stream from protocol draws.

**F7. Target.** Start a fresh [`sha256-ctr-drbg-v1`](../../crates/milkybar-core/src/drbg.rs) byte stream per property using the reported 32-byte seed. The seed spelling is `0x` followed by 64 lowercase hexadecimal digits. Start at byte zero regardless of other tests or execution order. For a scalar domain of size D, return its only member without consuming bytes when D = 1. Otherwise let k be the bit length of D − 1. Read the next ceiling(k/8) bytes as an unsigned big-endian number and retain the low k bits. Discard values at least D and draw again. Use an accepted value as a zero-based index into the ordered domain. Discarded draws consume stream bytes and execution resources, never candidate slots. No per-value padding or reuse of leftover bits.

For a fresh all-zero seed the first eight stream bytes are `2c 34 ce 1d f2 3b 83 8c`. The first four `u8` inputs are 44, 52, 206 and 29. In a fresh property over the 17-element field they are 12, 14, 3 and 12. Repeats are intentional. For a fresh `(bool, u8)` pair the first input is `(false, 52)`.

**F8. Target.** A request for N samples attempts N complete candidate tuples unless stopped earlier. Apply `where` after drawing the entire tuple. Exclusions and duplicate tuples consume slots. Never refill excluded slots. Report requested, attempted, excluded and completed counts. When all N attempts finish successfully with at least one admissible case, label only the completed count as sampled. With zero admissible cases report incomplete with reason `no_admissible_sample`. Only full enumeration can establish an empty domain. A sampled result stays sampled even if every possible input appeared.

Replay requires the same program and inputs, property identity, sampler ID, seed, requested count, contract mode and profile limits. Record the one-based attempt number of a failing case. A change to stream initialization, input ordering, distribution or filtering requires a new sampler ID. Reject an unknown ID before drawing any input.

## Quota

**Q1. Target.** This complete root ties the rules together. The same function is called by a role, a unit test and a property. Its contract observes the returned value. Only the role changes persistent state. The boolean message uses the encoding from R2.

```milkybar
fn available(used: u8) -> bool
    ensures result == (used < 2u8)
{
    return used < 2u8;
}

protocol Quota {
    role Desk {
        state public used: u8 = 0u8;
    }
    role Client {}

    step request {
        Desk {
            let granted = available(used);
            if granted {
                set used = used + 1u8;
            }
        }
        Desk -> Client: granted;
    }

    verify Client { assert granted; }
}

test "last available slot" {
    assert(available(1u8));
    assert(!available(2u8));
}

property limit(used: u8) {
    assert available(used) == (used < 2u8);
}
```

**Q2. Target.** With setup once, ordinary delivery and three requested sessions, the following observations are required. A fresh invocation initializes `used` to zero again. Independent testing and property evaluation never consume a slot.

| Session | Desk starts with | Byte sent | Desk commits | Client verification |
|---|---:|---|---:|---|
| 1 | 0 | `01` | 1 | Succeeds |
| 2 | 1 | `01` | 2 | Succeeds |
| 3 | 2 | `00` | 2 | Rejects |

### Three ways to change the same program

| Change to Quota | Earliest observable difference |
|---|---|
| Move `used` inside the step as a fresh local initialized to zero and remove the persistent update | Each session grants a slot. The unit test and property still pass. |
| Replace the function body with `return true;` | Contract mode fails at used = 2. With contracts disabled the property fails at 2. |
| Add `assert false;` immediately after `set` in the granting branch | The first entry rejects. The staged increment and outgoing message are lost. |

These distinctions explain why the fixture includes a unit test, a property and a trace across sessions. Each observes behaviour the other two can miss.

## Outcomes

**O1.** A request reports the strongest result actually established for each selected stage. Aggregate success requires every required stage to complete successfully. A failure preventing later stages marks them skipped with a reason. Preserve diagnostic codes and source sites. See the [command contract](09d-cli.md) for selection and output.

| Observation | Required distinction |
|---|---|
| Valid program, unavailable backend | Unsupported, distinct from a source error |
| Valid type, profile too small | Resource limit with required and available capacity |
| Test body or role assertion evaluated false | Failure at the executed assertion |
| Property declared without evaluation | Unchecked |
| No admissible cases | Empty domain |
| Some cases sampled successfully | Samples passed with count and seed |
| All admissible finite cases succeeded | Exhaustive within stated bounds |
| Work interrupted before coverage completed | Incomplete, include progress |
| Protocol analysis unavailable or inconclusive | Preserve `UNSUPPORTED` or `UNKNOWN` as applicable |

**O2.** Running, building, type-checking or testing a program cannot establish a protocol verdict. Preserve existing verdict meanings and bounds. Do not infer a proof from a declaration, a successful run, finite samples, an empty domain or an unavailable analysis.

### Required diagnostics

**O3. Target.** Give the primary error at the construct the author can change and identify related declarations separately. Keep diagnostic codes stable across human and machine output. For example, a wrong-sized vector passed to `Matrix::apply` should say that the matrix has three columns and the vector has two coordinates. Point to the argument and relate the matrix declaration.

| Failure | Primary site | Include |
|---|---|---|
| Missing effect | Disallowed call or field use | Required permission, enclosing context and originating operation |
| Wrong dimension | Incompatible argument | Expected and actual shape |
| Wrong mathematical domain | Operand or argument | Both declared types and their definition sites |
| Wire decoding | Receiving binding or handler | Endpoint, expected type and malformed component |
| Resource limit | Expression or layout requiring the resource | Requested quantity, configured limit and profile |
| Property failure | Executed assertion, failing contract or trap | Property name, allowed input details and coverage counts |

Preserve secrecy labels in reports. Redact secret values in ordinary diagnostic output. Keep the original source site through generated code, generic instantiation and inlining. A failure in a library should include the user call site.

### Unified diagnostic stream

**O4.** Unified `check`, `build`, `run` and `test` with `--json` use UTF-8 JSON Lines v2. The [record schema](schemas/unified-jsonl-v2.schema.json) determines object shapes. O4–O6 determine stream validity. Existing CLI paths retain their documented output, including check v1. Human progress belongs on stderr. A usage error before a valid invocation produces no stream and exits nonzero.

| Record | Number and order | Required interpretation |
|---|---|---|
| `begin` | Exactly one, first | Root, command and ordered list of required stages |
| `diagnostic` | Zero or more before the associated stage result | Code, severity, message, primary site or null for an invocation-wide issue, and related sites under L2 |
| `property` | One per selected property when evaluated, before its stage result | Mode, outcome, counts, execution mode and replay information under F6–F8 |
| `stage` | Exactly once per listed stage in order | `passed` has a null reason. All other statuses require a nonempty reason. |
| `summary` | Exactly one, last | Error and warning counts equal the emitted diagnostic counts. `ok` is true only if all required stages passed and there were no errors. |

**O5.** Begin with `parse`, `resolve`, `type`, `effects` and `secrecy`. Plain check ends there. Check with `--all`, build, run and VM tests add `lower` and `verify` for target compilation and artifact validation. Build then adds `publish`, run adds `execute` and test adds `test` for selected root tests and `property` for selected properties. Interpreter testing omits VM stages. A test request selecting neither fails with an empty `test` stage. Emit dependent stages as `skipped` after a blocking failure. For a completed stream, exit zero exactly when `ok` is true.

Example **complete check stream** for Approval, without `--all`.

```jsonl
{"v":2,"kind":"begin","command":"check","root":"approval.mb","stages":["parse","resolve","type","effects","secrecy"]}
{"v":2,"kind":"stage","stage":"parse","status":"passed","reason":null}
{"v":2,"kind":"stage","stage":"resolve","status":"passed","reason":null}
{"v":2,"kind":"stage","stage":"type","status":"passed","reason":null}
{"v":2,"kind":"stage","stage":"effects","status":"passed","reason":null}
{"v":2,"kind":"stage","stage":"secrecy","status":"passed","reason":null}
{"v":2,"kind":"summary","ok":true,"errors":0,"warnings":0}
```

**O6.** Property counts are unsigned decimal strings without leading zeros except `"0"`. Require `sampling` exactly for sample mode. Require `failure_attempt` for a failing candidate. Excluded plus completed cannot exceed attempted. Only `sampled` and `exhaustive` are successful property outcomes. Reject duplicate object keys, unknown versions, unknown record kinds, unknown statuses, inconsistent counts and truncated streams. Readers may ignore additional object fields within v2. A breaking change requires a new integer version. Never interpret a missing summary as success.

Example **single property record** for four attempts in the `small_cap` example.

```json
{"v":2,"kind":"property","name":"small_cap","mode":"sample","outcome":"sampled","attempted":"4","excluded":"0","completed":"4","contracts":true,"reason":null,"sampling":{"id":"uniform-v1","seed":"0x0000000000000000000000000000000000000000000000000000000000000000","requested":"4"}}
```

### Persistent artifact compatibility

**O7.** New unified builds publish an immutable directory with `build.json` conforming to [milkybar-build-1](schemas/build-v1.schema.json). This outer manifest records language revision, compiler identity, root, selected entry, kind, contract mode, effective numeric profile, ISA, gas schedule and inventories of source and output bytes. It does not change existing VM bytecode. The format version, language revision, ISA, gas schedule and JSONL version advance independently.

| Consumer input | Decision |
|---|---|
| Existing `milkybar-proto-manifest-5` or `milkybar-lower-manifest-2` | Keep the legacy reader and validation rules. Never rewrite on read. |
| `milkybar-build-1` with supported nested formats | Validate the complete bundle before selecting its entry |
| Unknown format, unsupported language revision, ISA or gas schedule | Report unsupported before execution. Never fall back to a legacy parser. |
| Missing file, duplicate path, digest mismatch or incompatible profile | Reject without executing or replacing a previously selected build |
| New producer with a different compiler version | Compiler identity alone does not determine compatibility. Validate the declared formats and limits. |

**O8.** Sort inventories by logical UTF-8 path. Hash exact file bytes with SHA-256 and encode as 64 lowercase hex digits. `sources` includes the root, imports and embedded modules used. Source digests record provenance. Executing a complete bundle does not require the source tree. `files` covers all published payloads except `build.json`. Output paths are normalized relative paths within the bundle with no symlinks, absolute paths or parent traversal. `manifest` names exactly one inventoried protocol or entry manifest matching `kind`. Every referenced binary and sidecar must be present and verified. Reject conflicting inner and outer metadata. Validate artifacts using the existing VM verifier before execution.

**O9.** Retain current nested manifest formats only where they can represent all required semantics. No information may be discarded to squeeze an event plan into a sequential format. For an unrepresentable feature, report unsupported artifact export until a separately versioned nested format is implemented. Shared source-map sidecars likewise require a new nested format. Schema changes to the closed build envelope require a new manifest version. Publication follows the [safe output plan](01a-outputs.md). A rejected build cannot change the active build.

## Conformance

Use each case as a separate test. Unless stated otherwise each mutation starts from the original fixture. Test both interpreter and VM where execution is supported. Diagnostics must identify the relevant source construct. Exact wording is outside this draft except where an existing compatibility contract applies.

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C01 | Preview · A1, R3 | Approval unchanged | One root test passes, one message `01`, server verifies |
| C02 | Preview · A2, N1 | Two-file Approval | One shared function identity, one root test, identical delivery |
| C03 | Preview · N2 | Remove `pub` in A2 | Both callers rejected for visibility |
| C04 | Preview · N3 | Delete the send in A1 | Server's `enabled` is unbound |
| C05 | Preview · G2 | Replace `assert ok;` with `assert(ok);` | Same outcome and assertion operand |
| C06 | Preview · L2 | Append `test "é" { assert missing; }` on its own line | `missing` starts at column 19 and byte offset 19 within that line |
| C07 | Preview · E1, X1 | Add a boolean helper that asserts false before returning true. Evaluate `true \|\| helper()` | Type-check the helper, skip its call, obtain true |
| C08 | Preview · V1 | Return `false` from `accepted` | Unit test and verification fail at separate assertions |
| C09 | Preview · R2 | Supply `02` instead of `01`, then repeat with no delivery | Invalid boolean rejects, absent input blocks, verification never passes |
| C10 | Target · V1 | Commit count 1 in one entry. Stage count 2 and a send, then reject in the next entry | Count remains 1, second outbox empty |
| C11 | Target · T2 | Pass an `OrderId` to a parameter of type `CustomerId` | Type error despite identical storage |
| C12 | Target · X3 | Compare constant `255u8 + 1u8` and `255u8 +% 1u8` | First is a constant error, second is zero |
| C13 | Target · M2 | Sum an empty array with a valid additive implementation | One call to zero and no call to add |
| C14 | Target · H2 | Worker starts at zero. Valid job then timeout at equal time. Reverse input order on a fresh run. | Outgoing counts are [1, 1] then [0, 1] |
| C15 | Target · F3 | Run small_cap with case limits 255 and 256 | Incomplete at 255, exhaustive for all 256 at 256 |
| C16 | Target · F2 | Return 11 for input 11 in cap | Input 11 fails at the postcondition in contract mode, otherwise at the property assertion |
| C17 | Target · Q1, Q2 | Execute Quota for three sessions, then run the test and property independently | The trace matches Q2, one test passes and all 256 inputs satisfy the property |
| C18 | Target · E2, N3 | Replace the body of `available` with a call to a new zero-argument helper that reads `Desk.used` directly | Reject the free role-state reference in the helper even when called by Desk |

### Permissions and messages

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C19 | Preview · A3 | Deliver `00` to the server in Approval | Server rejects, root test passes |
| C20 | Target · E5 | Run Tickets for three sessions | Deliver 1 then 2. Third session rejects, counter stays 2. |
| C21 | Target · E5 | Omit `effects(state)` from increment | Reject the read or write of counter, identify missing permission |
| C22 | Target · E6 | Call increment from a pure role helper in a branch guarded by false | Reject the call statically |
| C23 | Target · E4 | Add `effects(send)` to a helper | Invalid permission, direct the author to an explicit send |
| C24 | Target · E7 | Call a time helper twice in a timeout handler at tick 7. Separately call an equivalent helper from a sequential step. | Both handler reads return 7. The step call is invalid. |
| C25 | Target · R6 | Decode Receipt from `01 02 01` and then from `01 02 01 00` | First yields 258 and true. Second rejects trailing input. |
| C26 | Target · E6 | Call increment twice on one path in one entry | Reject two writes to the same persistent field before execution |

### Mathematical domains

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C27 | Target · M4 | Run the field wrap test, then replace the literal 16 with 17 | First returns field value 2. Second rejects the literal. |
| C28 | Target · M5 | Add hours 11 and 3 modulo 12, then change one modulus to 24 | First produces 2. Second is a type error. |
| C29 | Target · M5 | Request division on two residues modulo 12 | No such operation |
| C30 | Target · M6 | Construct 6/−8 and 0/−5, then attempt 1/0 | Canonical −3/4, canonical 0/1, then a zero-denominator error |
| C31 | Target · M6 | Multiply the reciprocal fractions in M6 with i8 components | Success with 1/1 despite a wider temporary |
| C32 | Target · M7 | Supply the F implementation and invoke the generic sum on [16, 2, 4] | Field value 5, no inferred law about other types |
| C33 | Target · M8 | Apply the example matrix to [1, 0, 2], then use [1, 0] | First produces [7, 16]. Second fails shape checking. |
| C34 | Target · M8 | Multiply shapes 2 × 0 and 0 × 3 over u64 | Shape 2 × 3 with six zeros |
| C35 | Target · M9 | Evaluate [2, 3, 1] at 4, then ask for the degree of [0, 0, 0] | Value 30 and absent degree respectively |
| C36 | Target · M9 | Multiply capacities 3 and 4 into an expected capacity 5 | Type error, required capacity 6 |

### Coverage and diagnostics

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C37 | Target · F4 | Run bounded_square with budgets 16 and 256 | Incomplete, then exhaustive with 16 completed and 240 excluded |
| C38 | Target · F4 | Remove the filter from bounded_square | First failing input is 16 at multiplication |
| C39 | Target · F5 | Run additive_identity for F | 17 completed cases for this field |
| C40 | Target · H4 | Replay the four Worker events in order | Outputs 1, 1, 2, then rejection with count 2 |
| C41 | Target · T4 | Remove the Declined match arm | Non-exhaustive match naming the missing variant |
| C42 | Target · O3 | Pass a two-coordinate argument to the three-column example across a module boundary | Primary argument site, related matrix declaration, both dimensions |

### Draft 0.3 acceptance cases

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C43 | Target · T6 | Assign a `UInt<256>` to a `u256` and declare `UInt<257>` separately | Alias accepted, invalid width rejected |
| C44 | Target · T7 | Encode −1 as `Int<1024>`, then cast it to `UInt<1024>` | 128 bytes of ff, cast fails rather than wrapping |
| C45 | Target · T8 | Check `UInt<4352>` under default and researcher | Default reports 4,096-bit limit. Researcher accepts the width. |
| C46 | Target · T8 | Request an implicit arbitrary-precision integer on overflow | Overflow remains a trap. No heap promotion. |
| C47 | Target · H5 | Instantiate Pool with zero workers | Reject family size before allocating state |
| C48 | Target · H6 | Send a true job to each worker separately | Each first receipt is 1, regardless of the other instance |
| C49 | Target · H7 | Add a matching `from Worker[0]` handler alongside the wildcard | Report overlapping routes at both declarations |
| C50 | Target · H7 | Bind a peer to `Worker[2]` in Pool | Out-of-range endpoint at composition |
| C51 | Target · H8 | Replay one Desk timeout in each policy | One dispatch in replay, three in FIFO |
| C52 | Target · H9 | Repeat FIFO with limits two and three | Incomplete with Desk pending, then complete at the exact limit |
| C53 | Target · F7 | Sample four u8 values and four F values with independent all-zero seeds | [44, 52, 206, 29] and [12, 14, 3, 12] |
| C54 | Target · F7 | Sample one (bool, u8) with that seed before and after another property | Both return (false, 52) |
| C55 | Target · F8 | Sample four candidates with `where false` | Four excluded, no completed cases, incomplete |
| C56 | Target · F8 | Request an unknown sampler ID | Reject before consuming a draw |
| C57 | Preview · O4–O5 | Read the complete Approval check stream, then a copy missing its last line | First succeeds, second is invalid |
| C58 | Preview · O6 | Add an optional field, then separately replace a stage status with an unknown value | Accept the extra field, reject the unknown status |
| C59 | Target · O6 | Remove the seed from the example sample record | Invalid record |
| C60 | Preview · O7 | Read a valid legacy entry artifact using its existing command | Same outcome, no rewritten bytes |
| C61 | Preview · O8 | Change one byte of an inventoried payload | Reject before execution and preserve the active build |
| C62 | Preview · O9 | Supply an unknown bundle version containing a familiar inner manifest | Unsupported bundle, no fallback |
| C80 | Target · H10, H11 | In Reconstruct, forge `Holder[4]` with share 0 after genuine shares 14 from 0 and 11 from 2. Repeat with the H11 changes, genuine signatures and 64 zero signature bytes on the forgery. | First binds index 4 and opens 4. Second rejects the forgery at the signature check with slot 4 empty. |
| C81 | Target · H7, H12 | Send one timeout to `Node[1]` in Notice in both policies. Add `assert false;` after the send. Separately deliver from `Node[1]` to itself. | Outputs to 0, 2, 3 in order. One dispatch in replay, four in FIFO. No output after the failed assertion. The self delivery is unmatched. |
| C82 | Target · H5, H13 | Instantiate `Collector` for five holders with thresholds 0, 1, 5 and 6, then with N = 4 | 1 and 5 accepted. 0 and 6 fail `where`, 4 fails the peer family size, all before allocation or draws. |
| C83 | Target · H14 | Deliver 7 then 8 from member 1 to an empty three-slot array, with asserting and tolerating handlers | Asserting handler rejects the second. Tolerating handler commits it. Slots are None, 7, None in both. |
| C84 | Target · E6, E7, H15 | Run Sampler with the all-zero seed on true, true, false, then on false, true, true | Five slots consumed, `kept` 2, `last` 21. Then one slot consumed, `kept` 0, run stopped. |
| C85 | Target · H16 | Run CommitReveal in FIFO with limits 15 and 14, then supply the replay in which the adversary opens 9 and 5 | Accepting. Incomplete with nobody accepting. Complete with only `Party[1]` accepting. |
| C86 | Target · H17 | Add a step to Pool | Reject the Worker instance declaration and relate the step |
| C87 | Target · H18 | Compose CommitReveal under custom profiles with `max_entry_sends` 3 and 4. Run 70 and 71 parties in FIFO at the default event limit. | 3 is rejected with required capacity 4, and 4 is accepted. Complete in 9,730 dispatches, then incomplete at 10,000. |
| C88 | Target · H10, H14, H16 | Run Reconstruct in FIFO with timeouts to holders 0, 2 and 4. Separately replay shares from 0, 2, 2 and 4. | Six dispatches, `opened` 10, accepting. The duplicate stops the replay at dispatch 3 with two shares and `opened` None. |
| C89 | Target · H12, H14–H16 | Run CommitReveal in FIFO with the all-zero seed. Separately replay an opening before the last commitment, then one with value 10 against a commitment to 9. | Values 44, 147, 183 after 15 dispatches. Both replays stop at the opening, at dispatches 3 and 4, and never record the opened value. |

## Draft 0.3 decisions

| Area | Decision | Rules | Cases |
|---|---|---|---|
| Numeric precision | Fixed compile-time widths with profile limits and one execution budget | [T6–T8](#wide-integers) | C43–C46 |
| Role composition | Static families, named peers, replay by default and opt-in FIFO | [H5–H9](#role-families-and-composition) | C47–C52 |
| Sampling | Explicit uniform sampling with replacement, versioned replay and counted exclusions | [F6–F8](#reproducible-sampling) | C53–C56 |
| Interchange | JSONL v2 for unified commands, build manifest v1 for new bundles, legacy readers retained | [O4–O6](#unified-diagnostic-stream) and [O7–O9](#persistent-artifact-compatibility) | C57–C62 |

These decisions define the proposed language and formats. The [implementation plan](README.md) tracks delivery separately.
