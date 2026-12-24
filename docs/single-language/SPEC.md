# Milkybar unified language specification

**Revision 0.1, `milkybar-0.1` · Signed off on 24 December 2026 · Source files `.mb`**

This page says what a Milkybar program means. Come here when you need the exact rule: why a program is rejected, what survives a failed entry or what a verdict covers. To write your first program, start with the [tutorials](../tutorials/README.md). To look up a spelling, use the [grammar reference](12-grammar-reference.md).

Some valid constructs aren't available yet. [Known limitations](12a-known-limitations.md) lists them.

## Language revision

This is revision 0.1, identifier `milkybar-0.1`. It's a named point you can refer to, not a stability promise. Later 0.x revisions may change what a program means, or refuse one that worked. Each such change gets a new identifier. A tool must either read an older file with the meaning it had or refuse it. It must never silently read it differently.

`unified-0.3` is an older name for this same revision. New build manifests say `milkybar-0.1`, and so should new project files. The compiler accepts both names and never rewrites a file to change one. Compare identifiers for equality only: the lower number doesn't mean older. `milkybar --version` lists the names that the compiler accepts.

You can't choose a language revision for a command on a single source file. The compiler reads it with the rules it implements.

## Find your answer

| Your question | Read | Rules |
|---|---|---|
| Why doesn't this parse? | [Source](#source), [grammar](#grammar), [expressions](#expressions) | L, G, X1–X6 |
| Which definition does this name refer to? | [Names](#names) | N |
| Why is this value the wrong type? | [Types](#types), [wide integers](#wide-integers) | T |
| What do `len`, `select` or a `bytes` slice do? | [Built-in functions](#built-in-functions), [byte buffers](#byte-buffers) | X7–X12 |
| Can this function change state or draw? | [Effects](#effects) | E1–E8 |
| Why is a secret rejected here? | [Secrecy labels](#secrecy-labels) | E9–E12 |
| Why does this send need `reveal`? | [Sequential labels](#labels-in-sequential-protocols), [codes](#codes-for-the-label-checks) | E3, K |
| What does a role receive, and in which bytes? | [Protocols](#protocols), [messages](#message-and-storage-lifetimes) | R |
| What happens to state when an entry fails? | [Execution](#execution) | V |
| What does this verdict mean? | [Threats and goals](#threats-and-goals), [verdicts](#verdicts) | J |
| How do handlers and role families behave? | [Events](#events) | H |
| How do I check every input? | [Properties](#properties) | F |
| How do I write generic or algebraic code? | [Algebra](#algebra) | M |
| What bytes do hashes and primitives use? | [Primitives](#primitives) | Y |
| What did a command report, and what is in a build? | [Outcomes](#outcomes), [project files](#project-files) | O1–O12 |
| May this command or format change? | [Changes to commands and formats](#changes-to-commands-and-formats) | O13–O15 |

If you change the compiler, each rule has test cases under [conformance](#conformance), and [draft 0.3 decisions](#draft-03-decisions) maps the larger design choices to them.

## From source to result

Each `.mb` file is a module. You name one file, the root, and the compiler loads what it imports. Importing runs nothing: only the root's tests, properties and protocol can run ([N1, N2](#names)).

```mermaid
flowchart TD
    accTitle: What each command does with a root module
    accDescr: check parses and checks the root and its imports. scan builds on the check and gives a verdict per goal. test, run and build also lower and verify the program before they execute or publish it. Either part can stop as failed, or as unsupported or limited.
    source(["Root and its imports"]) --> check["<b>check</b><br/>parse, resolve, type,<br/>effects, secrecy"]
    check --> scan["<b>scan</b><br/>a verdict per goal"]
    check --> more["<b>test, run, build</b><br/>lower, verify, then<br/>execute or publish"]
    check -.-> failed["Stops: failed"]
    check -.-> limit["Stops: unsupported<br/>or limited"]
    more -.-> failed
    more -.-> limit
    classDef action fill:#ddf4ff,stroke:#0969da,color:#0a3069
    classDef supported fill:#d2f4ea,stroke:#0f766e,color:#134e4a
    classDef amber fill:#fff1c2,stroke:#9a6700,color:#4d2d00
    classDef red fill:#ffebe9,stroke:#cf222e,color:#67060c
    class check,scan,more action
    class source supported
    class limit amber
    class failed red
```

`check --all` also goes on to `lower` and `verify`. The `verify` stage checks compiled artifacts. It isn't a `verify` block. A secrecy error stops `check`, `test`, `run` and `build`, but `scan` still analyses a protocol with steps so it can show you the attack (E3). `test --interpreter` skips `lower` and `verify` ([O5](#unified-diagnostic-stream)).

### Run it

The [Approval](#approval) program below is tracked as [examples/unified/approval.mb](../../examples/unified/approval.mb). From the root of a checkout, with `milkybar` on your path:

```console
$ milkybar run examples/unified/approval.mb
protocol Approval
  [submit] Client -> Server send enabled: 01
  verify Server: PASS
$ milkybar test examples/unified/approval.mb
ok: enabled requests pass (gas …)
summary: 1 test(s) passed, 0 failed
```

`run` played one session and `test` ran one example. Neither is a verdict ([O2](#outcomes)). To check a goal, declare it and use `scan`.

### When it fails

Make one of these changes to see where an error lands.

| Change to Approval | Command | Report | What to do |
|---|---|---|---|
| Delete `Client -> Server: enabled;` | `check` | `resolve` fails with L0203, unknown `enabled` | Send the value. A role knows only what it binds or receives (N3). |
| Make `accepted` return `false` | `test`, `run` | V0002, the assertion is false | Follow the site. The test and `verify Server` call the same function (A3, V1). |
| In the [two-file version](#approval), remove `pub` | `check` | `resolve` fails with L0445, `accepted` is private | Export the function (N2). |

The tutorials show the complete output for a [missing send](../tutorials/01-first-program.md#send-what-a-role-needs), a [broken rule](../tutorials/01-first-program.md#break-the-rule) and a [private function](../tutorials/02-modules.md#keep-a-function-private).

### When it hits a limit

A program can be valid and still need more than a profile allows. This one uses a 4,352-bit integer.

```milkybar
fn f(x: UInt<4352>) -> UInt<4352> { return x * x; }
test "t" { assert f(3) == 9; }
```

Under the default profile, `check` reports L0214, `` `UInt<4352>` needs 4352 bits, over the limit of 4096 bits ``, and the stage is `limited`, not `failed`. Use a narrower type, or select a larger profile with `--profile researcher --gas 1000000000` ([T8](#wide-integers)).

| Stage status | Meaning | Your next step |
|---|---|---|
| `failed` | The program breaks a rule, or an assertion or trap ran | Fix it at the reported site |
| `unsupported` | Valid, but not available here | Look it up in [known limitations](12a-known-limitations.md) |
| `limited` | Over a bound of the profile or compiler | Reduce the program or raise the limit |
| `incomplete` | A property didn't run every input, or a handler run reached its event limit | Raise `--max-cases` or `--event-limit`, or [sample](#reproducible-sampling) |
| `skipped` | An earlier stage stopped | Fix that stage first |

## Status

**S1.** A rule identifier such as **N3** isn't reused for another rule within the draft and 0.x series. A requirement applies to conforming implementations of its scope. Examples illustrate rules. If a planning document and this draft disagree about language behaviour, follow the numbered rule and flag the discrepancy.

| Scope | Contract |
|---|---|
| **Preview** | Minimum interoperable subset for P10. The grammar and Approval cases below define the required surface. |
| **Target** | Additional semantics of the future language. A preview may report these features as unsupported. |
| **Excluded** | Outside this language version. Do not silently substitute an approximation or a backend-specific extension. |

The compiler implements Target as well as Preview, apart from the [known limitations](12a-known-limitations.md). The labels stay because rules and conformance cases use them.

**S2.** Unmarked rules apply to Preview and Target wherever the construct exists. Feature availability is separate from program validity. An implementation must distinguish invalid source, unsupported features, profile limits and an incomplete check. It must never silently discard an item, property, role, effect or goal.

**S3.** For a language change, cite the rule and case IDs in the change description. Add a regression test at the first stage that can observe the behaviour. Changes to meaning must update the rule, the example and the expected observation together. Keep implementation status in the [release checklist](10-release.md).

**S4.** Once a revision is signed off, edit its text only where no observation changes. This table says which changes need a new [language revision](#language-revision).

| Change | New revision? |
|---|---|
| A rule change that refuses a valid program or changes what it means: values, bytes, draws, failure sites, secrecy diagnostics or what a verdict claims | Yes |
| A new built-in or reserved word, which can take a name your program uses ([X8](#built-in-functions)) | Yes |
| A new construct that leaves every valid program unchanged | Yes, and compilers can keep accepting the previous revision |
| A compiler fix that brings behaviour back to the rule, including removing a wrong `HOLDS` | No. Name it in the [changelog](../../CHANGELOG.md). |
| Lifting a known limitation, or deciding a goal that was `UNKNOWN` | No |
| Gas schedule, ISA, artifact or stream format | No. Each has its own identifier. |

### How to use a rule

For an `increment` helper, resolve the field under N5, check its type under T1–T4, verify permission under E4–E7, then check commit and rollback under V1. A type-correct helper can still fail the effect check. A permitted call can still roll back. Preserve these as separate observations.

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

**L1.** Source is UTF-8. An identifier matches `[A-Za-z_][A-Za-z0-9_]*` and is case-sensitive. ASCII whitespace and `//` through the next line break (L2) or end of file separate tokens. Inside quoted strings they are data. Use longest matching punctuation, including `->`, `::`, `==` and `!=`. Contextual words such as `role` introduce declarations only in the corresponding grammar position. Preview reserves `import`, `as`, `pub`, `fn`, `bool`, `return`, `test`, `let`, `assert`, `true` and `false`. Other words are contextual.

**L2.** A source site is a logical file and a half-open range of zero-based UTF-8 byte offsets within it. Boundaries must be valid character boundaries. New mixed-file diagnostics use one-based lines and Unicode scalar columns. A line break is a line feed or CRLF, which is one line break. A unified file with a carriage return that no line feed follows is rejected, wherever it is, comments and quoted literals included. The diagnostic covers that byte. It is the only one for the file, and names the first if there are several. A tab is one scalar. Imported errors name the imported file. A diagnostic involving a call and its definition retains both sites.

**L3.** Preview strings are double-quoted, single-line UTF-8 with `\"` and `\\` escapes. They name tests and import paths. **Target** byte literals use `b"..."` with printable ASCII and the additional escapes `\n`, `\t` and `\xNN` for two hexadecimal digits. A numeric suffix fixes an integer literal's type. In new mixed code, require an explicit numeric suffix for hexadecimal integers and a byte literal for bytes. No suffix names a type above 256 bits, so write a constant of such a type in decimal.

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

The [grammar reference](12-grammar-reference.md) lists all the syntax the compiler accepts today.

**G2.** `assert(x);` and `assert x;` are the same statement. The first uses a parenthesized expression. The arrow following a function's closing parameter list introduces a return type. An arrow between role names introduces a send. A syntax error does not authorize a retry under a different language.

**G3. Target.** Modules additionally admit the existing implementation declarations `const`, `table`, `field` and `struct`, plus types, traits, implementations and properties defined below. Functions and role computations share expressions, typed bindings, local mutation, assertions, `if` and bounded `for`. Ordinary functions use explicit `return` for values. Existing protocol declarations, verification forms, threat declarations and goals remain scoped to protocols. A function cannot contain a role, step or protocol declaration.

### Target declaration order

**G4. Target.** In a function header the order is name, optional generic parameters, parameters, optional result, optional effect list, optional `where` clause of constant predicates under M12, then preconditions and postconditions. Omission of the result means `()`. An effect list is a nonempty comma-separated list of distinct names from E4. Contracts each consume one boolean expression. A following clause or the opening body brace ends the expression.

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
| `Bytes<N>`, `bytes` | Fixed protocol bytes and a variable buffer respectively. A bare `Bytes` is not a type, so write its width. The retired syntax read it as `Bytes<32>`. Check lengths before conversion. Arrays and buffers never convert implicitly. |
| `struct`, `enum` | Named products and tagged alternatives. Construct every required field exactly once. A match must cover every variant and all arms must agree on result type. |
| `Option<T>`, `Result<T, E>` | Library variants with explicit presence and success cases, declared in the order `None`, `Some(T)` and `Ok(T)`, `Err(E)`. Their indices in R6 are therefore 0 and 1. A returned error value does not automatically reject the caller. |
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

| Operation | Result |
|---|---|
| `Order { id: OrderId(7u64), quantity: 2u8 }` | A complete order |
| `Decision::Accepted(OrderId(7u64))` | An accepted decision carrying the same nominal type |
| `Decision::Accepted(7u64)` | Type error at the payload |
| `Order { id: OrderId(7u64) }` | Missing `quantity` |
| A match with the declined arm deleted | Non-exhaustive match, identify `Declined` |

**T5. Target.** A bounded collection `Vec<T, N>` has runtime length from 0 through N and a compile-time maximum N. `Vec::empty()` takes its type from context. `push(xs, value)` returns `Result<Vec<T, N>, CapacityError>`. At capacity it returns an error and leaves the input unchanged. `get(xs, i)` returns `Option<T>`. Direct indexing outside the current length traps. Never expose unused capacity as elements.

- `CapacityError` is the library type `enum CapacityError { Full }`.
- The index of `get` is a `u64`. `xs[i]` takes any unsigned integer, as an array does. `xs[i] = v;` replaces an element of a mutable binding under the same check and never changes the length. A constant index of N or more is a source error.
- `==` compares the lengths and the elements. Two equal collections are equal whatever they held before.
- A collection has one label for the whole, which covers its length (E10). Direct indexing, `push` and `get` all check the length, so a secret collection reaches a sink in each of them. The public lengths of E9 are those of arrays and buffers. `len` takes no `Vec`.
- `Vec`, `CapacityError`, `push` and `get` need no import. Like `Option`, they are not reserved. A declaration of a module hides them there.

### Wide integers

**T6. Target.** The VM word stays 256 bits. The language accepts `UInt<B>` and `Int<B>` for a compile-time bit count B. Use 8, 16, 32, 64 or 128, or any multiple of 256 starting at 256. At native widths these are aliases of `uN` and `iN`. Above 256 use the generic spelling exclusively. `UInt<512>` is valid and `u512` is an unknown type unless explicitly defined as a user alias. The sign and width are part of type identity. Unsuffixed decimal literals take the expected width under X3. B is a constant expression under the same rules as an array length. It is public, and naming a runtime value in it is an error. `UInt` and `Int` are reserved names under X8, like `Checked`, and neither is a type without a width.

```milkybar
type Total = UInt<512>;

fn accumulate(total: Total, delta: u64) -> Total {
    return total + (delta as Total);
}
```

**T7. Target.** Use the same checked arithmetic, explicit wrapping and failure rules as for native widths. What X3 and X7 say about `uN` and `iN` holds for `UInt<B>` and `Int<B>`. `UInt<B>` ranges from zero through 2ᴮ − 1. `Int<B>` ranges from −2ᴮ⁻¹ through 2ᴮ⁻¹ − 1. A cast preserves the mathematical value if representable and otherwise fails under X3. In particular, casting a negative value to an unsigned type cannot reinterpret its bits. Wire size is exactly B/8 bytes under R6. A value passed to the VM occupies B/256 words for B above 256. Word layout never changes the wire format. A wider integer declaration does not extend the allowed modulus of a named field.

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

For a signed type `iN` the following also holds.

- A `-` directly before an integer literal belongs to the literal. `-128i8` is in range and `128i8` is not.
- Any other unary `-` is checked and overflows for the minimum.
- `+%`, `-%` and `*%` give the two's-complement value of width N.
- The remainder of the minimum and −1 is zero. Only the division overflows.
- Comparison orders the mathematical values.
- There are no shifts, no `&`, `|` and `^`, and no `~`. A shift amount, an index and an array length stay unsigned.
- A `for` loop may have signed bounds.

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
| `-7i8 / 2` and `-7i8 % 2` | −3 and −1 |
| `-128i8 -% 1` | 127 |
| `-x` with runtime `x = -128i8` | Overflow trap |
| `x as u8` with runtime `x = -1i8` | Overflow trap |
| `-1i8 >> 1u8` | Static type error |

**X6. Target.** Test loops at both bounds. For `for i in 2..5` the body observes 2, 3 and 4. Changing either original bound inside the body cannot change those iterations. Changing `i` is invalid. An empty range never executes an assertion inside the loop.

### Built-in functions

**X7. Target.** The functions below belong to the language and are available in every module without an import. They are pure. All arguments are evaluated once, in source order. None of them draws, reads state or communicates.

| Call | Result | Trap |
|---|---|---|
| `select(c, a, b)` with `c: bool` and both a and b of one unsigned integer type, `bool` or a named field | a if c holds, otherwise b | None of its own. Both a and b are evaluated, so a trap in either one always happens. |
| `checked_add(a, b)`, `checked_sub`, `checked_mul` on one type `uN` | `Checked<uN>`. `ok` says whether the exact result fits and `v` is the result modulo 2ᴺ. | None |
| `saturating_add(a, b)`, `saturating_sub`, `saturating_mul` on one type `uN` | `uN`. The exact result, or the nearest bound 0 or 2ᴺ − 1 if it does not fit. | None |
| `len(x)` for `bytes` or `[T; N]` | The number of elements as a `u64`. The argument is evaluated. | None of its own |
| `target_isa()` | The instruction set of the selected target as a `u16`, which is 2 for `vm-isa-2` | None |
| `declassify(e, "reason")` | e, under E11 | None of its own |

`Checked<T>` is a built-in structure with the fields `ok: bool` and `v: T`. Its name can be written as a type. A program cannot construct one with a literal.

An unsuffixed literal takes the type of the other value operand. If both are unsuffixed, `select` and `saturating_*` use the expected type. `checked_*` then uses `u64`.

Signed integers, structures, arrays and `bytes` are type errors except where the table names them. A constant initializer may call `len` and no other function here. A call to a built-in is not a statement of its own.

Every function in the table is constant-time, as E10 means it, and is no sink of E10. The result is secret if any argument is. This includes `ok`, so branching on it needs a release. The exceptions are `declassify` under E11, `len` and `target_isa()`, whose results are public. The interpreter returns the same `target_isa()` as the target it is compared with, as V3 requires.

```milkybar
test "built-in results" {
    let sum = checked_add(255u8, 1);
    assert(!sum.ok && sum.v == 0);
    assert(checked_sub(0u16, 1).v == 65535);
    assert(saturating_add(250u8, 10) == 255);
    assert(saturating_sub(3u8, 10) == 0);
    assert(select(false, 7u8, 9) == 9);
    assert(len([1u8, 2, 3]) == 3);
}
```

**X8. Target.** A built-in is never shadowed and never ignored. The names in X7 and the free functions in X9 are items of every module. Under N2 reject a function, constant, table, type, trait or import alias with such a name. This includes the type names `Checked`, `UInt` and `Int`. Under N5 reject a role helper with such a name. The same holds in an imported module, exported or not. Report L0202 at the declaration, even if nothing calls it.

An unqualified call to such a name therefore always means the built-in. `alias::len(b)` never resolves.

Local variables, parameters, structure fields and associated functions may use the names. A call never refers to a local variable, so `select(true, 1u64, select)` calls the built-in with a local as its last argument. The associated functions in X9 are found through their field type and reserve nothing. A module may declare its own `reduce`.

Adding a built-in reserves a name that programs may already use. It needs a new rule, never a silent change.

**X9. Target.** A named field F with modulus m has these built-ins. Let K be the encoded `SIZE` of M25.

| Call | Result | Trap |
|---|---|---|
| `inv(x)` | The inverse of x | x = 0, as a division by zero |
| `try_inv(x)` | `Checked<F>`, with `ok` false and `v` 0 for x = 0 | None |
| `sqrt(x)` | `Checked<F>`. The root whose canonical value is even, or `ok` false and `v` 0 if x is not a square. | None |
| `pow(x, e)` with `e: u256` | x to the power e, and 1 for e = 0 | None |
| `to_u256(x)` | The canonical value as a `u256` | None |
| `to_le_bytes(x)`, `to_be_bytes(x)` | The canonical value as `[u8; K]` in the named byte order | None |
| `F::from_u256(n)` | `Checked<F>`, with `ok` false and `v` 0 unless n < m | None |
| `F::from_le_bytes(b)`, `F::from_be_bytes(b)` with `b: [u8; K]` | The same for the integer in b | None |
| `F::reduce(n)` with `n: u256` | n modulo m | None |
| `F::reduce_wide(lo, hi)` on two `u256` values | hi · 2²⁵⁶ + lo modulo m | None |
| `F::reduce_le_bytes(b)`, `F::reduce_be_bytes(b)` with `b: [u8; 2 * K]` | The integer in b modulo m | None |

The operand of a free function must be a field value. For an imported field write `alias::F::reduce(n)`. Reject another member name. M22 extends the widths of the exponent and of `reduce`. The other functions that name `u256` need a modulus of at most 256 bits. A constant initializer cannot call any of these functions.

All of them are constant-time, as E10 means it, and are no sinks, except that the operand of `inv` must be public. For a secret use `try_inv`. Each result is secret if an argument is. Releasing the `ok` of a `try_inv` says that the value was not zero, so the reason should state why that is harmless.

### Byte buffers

**X10. Target.** Three types hold bytes. They never convert implicitly. Comparing or joining two different ones is a type error, even with the same content.

| | `bytes` | `[u8; N]` | `Bytes<N>` |
|---|---|---|---|
| Purpose | Data of any length inside a computation | A fixed array under T2 | A protocol value of fixed width |
| Length | Known at run time, may be 0 | Part of the type, may be 0 | Part of the type, 1 through 65,536 |
| Message, draw or persistent field | No | Yes | Yes |
| Join | `a + b` | No | `a ++ b` under X3 |
| Slice | Run-time bounds, a `bytes` | No | Constant bounds and not empty, a `Bytes<hi - lo>` |
| Index and `len` | Yes | Yes | No |
| `==` | Stops at the first difference, a sink of E10 | Constant time | Equal widths only, constant time |

"Constant time" here is meant as in [E10](#secrecy-labels).

L4 gives the type of a byte literal. The other operand of `==` or `+` and a `bytes` parameter count as an expected type. Every operand of `+` that is a literal is a `bytes`. A `let` without a type gives `Bytes<N>`, so write `let pad: bytes = b"\x80";` for a buffer. `b""` needs the expected type.

A structure or an array may contain `bytes`. A target that cannot represent this must report it as unsupported at the type, never change the meaning. A `bytes` in a message or a persistent field is an unbounded layout under R6 and is rejected.

**X11. Target.** These are the operations on a `bytes` value b of length n.

| Expression | Result | Trap |
|---|---|---|
| `len(b)` | n as a `u64` | None |
| `b[i]` | The `u8` at zero-based index i | Index out of bounds if i ≥ n |
| `b[lo..hi]` | A new buffer with the bytes from lo up to but not including hi | Slice out of bounds unless lo ≤ hi ≤ n |
| `a + b` | A new buffer of length `len(a) + n` | None of its own |
| `a == b`, `a != b` | Whether length and content agree | None |
| `b[i] = v;` for a `let mut` b and `v: u8` | Replaces one byte, the length stays n | Index out of bounds if i ≥ n |

An index and each slice bound may have any unsigned type of its own. A value above 64 bits is out of bounds and is never truncated. Both bounds of a slice are written. `b[n..n]` is empty and valid. The length is not part of the type, so even a constant bound that is too large traps when it executes.

An assignment evaluates v, then i, then checks the index. A slice evaluates b, lo and hi, then checks the bounds. Buffers have no order, no `as`, no arithmetic other than joining, and no assignment to a slice or past the end. Extend a buffer by joining. A buffer that outgrows the memory of the profile ends with resource exhaustion under V2, never with a shortened value.

A constant may be a `bytes` literal, join, slice or `len`. A constant cannot index a buffer.

**X12. Target.** Buffers are values under T1. Binding, passing, returning, slicing and joining copy the content. A slice never aliases its source, so a later assignment to either one does not change the other. An implementation may share storage only if no program can observe it.

Convert explicitly and check the length first. Between `bytes` and `[u8; N]`, copy the bytes in a loop, as `fixed` does below. Between `Bytes<N>` and `[u8; N]`, use the `Codec` functions of M25. No conversion pads or truncates.

```milkybar
fn frame(tag: u8, body: bytes) -> bytes {
    let head: bytes = b"\x00";
    let mut out = head + body;
    out[0] = tag;
    return out;
}

fn fixed(b: bytes) -> [u8; 4] {
    assert(len(b) == 4u64);
    let mut out = [0u8; 4];
    for i in 0u64..4u64 {
        out[i] = b[i];
    }
    return out;
}

test "frames" {
    let body: bytes = b"AB";
    let framed = frame(7u8, body);
    assert(framed == b"\x07AB");
    assert(framed[1..3] == body);
    assert(len(framed) == 3);
    assert(fixed(b"wxyz") == [119u8, 120, 121, 122]);
}
```

| Change | Observation |
|---|---|
| `fixed(b"xyz")` | The assertion fails |
| `framed[1..4]` | Slice out of bounds |
| `framed[2..1]` | Slice out of bounds |
| `framed[3]` | Index out of bounds |
| Return b from `fixed` | Type error, expected `[u8; 4]` and found `bytes` |

The label of a buffer covers its content under E10. Its length is public, so a program must not choose a length from a secret. The sinks for branches and slice bounds enforce this.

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

**E3. Target.** `pub` exports a name. `public` and `secret` classify data. Exporting a function leaves all input and output labels intact. Preserve secret dependencies through calls, returns, structures, storage and assignments. Apply the existing [secret-flow checks](../../crates/milkybar-lang/src/secrecy.rs) before executable publication. A public sink requires public data or an explicit permitted release with its source site. A role's permission to send cannot authorize an implicit release. In an event protocol every draw is secret under H15 and every release is an explicit `declassify` with a reason. In a sequential protocol the labels and checks below decide which sends need a release.

### Labels in sequential protocols

This section is part of E3 and applies to protocols with steps. A nonce is a random value that hides one other value. Every binding has a label.

| Binding | Label |
|---|---|
| `secret x = e;` | Secret, whatever e is |
| `nonce k = random(T);` | Nonce. Any other initializer is an error. If T is the nonce type of a declared AEAD, the binding is public. |
| `public X = e;` | Public. Reject an e that is not public. |
| `let v = e;` | The label of e |
| `let c = random(T);` or `public c = random(T);` | Public |
| `psk` | Secret in every role that shares it |
| Received value | Public |
| `knows` import | Public. Only a `public` binding that is not persistent can be imported. |
| Persistent field | Its declared label, also after `set`. Reject a value that is not public for a `state public` field. Nonces in a stored value are not tracked further. |

An expression is public if every operand is public. Otherwise it is secret. This includes comparisons, slices and hashes. There are two exceptions.

| Expression | Label |
|---|---|
| `k * G`, where G is a declared generator or `T::generator()` for a group type T | Public for every scalar k. A product with any other group element is no exception. |
| Operation of a declared primitive | `pk`, `encaps` and `verify` are public. `mac` and `enc` are public if their key is not. `sign` is public if every signed item is. All others follow the general rule. |

Check a call as if the body of the function stood in its place. If the body is more than one expression, the result is public only if every argument is.

**Sends.** The value of `A -> B: v;` decides whether it needs a release.

| Value v | Release |
|---|---|
| Public | Not needed |
| **Masked.** A sum or difference of scalars or elements of one named field. Exactly one nonce is a whole term with factor 1 or −1. It occurs in no other term, and some term contains a secret. | Not needed. The nonce is used. |
| **Committed.** The result of `hash` or `hash_scalar`. At least one argument is the name of a `nonce` binding and at least one contains a secret. | Not needed. Every nonce passed by name is used. |
| Anything else that is not public | Required |

The release is `reveal A -> B: v;`, a send that is otherwise subject to R5. It is the only release in a sequential protocol. A `declassify` inside a called function does not replace it. A `let` copy of a masked or committed value stays masked or committed. A `secret` copy does not. An aggregate with a component that is not public always needs a release.

Reject the following in every sequential protocol.

- A value that needs a release is sent without `reveal`.
- One nonce masks two bindings, blinds two commitments or does both. Sending one binding to several roles is a single use.
- A nonce hides a value after it was revealed.
- A nonce declared at role level masks a value while the threat model gives that role more than one session.
- `reveal` names a nonce that masked a value, or another value that contains a nonce which is unused or masked a value.
- `reveal` opens a commitment that also contains another nonce which is unused or masked a value.
- A value that needs a release is sent twice to the same role, once with and once without `reveal`.
- `random` occurs anywhere but as the complete initializer of a binding.

Warn about the following.

- A secret scalar multiplies a generator outside an assertion, and it is not a draw, or the negation or inverse of one.
- A hash of a secret is sent without a nonce, even with `reveal`.
- The nonce of a commitment is revealed, but a secret in that commitment never is.
- One AEAD nonce encrypts twice in a role block or among the bindings of a role declaration.
- `reveal` names a value that needs no release.

Whether an assertion passes is public, even if it reads a secret. The secret-flow checks of E3 still apply to every other computation, such as a branch or an index that depends on a secret. For them a nonce is a secret. The errors above stop `check`, `build` and `run`. `scan` still analyses the protocol so that it can show the attack. Passing these checks is no secrecy verdict under O2.

The changes below apply to the Schnorr program in [M26](#three-complete-programs).

| Change | Observation |
|---|---|
| None | Accepted. `X` and `R` are products with the generator, `c` is a `let` draw and `k` masks `s`. |
| Also send `x` in `respond` | Rejected. `x` needs a release. |
| Replace `k` by `2 * k` in the response | Rejected. The factor is not 1, so `s` needs a release. With `reveal` it is still rejected, because `k` is unused. |
| Send a second response `k + d * x` for a second challenge `d` | Rejected. `k` masks two bindings. |
| Add `reveal Prover -> Verifier: k;` after `s` | Rejected. `k` masked `s`. |

**Why the two forms differ.** The steps of a sequential protocol run once per session in a fixed order. Every use of a nonce is therefore visible in the source, and the checker can count them. A handler can run any number of times and in any order. The source does not bound the uses of a value it draws or stores, so an event protocol must state each release and its reason.

### Codes for the label checks

**K1. Target.** Report the checks above in the `secrecy` stage with the codes below. E3 defines the terms. In them, a value contains a secret if it depends on a `secret` binding or a `psk` other than through a product with a generator or a primitive that E3 makes public. A nonce alone is not a secret, so `k + 2 * j` with two nonces is not masked. A nonce passed by name is the binding itself. A `let` copy of it, or `k + 0`, is not.

| Code | Reported when | Site |
|---|---|---|
| M0501, error | A value that needs a release is sent without `reveal` | Sent name |
| | The initializer of a `public` binding is not public | Initializer |
| M0502, error | A masked or committed value is sent, with or without `reveal`, and a nonce that hides it was revealed, masked another binding or blinds another commitment that was sent. In a commitment these are the nonces passed by name. | Sent name |
| | The first masked value of a nonce is sent, the nonce is declared at role level, and the threat model gives that role more than one session | Sent name |
| | A `set` stores a value that depends on a nonce and is not the result of `hash` or `hash_scalar`, or a `let` copy of one. The field would keep the nonce for later sessions. | Stored value, or the whole `set` inside another statement |
| M0502, warning | One name is the nonce argument of two `enc` calls in one role block, or in one role declaration. Report it once for that name and block. | That argument in the second call |
| M0503, error | `reveal` names a nonce that masked a value | Sent name |
| | `reveal` names another value that needs a release and contains a nonce that is unused or masked a value | Sent name |
| | `reveal` opens a commitment that was sent and that contains another nonce which is unused or masked a value. It opens one by naming its nonce or a value that contains its nonce. | Sent name |
| M0504, error | The initializer of a `nonce` is not exactly one draw | Whole `nonce` binding |
| | `random` is part of a larger initializer | Whole initializer |
| | `random` occurs in an assertion | Asserted expression |
| | `random` occurs in the value of `set` or in an argument of a call to a declared function | The draw |
| M0505, error | `reveal` names a nonce that the checker cannot trace to its draw. No known program causes this. Keep the check, so that such a value is refused. | Sent name |
| M0506, warning | A secret scalar multiplies a generator, and it is not a draw, or a copy, negation or inverse of one. Any other expression that contains a nonce counts too, such as `(k + 1) * G`. The product need not be sent. | The product, inside a called function if it is there |
| M0507, warning | A value is sent that needs a release and contains a hash with a secret among its arguments, unless that hash is itself committed. The result of a primitive operation does not contain the hashes it was computed from. Report it with and without `reveal`, so it can accompany M0501. | Sent name |
| M0508, warning | `reveal` opens a commitment that was sent, and a secret of that commitment is never the subject of a `reveal` | Name that opens it |
| M0509, warning | `reveal` names a public, masked or committed value | Sent name |

**What suppresses a warning.** M0506 is not reported inside an assertion, a verification block or a function called from an assertion. For M0508 a secret of a commitment is a binding named in its arguments that contains a secret, unless it only occurs in a product with a generator. A `let` copy and its source are the same secret. A derived binding such as `let y = x + 1` is a secret of its own, so revealing `x` does not count for `y`. The `reveal` may come before or after and may go to any role. Nothing else suppresses a code. In particular, a warning does not depend on whether the program has goals.

**Order and repetition.** Follow the steps in source order and judge each sent name once per send. Report at most one error for it, the first that applies. For M0503 that is the first failing nonce in declaration order. A send with an error uses and reveals no nonce. It still binds the name in the receiver, and uses of that binding cause no further errors. A `reveal` with M0509 uses the nonce like the same send without `reveal`. Report the same message at the same site once, for example when a function with an M0506 is called twice.

If an earlier stage fails, O5 skips `secrecy`. A program with a type error therefore shows only that error.

These programs differ only in one line of Alice's role block or in the sends. Alice declares `secret x` and `nonce k`, both drawn as `Scalar`. Bob receives.

| Role block and sends | Result |
|---|---|
| `let s = k + x;` then `Alice -> Bob: s;` | No diagnostic |
| The same with `reveal Alice -> Bob: s;` | M0509 at `s` |
| `let s = k + x; let t = s;` then both sent | M0502 at `t` |
| `let h = hash("t", x, k);` sent, then `reveal` of `k` only | M0508 at `k` |
| `let h = hash("t", x, k + 0);` sent | M0501 and M0507 at `h` |
| `let h = hash("t", x, k);`, then `reveal` of `k`, then `h` sent | M0502 at `h` |
| `let p = x * k;` then `reveal Alice -> Bob: p;` | M0503 at `p` |

### Values outside the engine input

**K2. Target.** The [engine input](01c-legacy-retirement.md#scan) that these checks run on today has scalars, points, fixed bytes, counters, declared primitive values, comparisons and boolean literals. The unified language adds integers, arrays, structures, enums, buffers, the operators `!`, `&&` and `||`, `let mut`, `if`, `match`, loops, and functions whose bodies use any of these. Such a computation is never left out of the check and never assumed to be public. Its result depends on every operand, argument, index and bound. It also depends on the condition of each enclosing `if`, `match` or loop, on both branches of a conditional, and on every value assigned to a mutable variable it reads.

- If everything it depends on is public, the result is public. A value drawn by `let` or `public` is public here too, whatever its type.
- Otherwise it needs a release. It contains every secret and every nonce it depends on. M0501, M0503, M0506, M0507 and M0508 apply to it accordingly.
- It is never masked or committed, even if it is computed from such a value. Integers have no masked form, since their addition can trap. Elements of a named field follow E3.
- The label belongs to the whole value. An element or a field read from an aggregate that is not public is not public.

A `nonce` declared inside a branch or a loop is unsupported, because its uses cannot be counted from the source. If a checker cannot determine what a value depends on, report the construct as unsupported at its site and do not pass the `secrecy` stage. While a construct has no engine input, `scan` reports every goal of the protocol as `UNSUPPORTED` and names the construct.

```milkybar
protocol Screen {
    group G = Ristretto255;

    role Client {
        secret x = random(Scalar);
        nonce k = random(Scalar);
        public limit = random(Scalar);
    }
    role Server {}

    step report {
        Client { let other = !(x == limit); }
        reveal Client -> Server: other;
    }

    verify Server { assert other; }
}
```

| Change | Observation |
|---|---|
| None | Accepted. `other` depends on `x`, and `reveal` releases it. |
| Remove `reveal` | M0501 at `other` |
| Compare `k` instead of `x` | M0503 at `other`, since `k` is unused |
| Compare `limit` with itself | M0509 at `other`, since it is public |
| Add `let flags = [true, other];` and send `flags` without `reveal` | M0501 at `flags` |
| Add `let first = flags[0];` as well and send `first` without `reveal` | M0501 at `first`, although this element is a constant |
| Add `goal secrecy Client.x;` and scan | `UNSUPPORTED`, naming `!` |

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

**E6. Target.** Compute required permissions for the entire call graph, including both branches of a conditional. Check each body against its own declared permissions and each call against the callee's declared requirements. Infer the read set, write set and possible failures separately. Reject shadowing of a persistent field inside a role helper. Allow at most one update to the same field on a control-flow path through an entry, including through helper calls. Reject a potentially repeated update in a loop unless at most one iteration is established.

| Context | May access | Must reject |
|---|---|---|
| Pure wrapper | Arguments, constants and other pure functions | Calling `increment()`, even in an untaken branch |
| Desk step | Its own persistent fields, explicit draws, ordinary and state helpers | Calling a time helper outside event dispatch |
| Receive or timeout handler | Its own fields, explicit draws under H15, current logical time, ordinary functions and declared helpers | Waiting for another receive or drawing inside a helper |
| Verification | Final values and pure computations | Writes, draws, communication and time-dependent helpers |
| Test, contract or property | Explicit test values and pure computations | Capturing live protocol state |

**E7. Target.** A handler's `now()` returns the supplied logical time as a `u64`. Reading it twice during one dispatch yields the same value. A helper reading both a field and the timestamp declares `effects(state, time)`.

Each draw that is consumed takes exactly one value from the stream. When an entry takes it depends on the kind of entry.

| Entry | Takes a draw | A draw written after a failed assertion in the entry |
|---|---|---|
| Entry of a protocol with steps that doesn't draw on demand | All its draws when it starts | Consumed |
| Entry of a protocol with steps that draws on demand, because one of its draws is inside an `if`, a `for` or a nested block | Each draw only when it is reached | Not consumed |
| Event handler (H15) | Each draw only when it is reached | Not consumed |

An entry that never starts, because it is blocked or its role has stopped, takes no draw. A rejection returns nothing: a consumed draw stays consumed, a delivered event stays delivered, and no drawn value leaves a rejected entry (V1). The interpreter and the VM consume the same draws. Entries with steps take their draws at the start because changing that would move every later draw in recorded sessions and builds, and would gain nothing for safety.

Replay uses the original ordered input stream. H15 fixes that stream and its order for event protocols. A protocol with steps draws the `psk` values first (Y6), then in the role declarations, then in the steps, each in source order.

**E8. Target.** If a permission check fails, report the caller, its allowed set, the missing permission and the declaration or operation requiring it. For a pure wrapper calling `increment`, point first to the call, relate the declaration and identify the owning role. Never infer permission by editing the caller's signature automatically.

### Secrecy labels

E3 requires labels. The rules here define them for functions, tests and module data. E3 also decides the labels of role bindings and which sends need a release. E12 connects the two.

**E9. Target.** `secret T` and `public T` label every component of a value. A label is written before the type in one of the positions below, or before the element type of an array there. It says who may learn the value. It is no part of type identity under T2 and never changes a value, an encoding, a trap or an amount of gas.

| Position | `secret T` | `public T` | No label |
|---|---|---|---|
| `let` | Secret from there on, whatever the initializer is | The initializer and every later assignment must be public | The label of what it holds |
| Parameter | Check the body for a secret argument | Every argument must be public | Check the body for the argument of each call |
| Result | Secret for every caller | Every returned value must be public | The label of the returned values |
| Structure field | Every read is secret, even of a public value | Every value stored in it must be public | The label of what it holds |

Reject a label in any other position. This covers constants and tables, cast targets, type arguments such as `Checked<secret u64>`, type aliases and variant payloads. Reject a second label on one type, as in `secret [public u8; 2]`, and a label on `()`. `secret` and `public` are contextual words and remain usable as names.

Literals, constants, tables, `target_isa()` and every length are public. In particular `len(b)` is public for a `secret bytes`.

A parameter of an executed entry or a test input without a label is public. An entry result without a label may still be secret. Record that label with the entry, and reject the entry if the artifact format has no place for it. Returning the value is no release.

**E10. Target.** An operation on a secret operand has a secret result, except as stated in E9 and E11. A call follows the called body, so its result is secret only if a secret argument reaches it or a declared label says so. Track each field of a structure separately. An array, a `bytes` value, a `Vec` with its length and a variant value, including which variant it is, each have one label for the whole. Storing one secret element therefore makes every element secret.

Each scalar and each value with one label for the whole is a part. If the parameters of a function have more than 127 parts, an implementation may give those from the 127th on one shared label. It may then refuse a public part as if it were secret. It must never treat a secret part as public.

A local variable has one label in the whole function. It is secret if any assignment to it stores a secret, before or after the use and in any iteration of a loop. Overwriting it with a public value does not make it public. A `public` annotation holds until the end of the variable's scope, also after an inner block declares another variable with the same name.

A secret must not influence control flow, an address, a trap or running time. Reject it at each of these sinks.

| Sink | Code | Write instead |
|---|---|---|
| Condition of `if`, subject of `match`, left operand of `&&` and `\|\|`, bound of a `for` | L0401 | `select`, or a mask from `b as u256` |
| Condition of `assert` | L0408 | Release the condition under E11 |
| Index of a read or an assignment, bound of a slice, a `Vec` that is indexed | L0403 | Read every element under a mask |
| Either operand of integer `/` and `%` | L0404 | A field type |
| Divisor of a field `/`, operand of `inv` | L0427 | `try_inv` |
| Amount of `<<` and `>>`, either operand of `<`, `<=`, `>`, `>=` | L0405 | A public amount, a borrow mask |
| Either operand of `==` and `!=` on `bytes`, or on a type that contains `bytes` | L0406 | Compare every byte, as below |
| Operand of checked `+`, `-`, `*`, of a signed unary `-` or of an `as` that can fail, unless the [bit-length bounds](../../crates/milkybar-lang/README.md#23-bit-length-bounds-normative) prove that the result fits | L0422 | `+%`, `checked_add`, a field type |
| Modulus or curve descriptor of a `prim_*` function of the standard library, scalar of a variable-time one | L0407 | The constant-time function |
| A `public` position of E9 | L0409 | Release the value under E11 |

There is no separate rule for implicit flows. A branch, a loop bound, an early `return` behind a condition and a trap would each need a secret at one of these sinks. Under a released condition the branch is public, and so is what it assigns from public data.

The other operations accept secrets. These are bit operations, wrapping arithmetic, the shifted value, `==` on types without `bytes`, field `+`, `-`, `*`, a widening `as`, and the right operand of `&&` and `||`.

If a secret argument reaches a sink inside a called function, report L0402 at the call and relate the sink with the calls between them. Apply the contract of a `prim_*` function whether it is called in its own module or through an import, because a target may replace its body by a variable-time instruction. Check every function, test and property, whether or not anything calls it. Several errors at one sink may be reported as one.

These errors stop execution and publication. A program that passes has the same control flow, addresses and gas in any two runs that agree on public inputs and released values. [`lower ct`](../../crates/milkybar-cli/README.md) samples this property. Its clean result is no proof and does not replace the check.

Where this specification calls an operation constant-time, it means this property of the program on the VM: its control flow, addresses and gas don't depend on secrets. It isn't a statement about time measured on hardware, which [isn't established](12a-known-limitations.md#timing-on-hardware).

```milkybar
fn same(a: secret [u8; 32], b: [u8; 32]) -> public bool {
    let mut diff = 0u8;
    for i in 0u64..32u64 {
        diff = diff | (a[i] ^ b[i]);
    }
    return declassify(diff == 0u8, "the receiver reports the comparison");
}
```

| Change to the program | Result |
|---|---|
| None | Accepted, one release |
| Return `diff == 0u8` | L0409 at the returned value |
| Loop body `if a[i] != b[i] { return false; }` | L0401 at the condition |
| `b[a[0u64]]` instead of `b[i]` | L0403 at the index |
| `declassify(diff < 1u8, "...")` | L0405 at the comparison inside the release |
| Pass `a[0u64]` to a helper that branches on its parameter | L0402 at the call, related to the helper's `if` |

**E11. Target.** `declassify(e, "reason")` evaluates e once and yields the same value and type. It does nothing at run time. The result is public, except that a structure field declared `secret` stays secret. Release that field itself. The reason is a string literal that is not empty.

- It releases this result only. A variable in e keeps its label.
- It does not permit a sink inside e.
- It is invalid in a constant and as a statement of its own.
- It warns with L0412 if e depends on no secret and on no parameter.

`audit` lists every site in the program with its file, position, function and reason. This includes sites in imported modules and in functions that are never called. The report only counts the sites in tests and properties of imported modules, which importing never runs (F1), though the analysis still finds them and reports their errors and warnings. It also lists each secret that reaches a sink. A new release therefore shows up as a changed list.

### Labels across boundaries

**E12. Target.** Labels follow data across modules, messages and role state.

- **Modules.** Check a call to an imported function against its body, exactly as for a local one. `pub` changes no label. A release inside a library function is effective for its caller and appears in the audit of the importing root.
- **Protocols with steps.** E3 gives each binding and expression its label. Use that label for the sinks of E10, with a nonce counted as secret. A `declassify` in a called module function satisfies those sinks. Only E3 decides whether the value may be sent, and there a `declassify` does not count. An assertion written in a role or a verification block reports a public outcome. An assertion inside a called function remains a sink.
- **Event protocols.** A sent value is a sink. Release it with `declassify`. This also holds for the condition of an assertion.
- **Received values.** A received value is public, whatever label it had at the sender. The receiver may bind it again as `secret`.
- **Role state.** `state public` is a `public` position for its initializer and for every `set`. A `state secret` field is secret in every entry and session, even after a public value is stored in it.

A secret argument of a role is therefore checked twice, for the paths inside the function and for the message that leaves the role. Neither check replaces the other.

## Protocols

**R1.** A protocol owns named roles, steps and verification blocks. Role names are unique within the protocol. Step names are unique within the protocol. Every sender, receiver and verifier names a declared role. A role's top-level step bindings remain available to that role through subsequent steps and verification in the same session. Names local to nested blocks do not escape. A second binding with the same name in one role's session scope is invalid.

**R2.** A send takes a snapshot of a bound value at the send position. The receiver binds the value actually delivered, after decoding. A boolean occupies one byte, `00` or `01`. Every other encoding or length is invalid. A missing required input blocks its dependent entry. An invalid encoding rejects before the receiving computation. Neither case constructs a default value.

**R3.** Setup runs once. Steps run in declaration order, then role verification, then any global verification. Each role's part of a step forms entries with zero or more receives followed by computation and sends. A receive after computation or a send begins another entry for that role. Preserve source order within each role, delivery dependencies and existing [entry boundaries](../../crates/milkybar-proto/README.md). Approval has a client send entry, a server receive-and-compute entry and a server verification entry.

**R4. Target.** Role declarations initialize long-lived bindings. A session starts from setup values with committed persistent fields overlaid. For example, `state public count: u64 = 0u64;` declares a persistent field. Update it in its own role with `set count = count + 1u64;`. Reads after an update within an entry see the staged value. Only explicitly persistent changes survive into the next session. `knows` imports only a `public` binding that is not persistent (E3), and what it imports is no message (J2). Only the owning role changes a field (E5).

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

**R5. Target.** In new sequential code, send a previously bound name with `A -> B: value;`, or with `reveal A -> B: value;` if it needs a release under E3. There is one sender, one destination and one declared value type. A receiver cannot overwrite an existing binding with a second delivery under the same name. Use separate bindings for separate steps. A send inside a local conditional or loop is invalid in a sequential step. Use an event handler for conditional communication.

**R6. Target.** The default wire representation of new message values is independent of VM storage. Use the following encodings in declaration order. A decoder must consume the entire payload before exposing any value. A type with its own codec uses that codec instead: `Scalar` and `Point` of a `group` line (M21), `Counter` (Y12) and a type with a `Codec` implementation (M25).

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

### Verification across roles

**R7. Target.** `verify { ... }` without a role name checks a sequential protocol as a whole. It runs after every role verification, wherever it is written among the verification blocks. Several such blocks form one check, in source order. It reads the final values of the roles it names and changes nothing. No role performs it, so it is not part of any role's acceptance and no goal can use it as an acceptance condition. A goal about B accepting still needs a `verify B` block (M0802).

| Situation | Result of the global check |
|---|---|
| Every assertion is true | Passes |
| An assertion is false | Fails at that assertion. Later global assertions do not run. The run fails, but all committed state stays. |
| A role named in any global block was rejected or blocked, including by its own `verify` | Does not run. Report each of its assertions as not run. |
| Only a role that no global block names was rejected | Runs. The run still fails for that role. |

Pass the block to `scan` as written. The engine does not evaluate it, but its presence limits which goals it can decide.

**R8. Target.** Inside a global `verify`, `Role.name` reads the binding `name` of that role. The name may be declared in the role, bound at the top level of a step, received or imported with `knows`. It does not reach names local to nested blocks. Resolve the part before the first dot as a role. Further member accesses apply to the value. A bare name there can only refer to a module declaration or a generator. Reading a secret needs no release under E3. `Role.name` is invalid in a step, a role declaration or a `verify Role` block, even for the role itself. `knows`, threat declarations and goals keep their own uses of this form.

```milkybar
protocol DiffieHellman {
    group G = Ristretto255;

    role Alice { secret a = random(Scalar); }
    role Bob { secret b = random(Scalar); }

    step exchange {
        Alice { let A = a * G; }
        Bob { let B = b * G; }
        Alice -> Bob: A;
        Bob -> Alice: B;
    }

    step derive {
        Alice { let left = a * B; }
        Bob { let right = b * A; }
    }

    verify { assert Alice.left == Bob.right; }
}
```

The check passes under ordinary delivery, although `left` and `right` are secret and never sent. `assert left == right;` in the same block is an unknown name.

### Protocols without steps or assertions

**R9. Target.** Steps are optional, and a verification block may be empty. These productions replace the ones in G1. The added `atom` is legal only where R8 allows it.

```ebnf
protocol = "protocol", id, "{", role, { role }, { step }, { verify }, "}" ;
verify   = "verify", [ id ], "{", { check }, "}" ;
atom     = "true" | "false" | id | id, ".", id | "(", expr, ")" | call ;
```

A protocol with neither steps nor handlers is sequential. It runs its setup and then its verification, sends nothing, and is checked and scanned like any other. An empty step or an empty role block stays a syntax error.

An empty `verify Role {}` means that the role accepts whenever it reaches verification. This differs from having no block, which gives the role no acceptance condition. An empty global block checks nothing.

An empty or tautological block is legal, and it must stay visible. Never add, remove, merge or simplify an assertion before `scan`. The engine decides what a block constrains, and its verdict stays the same.

| Verification of the accepting role | Verdict today |
|---|---|
| `verify Bob {}`, agreement on a value Alice sends | `VIOLATED` |
| `assert true;`, `assert R + G == R + G;` or `assert R + s * G == s * G + R;`, soundness of a Schnorr proof | `VIOLATED` |
| The correct Schnorr equation followed by `assert R == R;` | `UNKNOWN`, although the equation alone gives `HOLDS` |
| Any block, if the threat model corrupts a role the agreement names | `VACUOUS` |

`VACUOUS` describes the threat model. Do not report it because a block is empty.

## Execution

**V1.** A role entry consumes its state, delivered inputs and explicit draws. Successful completion commits pending state and releases its outbox together. An assertion failure rejects the entry and ends that role's participation in the session. Discard all pending writes and sends of a rejected, blocked, trapped or exhausted entry. Earlier successful entries stay committed, including when a later verification fails.

**V2.** A trap ends the affected execution with its cause. Resource exhaustion is reported separately. A missing prerequisite prevents dependent assertions from running. A skipped verification is never a success. Report original source sites for executed failures, including the failing expression in a called function.

**V3.** Given identical source, target, execution options, seed, initial state and ordered external inputs, repeated executions must produce identical observable values, entry order and outcomes. Interpreter and VM must agree on these observations for supported programs with sufficient resources. Their resource units can differ. So can the site of an out-of-memory report, because each engine names the place where it allocates: for `out = out + out;` the VM names the statement and the interpreter names `out + out`. Do not use host time, hash-map iteration order or checkout paths to choose program behaviour.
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

## Threats and goals

A `threat` block states what the attacker can do. A `goal` states a claim about the protocol under that attacker. Only `scan` decides goals. These rules apply to sequential protocols. In an event protocol, check the declarations as below and report every goal as `UNSUPPORTED`.

### Declaring a threat and a goal

**J1. Target.** A protocol may have one `threat` block and any number of goals, after its verification blocks. This extends the `protocol` production of R9.

```ebnf
protocol = "protocol", id, "{", role, { role }, { step }, { verify },
           [ threat ], { goal }, "}" ;
threat   = "threat", "{", { setting, ";" }, "}" ;
setting  = "sessions", id, "=", count, { ",", id, "=", count }
         | "network", ( "active" | "passive" )
         | "corrupt", id, { ",", id }, [ after ]
         | "leak", id, ".", id, [ after ]
         | "interleave"
         | "rom", "programmable" ;
after    = "after", "step", id ;
goal     = "goal", claim, ";" ;
claim    = "secrecy", id, ".", id, [ "forward", [ after ] | "healing", after ]
         | "agreement", id, "accepts", "with", id,
           "on", "{", id, { ",", id }, "}", [ "non_injective" ]
         | "soundness", id, "accepts", "=>", "knows", id, ".", id
         | "zero_knowledge", id, ".", id
         | "never", "{", expr, "}" ;
```

A `count` is an unsuffixed decimal literal from 1 to 8. The words that this grammar adds are contextual and remain usable as names. `corrupt` and `leak` settings add up, and repeating one changes nothing. Report the following in the `parse` stage.

| Mistake | Code | Site |
|---|---|---|
| A second `threat` block | M0104 | The second block |
| An unknown setting, network mode or `rom` mode, or a count outside the range | M0105 | That word or count |
| A second `network`, `interleave` or `rom`, or a second session count for one role | M0105 | The second setting or role name |
| An unknown kind of goal | M0106 | The word after `goal` |
| `healing` without `after step`, or `after step` without `forward` or `healing` in a goal | M0101 | The first token that does not fit |

### What the attacker can do

**J2. Target.** The attacker knows the program, the generators and every `public` binding, sent or not. It reads every message, with or without `reveal`. A `let` draw is public under E3, but the attacker learns it only when it is sent. The threat block sets the rest. Without a block, or for a setting that it omits, the default applies.

| Setting | Default | Meaning |
|---|---|---|
| `sessions A = 2, B = 2;` | 1 for every role | How often each role runs the steps. Role-level bindings are drawn once and shared by all sessions. If the block gives any count, a role it does not list has the largest one. |
| `network active;` | `active` | The attacker chooses what each send delivers. This is any value of the declared type that it can compute at that moment, including one copied from another session. |
| `network passive;` | | Every send delivers the value that was sent |
| `corrupt R;` | None | The attacker knows the role-level bindings of R from the start, with every `psk` that R shares. It learns each value that R binds or receives, in every session. |
| `leak R.x;` | None | The same for this one value |
| `interleave;` | Off | Sessions overlap, so a delivery may also copy a value from a later session. Without it a session starts only after the previous one has ended. No effect with one session or a passive network. |
| `rom programmable;` | Off | The analysis may choose hash outputs. No attacker can do this, so no goal is `HOLDS` under it. |

A corrupted role still follows the program. `corrupt` gives the attacker knowledge, and only `network active` lets it change a message. A `knows` import is no message and cannot be changed.

If the declared counts differ, report the warning M0801 at the block. The verdict is about the declared counts, even if an engine runs every role for the largest one. An attack that needs an extra session is then `UNKNOWN`. An agreement whose peer has fewer sessions than another role is not `HOLDS`.

E3 and K1 use the same count. With `threat { sessions V = 2; }` a role P that is not listed has two sessions as well, so M0502 applies to a nonce that P declares at role level.

### Names in threats and goals

**J3. Target.** Resolve each role, value and step before any analysis. `Role.x` is a value that the role holds in the sense of R8, or a `psk` that it shares. In an agreement, resolve each listed name in both roles. Report the following in the `resolve` stage, and M0401 in the `type` stage. Then `check` finds every mistake without a scan.

| Mistake | Code | Site |
|---|---|---|
| Unknown role or step, or a value that the role never holds | M0304 | That name |
| Agreement or soundness about a role without its own `verify` block. An empty block counts, a global one does not (R7, R9). | M0802 | Accepting role |
| Agreement of a role with itself, or soundness where the accepting role owns the value | M0802 | The second use of the role |
| A `healing` goal for a value already bound when its step ends | M0802 | Value name |
| A listed name with different types in the two roles | M0401 | That name |
| Warning: a secrecy goal for a value declared `public`, directly or through `knows` | M0803 | Value name |

A goal about a role with itself would compare a session with itself and could never fail.

### Secrecy, agreement and soundness

**J4. Target.** `goal secrecy R.x;` claims that the attacker cannot compute the value of x that R holds in any session. Judge it with everything the attacker has learned when the last session ends. A message read early may therefore be opened by a key learned later.

The claim covers the complete value only. It does not exclude that the attacker learns a part of x, tests a guess for it or tells it from a random value. If x is a persistent field, the claim covers every value it takes.

**J5. Target.** V **accepts** in a session if all its entries succeed and every assertion in its `verify V` blocks is true. `goal agreement V accepts with P on { a, b };` claims two things.

- For each session in which V accepts, some session of P holds the same values under all listed names.
- Different accepting sessions of V have different sessions of P. The suffix `non_injective` drops this part.

P must have bound every listed name in that session, but it need not accept or finish. A persistent field counts with its value at the end of the session. The order of the names does not matter. The goal compares the listed values and nothing else. To claim that P meant to talk to V, list a value that identifies V.

```milkybar
protocol Notice {
    mac M = hmac_sha256;
    psk key: M.Key shared Sender, Reader;

    role Sender {}
    role Reader {}

    step notify {
        Sender {
            let note = random(Bytes<32>);
            let tag = M.mac(key, note);
        }
        Sender -> Reader: note;
        Sender -> Reader: tag;
    }

    verify Reader { assert tag == M.mac(key, note); }

    threat { sessions Sender = 2, Reader = 2; network active; }

    goal agreement Reader accepts with Sender on { note };
}
```

The verdict is `VIOLATED`. The attacker delivers one note in both sessions of Reader, so one session of Sender has to match two of Reader. This replay does not violate the goal with `non_injective`.

**J6. Target.** `goal soundness V accepts => knows P.x;` claims that whoever makes V accept knows x. It is a claim about the proof that V checks. Two accepting runs with the same commitments and different challenges must determine x. `HOLDS` needs a proof rule that shows this, because no number of sessions does. The goal is violated if the attacker makes V accept without x, or if two such runs do not determine x.

`goal zero_knowledge P.x;` claims that a run reveals nothing about x beyond the statement proved. `goal never { e };` claims that e is false at the end of every run. Its expression follows the rules for an assertion in a global `verify` block (R8, K1). No analysis exists for these two goals. Check them, keep them and report `UNSUPPORTED`.

### Verdicts

**J7. Target.** `scan` reports one verdict per goal, in source order. A goal is never dropped or merged with another.

| Verdict | Condition |
|---|---|
| `VIOLATED` | A concrete counterexample to the claim was found and confirmed |
| `HOLDS` | A search that covers the goal found none, or a proof rule applies. State the bounds or the rule, and the assumption about random draws. |
| `VACUOUS` | The threat model gives away what the goal claims, as listed below |
| `UNSUPPORTED` | No analysis exists for this kind of goal or for a construct in the protocol (J6, K2) |
| `UNKNOWN` | Everything else, including a search that was sampled, reached a limit or does not cover the goal |

| Goal | `VACUOUS` if the threat block has |
|---|---|
| Secrecy of `R.x` | `corrupt R;` |
| Agreement of V with P | `corrupt` for V or P, with or without `after step` |
| Soundness for V | `corrupt` for V, with or without `after step` |

Nothing else makes a goal `VACUOUS`. A `leak` of the value itself gives `VIOLATED`. A protocol without goals gets no verdict, and `scan` does not report success for it.

Threats and goals change no value, delivery or draw. `check` reports J1, J3 and M0801 and gives no verdict (O2). The session counts can still stop `check`, `build` and `run` through M0502. A build records every setting and every goal. If its nested format cannot record one, report that declaration as unsupported in `build` (O9) and publish nothing.

```milkybar
protocol Login {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }
    role Verifier { knows Prover.X; }

    step commit {
        Prover { nonce k = random(Scalar); let R = k * G; }
        Prover -> Verifier: R;
    }
    step challenge {
        Verifier { let c = random(Scalar); }
        Verifier -> Prover: c;
    }
    step respond {
        Prover { let s = k + c * x; }
        Prover -> Verifier: s;
    }

    verify Verifier { assert s * G == R + c * X; }

    threat { sessions Prover = 2, Verifier = 2; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
```

The agreement fails because the attacker can add `r * G` to R and r to s. Verifier then accepts values that no session of Prover holds. The table shows the verdicts of the current engine. A better analysis may decide an `UNKNOWN`, but every other entry is fixed.

| Change to Login | Secrecy | Soundness | Agreement |
|---|---|---|---|
| None, or remove the `threat` block | `HOLDS` | `HOLDS` | `VIOLATED` |
| `network passive;` | `HOLDS` | `HOLDS` | `HOLDS` |
| Replace the verification by `verify Verifier {}` | `HOLDS` | `VIOLATED` | `VIOLATED` |
| `Verifier = 1`, with M0801 | `HOLDS` | `HOLDS` | `UNKNOWN` |
| Add `corrupt Prover;` | `VACUOUS` | `UNKNOWN` | `VACUOUS` |
| Add `corrupt Verifier;` | `UNKNOWN` | `VACUOUS` | `VACUOUS` |
| Add `leak Prover.x;` | `VIOLATED` | `UNKNOWN` | `VIOLATED` |
| Add `interleave;` | `UNKNOWN` | `HOLDS` | `VIOLATED` |
| Add `rom programmable;` | `UNKNOWN` | `UNKNOWN` | `VIOLATED` |

### Compromise after a step

**J8. Target.** `after step s` sets the moment at which step s of the first session has ended, including its deliveries. From then on the attacker may use what it learned in every delivery it chooses.

| Setting | What the attacker learns at that moment |
|---|---|
| `corrupt R after step s;` | What R holds then. These are its role-level bindings, every `psk` it shares, the current values of its persistent fields, and what it bound or received so far in the first session. Nothing that R binds later is included. |
| `leak R.x after step s;` | The value x of every session. A value bound later is learned when it is bound. |

A timed corruption therefore leaves claims about later values of R meaningful, and a secrecy goal for R is not `VACUOUS`. All verification runs after the last step. A corrupted participant is thus compromised before anyone accepts, which is why J7 makes agreement and soundness `VACUOUS`. If a block also has `corrupt R;`, that setting decides.

**J9. Target.** A suffix on a secrecy goal adds a compromise for this goal only, on top of the threat block.

| Goal | Added compromise |
|---|---|
| `secrecy R.x forward` | After the last session, the role-level bindings of every role are revealed |
| `secrecy R.x forward after step s` | The same bindings are revealed at the moment of J8 |
| `secrecy R.x healing after step s` | R is corrupted as by `corrupt R after step s;`. Every later delivery, in all sessions, carries the value that was sent. |

`forward` reveals no binding of a step. A value declared in a role can therefore never satisfy it. `healing` asks whether R recovers through honest messages after a compromise. The attacker may still change the messages before it. The value must be bound only after step s, since the corruption reveals any other (M0802).

**J10. Target.** Report `UNKNOWN` instead of `HOLDS` for a secrecy goal in these cases.

- The attacker chooses a delivery after a corruption by the threat block or after `forward after step s`, unless the analysis also tries values built from what was revealed. A passive network has no such delivery, and neither has a `healing` goal whose step comes no later than the compromise.
- `interleave` is in effect together with any `after step`. The moment is only defined for sessions that run one after another. A `healing` goal is then `UNKNOWN` in any case.
- The analysis cannot tell exactly what the corrupted role held at that moment.

A `VIOLATED` stands in the first and the last case, because it uses only what the attacker has.

```milkybar
protocol Rekey {
    group G = Ristretto255;

    role Alice { knows Bob.B; }
    role Bob {
        secret b = random(Scalar);
        public B = b * G;
    }

    step first {
        Bob { secret y = random(Scalar); let Y = y * G; }
        Bob -> Alice: Y;
        Alice { secret x1 = random(Scalar); let X1 = x1 * G; }
        Alice -> Bob: X1;
    }
    step second {
        Alice {
            secret x2 = random(Scalar);
            let X2 = x2 * G;
            let old = hash("old", x1 * Y);
            let new = hash("new", x2 * Y);
            let fixed = hash("fixed", x2 * B);
        }
        Alice -> Bob: X2;
    }

    threat { network passive; }

    goal secrecy Alice.new;
    goal secrecy Alice.new forward;
    goal secrecy Alice.fixed forward;
    goal secrecy Alice.new forward after step first;
    goal secrecy Alice.new healing after step first;
    goal secrecy Alice.old healing after step first;
}
```

| Goal | Verdict | Reason |
|---|---|---|
| `Alice.new` | `HOLDS` | Neither x2 nor y is sent |
| `Alice.new forward`, also `after step first` | `HOLDS` | Only b is revealed, and `new` does not use it |
| `Alice.fixed forward` | `VIOLATED` | `fixed` is computable from b and X2 |
| `Alice.new healing after step first` | `HOLDS` | x2 is drawn after the corruption |
| `Alice.old healing after step first` | `VIOLATED` | The corruption reveals x1 |

With `network active;` every goal is `VIOLATED`, because the attacker replaces Y before the compromise. With `corrupt Bob after step first;` every goal is `VIOLATED`, because y and b are revealed. With `corrupt Alice;` every goal is `VACUOUS`.

## Algebra

**M1. Target.** Type parameters range over semantic types. A constant size parameter `const N: usize` is a nonnegative compile-time value independent of host pointer width. Infer it from the array length. Reject missing or inconsistent arguments. Check layout limits before allocating. A generic function body may use only operations guaranteed by its bounds. M12 adds `nat` parameters and defines constant expressions.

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

**M2. Target.** An `impl Additive for T` supplies the declared functions with `Self` bound to T. The module must own the trait or the implementing type. Reject overlapping implementations. M14 defines ownership and overlap for generic implementations. Resolve calls statically. Empty input invokes `zero` once. Nonempty input folds in ascending index order without reassociation. An interface asserts no mathematical identities. A missing implementation is a type error.

### Supported mathematical domains

**M3. Target.** Milkybar uses exact, typed arithmetic with explicit resource bounds. Choose the domain in the source. Never change domains to make an operation succeed. Keep scalar types in the compiler where literal checking and overflow depend on them. Put reusable structures and operations in ordinary Milkybar modules.

| Domain | Surface | Owner | Supported operations and limits |
|---|---|---|---|
| Boolean algebra | `bool` | Language | Negation, conjunction, disjunction, equality. No implicit integer conversion. |
| Bounded natural numbers | `u8` through `u256`, `UInt<B>` | Language | Checked arithmetic, integer quotient and remainder, explicit wrapping and bit operations |
| Bounded signed integers | `i8` through `i256`, `Int<B>` | Language | Checked arithmetic, order and signed quotient and remainder |
| Named prime fields | `field F = 17u256;` | Language | Canonical values, field arithmetic, equality and explicit conversion under the existing validated modulus rules |
| Residue rings | `Residue<M>` | Library | Addition, subtraction, negation, multiplication and equality for a compile-time modulus M ≥ 2 of any width the profile allows. No general division. |
| Exact fractions | `Rational<I>` | Library | Normalized signed numerator and positive denominator in bounded signed type I. Fallible construction and arithmetic. |
| Fixed vectors | `Vector<T, N>` | Library | Addition, scalar multiplication and dot product with conforming element operations |
| Fixed matrices | `Matrix<T, R, C>` | Library | Addition, transpose, matrix product and matrix-vector application |
| Univariate polynomials | `Polynomial<T, N>` | Library | Bounded coefficient arrays, evaluation, addition and full product |
| Runtime moduli | `Modular<B>` | Library | Fallible named operations on values that carry their modulus. No operators. |
| Binary fields | `Binary<F>` | Library | Polynomials over GF(2) modulo the polynomial with bit pattern F |
| Quotient rings and extension fields | `Quotient<P>` | Library | Polynomials modulo a declared monic polynomial, over any ring. Fallible inverse over a field. |
| Prime-order groups | `Group`, `curve::Point<C>` | Library or user module | Addition, negation, scalar multiplication, equality and a generator |
| Pairings | `Pairing` | Library or user module | A map from two groups to a third, all with one scalar field |
| User-defined structures | `struct`, `distinct`, `trait`, `impl` | User modules | Named operations, operators under M16 and static dispatch, subject to the same effect and resource rules |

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

**M5. Target.** A residue's modulus is part of its type. The library declares `Residue<const M: nat>` with M ≥ 2, up to the profile limit in M22. `Residue::reduce` accepts an unsigned integer of any width and returns the canonical representative in `[0, M)`. `Residue::value` returns it as `UInt<word_bits(M)>`, which is `u256` for every M through 2²⁵⁶. `Residue::new` accepts the same integers and returns `Result<Residue<M>, ArithmeticError>`, with `NotCanonical` for M or more. The caller supplies the modulus through the expected type. A prime modulus does not give a residue type field operations.

```milkybar
test "clock arithmetic" {
    let hour: Residue<12> = Residue::reduce(11u256);
    let later: Residue<12> = Residue::reduce(3u256);
    let result = Residue::add(hour, later);
    assert(Residue::value(result) == 2u256);
}
```

`Residue<12>` and `Residue<24>` cannot be added. The library must return the mathematical residue even if the corresponding unchecked host addition would overflow. A profile unable to represent the operation must reject it explicitly.

The module `std/residue.mb` declares `Residue` and the `Modular` of [M23](#runtime-moduli). `ArithmeticError` is an `enum` of `std/algebra.mb`.

**M6. Target.** `Rational::new(n, d)` returns `Result<Rational<I>, ArithmeticError>`. Reduce to lowest terms, with a positive denominator and a unique zero `0/1`. A zero denominator returns `ZeroDenominator`. Arithmetic returns a result, including `DivisionByZero` for division by a zero rational and `OutOfRange` when the canonical answer cannot fit. Canonicalize before deciding that the result is out of range. Equality compares normalized values.

| Example using `i8` components | Result |
|---|---|
| `Rational::new(6i8, -8i8)` | Success with −3/4 |
| `Rational::new(0i8, -5i8)` | Success with 0/1 |
| `Rational::new(1i8, 0i8)` | `ZeroDenominator` |
| 100/3 plus 100/3 | `OutOfRange` because the numerator 200 exceeds 127 |
| 100/3 times 3/100 | Success with 1/1, regardless of temporary width |

The module `std/rational.mb` declares `Rational<I>` and the operations `new`, `add`, `sub`, `mul`, `div`, `neg`, `numerator` and `denominator`. `neg` also returns a result, because the smallest numerator has no negation. `ArithmeticError` is an `enum` of `std/algebra.mb`. The bound `I: SignedInteger` of `std/rational.mb` states that I is a bounded signed integer. That trait has no items, the library implements it for every `Int<B>`, and the operations belong to `Rational<Int<B>>`. A generic function therefore takes the width as its parameter. `add` and `sub` compute in `Int<2 * B>`, so a profile rejects them for a width above half its `max_integer_bits`.

### Which laws may a generic function assume?

**M7. Target.** Interfaces describe callable operations. Mathematical laws are separate properties. Use the narrowest bound required by the implementation. Require pure methods in mathematical interfaces. Keep law names out of optimizer assumptions. In particular, checked integer addition can trap, so reassociating a sum can change its outcome.

| Interface | Required operations | Intended property to test separately |
|---|---|---|
| `Additive` | `zero`, `add` | Additive identity and associativity where defined |
| `AdditiveGroup` | `Additive` plus `neg` | Every value has an additive inverse |
| `Semiring` | `Additive` plus `one`, `mul` | Additive commutativity, multiplication identity, associativity, distributivity and zero absorption |
| `Ring` | `Semiring` and `AdditiveGroup` | Additive inverses and both distributive laws |
| `Field` | `Ring` plus `inverse`, which returns `None` when no inverse exists | Commutative multiplication, distinct zero and one, inverse for every nonzero value |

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

This example uses the earlier `F`, `Additive` and `sum` declarations. `std/algebra.mb` exports the same `sum` over its own `Additive`. The traits in the table are declared in `std/algebra.mb`, which implements them for built-in types under M14. A locally declared trait such as this `Additive` is a different trait, so a second field needs its own implementation of it. Checked integers can implement `Additive` with checked addition. A fallible operation returning `Result` does not satisfy a method returning `Self`. Do not silently unwrap errors to meet an interface.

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

**M9. Target.** `Polynomial<T, N>` stores exactly N coefficients in ascending power order. Require N ≥ 1. The maximum degree is N − 1. The zero polynomial has no degree, represented by `None`. Trailing zeros lower the degree without changing the type. Addition requires equal capacities. The full product of capacities N and M has type `Polynomial<T, N + M - 1>`, compared under M12. Reject a capacity that cannot be represented. Never truncate the product.

```milkybar
test "evaluate a quadratic" {
    let p: Polynomial<u64, 3> = Polynomial::from_coeffs([2, 3, 1]);
    assert(Polynomial::evaluate(p, 4u64) == 30u64);
}
```

This is 2 + 3x + x². Evaluate from the highest coefficient down with `acc = acc * x + coefficient`, starting at zero. Evaluate the multiplication before the addition, preserving checked arithmetic. A product accumulates each output coefficient in ascending left-index order. Evaluation and multiplication require `Semiring`. Equality compares all coefficients of equally typed values.

The module `std/polynomial.mb` declares `Polynomial<T, N>` with the public field `coeffs` and the functions `from_coeffs`, `degree`, `evaluate` and `mul`. `degree` returns an `Option<u64>` and requires `Additive` and `Equal`. Addition, negation and scaling are the interfaces of M16. The capacity of a product of two polynomials differs from theirs, so `Polynomial` has no `*` on two polynomials.

**M10. Target.** `usize` in these interfaces denotes a checked, target-independent compile-time size in the range 0 through 2⁶⁴ − 1. Compute shape expressions exactly before checking this range. Treat a size used as a runtime loop bound as `u64`. Validate element count, byte size and target capacity independently. A profile may limit storage without changing source-level arithmetic.

### How a library type participates

**M11. Target.** Use the existing `import "path.mb" as alias;` form to bring in a module. Use `alias::Type` or `alias::operation` to refer to public members. In examples, `Vector::dot` and similar names denote associated functions on the named type. Infer their type and size arguments from operands and the expected result. If more than one implementation could supply the operation, require an unambiguous qualified call or reject it. User types acquire operations through explicit implementations. Arithmetic symbols keep their built-in meanings on built-in types. On other types they call the interfaces listed in M16. M15 defines inference and lookup.

| Desired abstraction | First implementation choice |
|---|---|
| Nonnegative counter with overflow detection | Checked unsigned integer |
| Cyclic value such as an hour | Residue ring with an explicit modulus |
| Ratio of quantities | Exact rational with a chosen component width |
| Fixed row of measurements | Vector whose length participates in type checking |
| Table of linear weights | Matrix with a fixed input and output shape |
| Bounded expression in one variable | Polynomial with a declared coefficient capacity |

Avoid assuming that an array of bytes, a vector of numbers and a polynomial with the same storage can substitute for one another. Require an explicit constructor so the author chooses the interpretation.

### Constant parameters

**M12. Target.** A constant parameter has kind `usize` or `nat`. `usize` is the size of M10. `nat` is an exact nonnegative compile-time integer for moduli and similar numbers, of at most `max_integer_bits` bits under T8. Neither kind has storage or an encoding. In an ordinary expression a `usize` constant has type `u64`. A `nat` constant acts as an unsuffixed literal and requires an expected integer type.

```ebnf
generics  = "<", generic, { ",", generic }, ">" ;
generic   = id, [ ":", bounds ] | "const", id, ":", kind ;
kind      = "usize" | "nat" ;
where     = "where", predicate, { ",", predicate } ;
predicate = constSum, ( "==" | "!=" | "<" | "<=" | ">" | ">=" ), constSum ;
type      = path, [ typeArgs ] | "[", type, ";", constSum, "]" | "(", ")" ;
typeArgs  = "<", typeArg, { ",", typeArg }, ">" ;
typeArg   = type | constSum ;
constSum  = constTerm, { ( "+" | "-" ), constTerm } ;
constTerm = constAtom, { ( "*" | "/" | "%" ), constAtom } ;
constAtom = integer | path | ( "bit_len" | "word_bits" ), "(", constSum, ")"
          | "(", constSum, ")" ;
path      = id, { "::", id } ;
```

M13 defines `bounds`. The role templates of H5 take the same `where` clause. The filter of a property in F4 also starts with `where`, but it is an ordinary expression over the inputs. A path in a constant expression names a constant parameter, an associated constant or a module constant of `usize` or unsigned integer type. The kind of the parameter decides whether a bare path is a type or a constant. Inside a type argument list, split `>>` and `>=` where a list closes. `bit_len(n)` is the number of bits needed to write n, with `bit_len(0) = 0`. `word_bits(n)` abbreviates `256 * ((bit_len(n - 1) + 255) / 256)`, the storage width for values below n.

**Evaluate** over the exact integers. An intermediate result may be negative or larger than its kind allows. Only the final value is checked against the kind of the parameter or array length it supplies. The operands of `/`, `%` and `bit_len` must be nonnegative and a divisor must be nonzero.

**Compare** two constant expressions by normal form. Expand names of module constants and `word_bits`. If no parameter remains, evaluate to a number. Otherwise write the expression as a polynomial with integer coefficients, collect equal terms and sort them. Treat a parameter, an associated constant of a parameter and each application of `/`, `%` or `bit_len` as an indivisible symbol. The arguments of such an application are themselves in normal form, and an application without parameters evaluates to a number. The expressions are equal exactly when the normal forms are identical. A normal form of more than 1,024 terms, or whose coefficients need more than 262,144 bits in total, is a resource-limit error.

Two types are equal when, after expanding aliases and associated types, they name the same declaration and their arguments are pairwise equal. Comparison always terminates. It is deliberately incomplete and never uses a `where` predicate as an equation.

| Expressions, with parameters N and M | Result |
|---|---|
| `N + M - 1` and `M - 1 + N` | Equal |
| `2 * N` and `N + N` | Equal |
| `N - M + M` and `N` | Equal |
| `2 * N / 2` and `N` | Different, because the division is indivisible |
| `(7 + N) / 8` and `(N + 7) / 8` | Equal |

Check a generic definition once, with its parameters symbolic. At each concrete use evaluate every constant expression as written, check its range, then check each `where` predicate and layout limit. Report a failure at the use and relate the definition. Simplification for comparison never removes such a failure.

```milkybar
import "std/algebra.mb" as algebra;

pub struct Polynomial<T, const N: usize> where N >= 1 { coeffs: [T; N] }

impl<T, const N: usize> Polynomial<T, N> {
    pub fn from_coeffs(coeffs: [T; N]) -> Self {
        return Polynomial { coeffs: coeffs };
    }
}

impl<T: algebra::Semiring, const N: usize> Polynomial<T, N> {
    pub fn mul<const M: usize>(a: Self, b: Polynomial<T, M>) -> Polynomial<T, N + M - 1> {
        let mut coeffs = [T::zero(); N + M - 1];
        for i in 0..N {
            for j in 0..M {
                coeffs[i + j] = coeffs[i + j] + a.coeffs[i] * b.coeffs[j];
            }
        }
        return Polynomial::from_coeffs(coeffs);
    }
}
```

Multiplying capacities 3 and 4 produces capacity 6. An unsuffixed literal in a constant expression is decimal. Name a hexadecimal modulus with a module constant such as `const AES: u256 = 0x11Bu256;`, then write `Binary<AES>`. That is the same type as `Binary<283>`.

### Traits and associated items

**M13. Target.** A trait may require other traits and may declare associated types, associated constants and functions. Traits take no type parameters. Trait functions have no generic parameters of their own and no default bodies. An associated type or constant belongs to one implementation, so its value follows from the implementing type.

```ebnf
bounds    = bound, { "+", bound } ;
bound     = path, [ "<", assoc, { ",", assoc }, ">" ] ;
assoc     = id, ( "=", type | ":", bounds ) ;
trait     = [ "pub" ], "trait", id, [ ":", bounds ], "{", { member }, "}" ;
member    = "type", id, [ ":", bounds ], ";" | "const", id, ":", kind, ";"
          | "fn", id, "(", [ typedParams ], ")", [ "->", type ], ";" ;
typedParams = id, ":", type, { ",", id, ":", type } ;
structure = [ "pub" ], [ "opaque" ], "struct", id, [ generics ], [ where ],
            "{", [ typedParams, [ "," ] ], "}" ;
impl      = "impl", [ generics ], [ path, "for" ], type, [ where ],
            "{", { definition }, "}" ;
definition = "type", id, "=", type, ";" | "const", id, ":", kind, "=", constSum, ";"
           | [ "pub" ], function ;
```

Here `function` is a Target function under G4 with typed parameters. An `enum` takes `generics` and `where` after its name, as a structure does. A transparent alias takes only `generics` and expands before any other check. M17 defines `opaque`. The library module `std/algebra.mb` declares these interfaces.

```milkybar
pub trait Equal { fn equal(a: Self, b: Self) -> bool; }

pub trait Additive {
    fn zero() -> Self;
    fn add(a: Self, b: Self) -> Self;
}
pub trait AdditiveGroup: Additive { fn neg(a: Self) -> Self; }
pub trait Semiring: Additive {
    fn one() -> Self;
    fn mul(a: Self, b: Self) -> Self;
}
pub trait Ring: Semiring + AdditiveGroup {}
pub trait Field: Ring { fn inverse(a: Self) -> Option<Self>; }
pub trait PrimeField: Field + Equal {
    const MODULUS: nat;
    fn value(a: Self) -> UInt<word_bits(Self::MODULUS)>;
}
pub trait Module: AdditiveGroup {
    type Scalar: Ring;
    fn scale(k: Self::Scalar, x: Self) -> Self;
}
```

A bound `T: Ring` also supplies every trait that `Ring` requires. A trait reached by two routes, such as `Additive` here, is one trait with one implementation. An implementation of `Ring` is accepted only if the type also implements `Semiring` and `AdditiveGroup`. An implementation supplies each declared item exactly once, with the declared signature after replacing `Self` and associated items, and supplies nothing else.

`T::Scalar` names the associated type that the bounds of T supply. Reject the name if two different traits supply it. `Module<Scalar = F>` fixes an associated type and `Module<Scalar: Field>` adds a bound to it. After `=`, a type may mention only parameters and associated types declared earlier in the same header or trait. Replace a fixed associated type by its right side before comparing types. The graph that joins each trait to the traits in its requirements and associated-type bounds must be acyclic. Each parameter therefore has a finite set of associated types and replacement terminates.

A label of [E9](#secrecy-labels) on a parameter or result is part of the declared signature. An implementation repeats it.

Only the language implements `PrimeField`, once for each named field, because a field declaration validates its modulus. An associated item asserts no law. M7 is unchanged.

### Implementations and coherence

**M14. Target.** `impl Type { ... }` adds associated functions to a type. `impl Trait for Type { ... }` implements a trait. Either form may be generic. The following conditions keep selection unambiguous and checking finite.

| Condition | Reject |
|---|---|
| The module owns the outermost type of an inherent implementation. For a trait implementation it owns that type or the trait. | An implementation of a library trait for a library type in user code |
| After alias expansion the implementing type is a named or built-in type, but not an array, `()` or `Checked<T>`. Its constant arguments are parameters or numbers, and its type arguments name no associated type. | `impl<T: Ring> Show for T`, an implementation for `Vector<T, N + 1>` or for `[u8; 4]` |
| Every parameter of the implementation occurs in the implementing type outside associated types. | A parameter used only in the body |
| Two implementations of one trait never unify, ignoring their bounds and predicates. | Implementations for both `Residue<M>` and `Residue<12>` |
| Two inherent implementations whose types unify never define the same name, nor does one define the name of a variant. | Two definitions of `Residue::value` |

Unification treats a type parameter as standing for any type and a constant parameter as standing for any number. At most one implementation therefore matches a concrete type. A `where` predicate that fails for the selected implementation is an error. It never selects another one. To check a bound on a type, select its implementation, then check the bounds on its parameters, including those on associated types such as `P: Modulus<Base: Field>`. A check or an associated item that depends on itself is an error. Together with the limits below, every check ends.

The module `std/algebra.mb` comes with implementations for the built-in types. Unsigned integers implement `Semiring`, signed integers implement `Ring`, both with checked operations, and named fields implement `PrimeField`. User code cannot replace them.

For N4 a generic definition counts as a separate definition for each set of concrete arguments. An operation on `Vector<Vector<F, 2>, 2>` may call the same operation on `Vector<F, 2>`. A cycle between identical instances is recursion and is rejected. All profiles allow generic types nested 64 levels deep and 4,096 distinct instances of types, functions and implementations in a program. Exceeding either is a resource-limit error that names the last instance and its call site. Only generic types and the arrays inside them add levels, and an array of scalars adds none. The count starts again inside a structure that isn't generic. Nesting made only of aliases, arrays and such structures has no limit of its own, and it is finite because no type contains itself.

```milkybar
trait Depth { fn depth() -> u64; }
struct Leaf {}
struct Nest<T> { inner: T }

impl Depth for Leaf { fn depth() -> u64 { return 0; } }
impl<T: Depth> Depth for Nest<T> {
    fn depth() -> u64 { return 1 + T::depth(); }
}

type Two = Nest<Nest<Leaf>>;

test "smaller instances terminate" { assert(Two::depth() == 2); }
```

This note isn't part of the rule: the compiler counts generic nesting only, and types nested through aliases or non-generic structures have no depth limit. See [how type nesting is counted](12a-known-limitations.md#how-type-nesting-is-counted).

### Calls to generic functions

**M15. Target.** Infer arguments by matching, without search. Take the expected result type and the type of every operand that has one without context. Match each against the declared type. A parameter is fixed only where it stands alone as a type, a type argument, an array length or a constant argument. An associated type such as `T::Scalar` and an expression such as `N + M - 1` fix nothing and are checked afterwards. All matches must agree. Then check the remaining operands, such as unsuffixed literals and `Option::None`, against the resulting types. An operand of `==` that has no type of its own takes the type of the other operand.

If a parameter is still unfixed, reject the call and ask for explicit arguments. Write them in declaration order as `name::<A, B>(...)`. Supply all or none. For an associated function of a generic type, name the concrete type with an alias or supply an expected type. A structure literal follows the same rules.

| Call | Fixed by |
|---|---|
| `sum(xs)` with `xs: [F; 3]` | T = F and N = 3 from the operand |
| `let r: Residue<12> = Residue::reduce(11u256);` | M = 12 from the result, integer width 256 from the operand |
| `let p: Polynomial<u64, 5> = Polynomial::mul(a, b);` with capacities 3 and 4 | N and M from the operands. The result is then a type error, 6 against 5. |
| `verified::<Toy>(key, hash, signature)` in [the pairing program](#three-complete-programs) | Explicit, because E occurs only in associated types |

Resolve `Type::name` first to an inherent function. Otherwise consider the functions of traits that the calling module declares, that a directly imported module exports, or that the module declaring Type implements for it. A trait of the last kind must be `pub` or belong to the calling module. If several traits supply the name, require `Trait::name(...)`, where matching also fixes `Self`. Associated constants such as `P::SIZE` use the same order. Within a generic definition `T::name` and `T::Item::name` consider only what the bounds of T supply.

### Operators on user types

**M16. Target.** An operator on a type that is not built in calls an interface from `std/algebra.mb`. Precedence, associativity and operand order are those of X1 and X2. Evaluate both operands once, left then right, then make the call.

| Expression | Operand types | Interface | Meaning |
|---|---|---|---|
| `a + b` | Both T | `Additive` | `T::add(a, b)` |
| `a - b` | Both T | `AdditiveGroup` | `T::add(a, T::neg(b))` |
| `-a` | T | `AdditiveGroup` | `T::neg(a)` |
| `a * b` | Both T | `Semiring` | `T::mul(a, b)` |
| `k * x` or `x * k` | `T::Scalar` and T, different types | `Module` | `T::scale(k, x)` |
| `a / b` | Both T | `Field` | `T::mul(a, i)` where `T::inverse(b)` is `Some(i)`. Trap at the operator on `None`. |
| `a == b`, `a != b` | Both T | `Equal` | `T::equal(a, b)` and its negation, except where M17 supplies equality |

No other operator applies to these types. There is no conversion, promotion or search for a common type. Reject a mixed product if both operands could be the scalar of the other. In a mixed product, an unsuffixed literal operand takes the type `T::Scalar` when that is an integer or named field. `2 * p` doubles a point. A type that is not built in has no literals of its own, so `p + 1` is an error.

Choose the interface from the types written in the definition. Do not choose again for a concrete instance. If both operands have type T, `*` is `mul` even where T is its own scalar type. An operation whose result type differs from its operands stays a named function, as with `Matrix::mul` and `Polynomial::mul`. The library implements `Ring` for `Residue`, and `Additive`, `AdditiveGroup` and `Module` for `Vector`, `Matrix` and `Polynomial` as far as their element type allows. `Rational` stays with the fallible named functions of M6.

Interface functions are pure under M7, so an operator is legal wherever a pure call is. It may still trap or fail an assertion. Report the operator as the primary site and relate the implementation. Secrecy labels pass through as for any call, except where E3 makes a product with a generator public.

```milkybar
import "std/algebra.mb" as algebra;

fn accepts<T: algebra::Group>(key: T, nonce: T, c: T::Scalar, s: T::Scalar) -> bool {
    return s * T::generator() == nonce + c * key;
}
```

This parses as `(s * T::generator()) == (nonce + (c * key))`. The products are `scale`, the sum is `add` and the comparison is `equal`. Also `c * s * key` multiplies two scalars and then scales once. Writing `key * nonce` is a type error because a group has no product of two elements.

### Opaque types and equality

**M17. Target.** Only the module that declares an `opaque struct` may construct it with a literal or read its fields. Use it when some field values are not valid members of the type, for example coordinates off a curve. The exporting module then establishes the invariant in its constructors. Nothing else makes such a value from its fields: a property cannot sample one, and an entry neither takes nor returns one. A structure without `opaque` is transparent and exposes its fields wherever its name is visible.

`==` is built in for `bool`, integers, named fields and byte strings. The language supplies it for arrays, distinct types, transparent structures and enums whenever every component has equality, built in or through `Equal`. It compares components in declaration or index order. Every type with built-in or supplied equality satisfies the bound `Equal`. An opaque structure has no equality until its module implements `Equal`. An implementation of `Equal` for a transparent type overlaps the supplied one and is rejected.

Requiring the author to choose prevents a silent wrong answer. One point can have many projective coordinates, so comparing fields would call equal points different. `Residue`, `Rational`, `Binary`, `Modular` and `curve::Point` are opaque. `Vector`, `Matrix`, `Polynomial` and `Quotient` are transparent. Equality of values should agree with equality of their encodings under M25. This is a property to test.

### Quotient rings and extension fields

**M18. Target.** `Quotient<P>` is the ring of polynomials over `P::Base` modulo a monic polynomial of degree D. A marker type P with no fields names the modulus. Its trait lists the D coefficients below the leading one, in ascending order. The module `std/quotient.mb` declares both.

```milkybar
import "std/algebra.mb" as algebra;

pub trait Modulus {
    type Base: algebra::Ring + algebra::Equal;
    const DEGREE: usize;
    fn tail() -> [Self::Base; Self::DEGREE];
}

pub struct Quotient<P: Modulus> where P::DEGREE >= 1 {
    coeffs: [P::Base; P::DEGREE]
}
```

The modulus is xᴰ + tail[D − 1]·xᴰ⁻¹ + … + tail[0]. An element has exactly D coefficients in ascending power order, so every coefficient array is a distinct element. Two markers give two types even if their polynomials agree. A quotient type may itself be the base of another, which gives towers.

Every `Quotient<P>` implements `Ring` and `Module` with scalar `P::Base`. Add coefficient by coefficient. Multiply as in M9, then for each power d from 2D − 2 down to D replace c·xᵈ by −c·tail[i]·xᵈ⁻ᴰ⁺ⁱ for i from 0 through D − 1. An implementation may use a faster method, such as a number-theoretic transform, only if every observation is unchanged. `Quotient::from_coeffs` builds a value from its array.

When the base implements `Field`, `Quotient<P>` also implements `Field`. `inverse(a)` uses the extended Euclidean algorithm. It returns the exact inverse if a and the modulus have no common factor and `None` otherwise. The result is correct for every modulus. That every nonzero element has an inverse holds only for an irreducible modulus and remains a property to test. A `Residue` base gives a ring without `inverse`. If the base breaks the law that every nonzero element has an inverse, `None` can also mean that the algorithm met a coefficient without one. A returned inverse is exact over any base.

```milkybar
import "std/algebra.mb" as algebra;
import "std/quotient.mb" as quotient;

field F = 17u256;
struct RootOfThree {}
struct Split {}

impl quotient::Modulus for RootOfThree {
    type Base = F;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [-3, 0]; }
}
impl quotient::Modulus for Split {
    type Base = F;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0]; }
}

type F289 = quotient::Quotient<RootOfThree>;
type NotAField = quotient::Quotient<Split>;

test "extension arithmetic" {
    let x = F289::from_coeffs([0, 1]);
    assert(F289::from_coeffs([2, 1]) * F289::from_coeffs([5, 1]) == F289::from_coeffs([13, 7]));
    assert(F289::one() / x == F289::from_coeffs([0, 6]));
    assert(NotAField::inverse(NotAField::from_coeffs([-4, 1])) == Option::None);
}
```

Three is not a square modulo 17, so x² − 3 is irreducible. In contrast x² + 1 = (x − 4)(x + 4) modulo 17, so x − 4 has no inverse.

### Groups and curves

**M19. Target.** A group type implements `Group`. All groups are written additively, including multiplicative subgroups and pairing targets. The value space is a group of prime order `Scalar::MODULUS`.

```milkybar
pub trait Group: Module<Scalar: PrimeField> + Equal {
    fn generator() -> Self;
}

pub trait Pairing {
    type Scalar: PrimeField;
    type G1: Group<Scalar = Self::Scalar>;
    type G2: Group<Scalar = Self::Scalar>;
    type GT: Group<Scalar = Self::Scalar>;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT;
}
```

These belong to `std/algebra.mb`. The module also exports `multiply<T: Additive, const B: usize>(k: UInt<B>, x: T) -> T` and `power<T: Semiring, const B: usize>(x: T, k: UInt<B>) -> T`. They give the k-fold sum and product by B steps from the most significant bit. Each step doubles or squares the accumulator, combines it with x, then keeps the combination if the bit is one. They start at `zero` and `one`. The sequence of calls does not depend on k.

Declare a group type `opaque` and check membership in every constructor. The language does not establish that the operations form a group, that its order is the scalar modulus or that the generator generates it. These are laws to test under M7. Implementing `Group` never extends the symbolic theory of `scan`. For a group outside the catalog in M21, report `UNSUPPORTED` under O2.

The module `std/curve.mb` supplies short Weierstrass curves y² = x³ + ax + b over a field of characteristic other than 2 or 3.

```milkybar
import "std/algebra.mb" as algebra;

pub struct Coordinates<T> { x: T, y: T }

pub trait Curve {
    type Base: algebra::Field + algebra::Equal;
    type Scalar: algebra::PrimeField;
    const COFACTOR: nat;
    fn a() -> Self::Base;
    fn b() -> Self::Base;
    fn generator() -> Coordinates<Self::Base>;
}

pub opaque struct Point<C: Curve> {
    coordinates: Option<Coordinates<C::Base>>
}
```

| Operation on `Point<C>` | Result |
|---|---|
| `Point::new(x, y)` | `Option<Point<C>>`. `None` if the equation fails or, for a cofactor other than one, if the point lies outside the subgroup of order `Scalar::MODULUS`. |
| `Point::coordinates(p)` | `Option<Coordinates<C::Base>>`, with `None` for the identity |
| `Group` | The chord and tangent law with the identity as `zero`. `generator` passes the declared coordinates through `new` and traps on `None`. |

Test membership by adding `(q - 1) * p` and p, where q is the scalar modulus. The base may be a `Quotient`, which covers curves over extension fields. Other curve shapes and point formats are user types that implement `Group` directly. The marker C names a curve, so equal equations under two markers give distinct types.

### Pairings

**M20. Target.** `Pairing`, declared in M19, is implemented by a marker type. Its three groups share one scalar field. The function is pure and defined on every pair of values, including the identities. Write an equation between products of pairings as a sum in `GT`.

For scalars a and b, `E::pair(a * p, b * q)` should equal `(a * b) * E::pair(p, q)`, and the pairing of the two generators should not be zero. These are laws to test. A pairing with interchangeable inputs uses one type for `G1` and `G2`. Otherwise the types differ and swapped arguments are type errors. A generic function that mentions only the associated types needs an explicit argument under M15.

<a id="legacy-group-declarations"></a>

### Group declarations

**M21. Target.** The protocol `group` declaration has the forms below, and older builds and certificates depend on their bytes. It is a shorthand that selects catalog types which implement `Group` and `Codec`. A role can therefore pass its values to a generic function.

| Declaration | Meaning |
|---|---|
| `group G = C encoding E hash H;` | Select the library module for the pair (C, E). In the module of this protocol `Scalar` and `Point` name its two types and `G` is `Point::generator()`. |
| `group G = Ristretto255;` | The same with `encoding ristretto255 hash sha256` |
| A later `group` line with another name | A further generator, derived from its line index and name exactly as today. Its curve, encoding and hash must match. |
| `group C encoding E hash H;` | The two types, with no generator name |
| `hash H` | The function behind `hash` and `hash_scalar` (Y1–Y4). It is a property of the protocol and no part of the group type. |
| No `group` line | `Scalar`, `Point` and `hash_scalar` are unsupported. Digests take the domain that [Y1](#hashes) gives for such a protocol. |

| Pair | Library module | `Scalar` on the wire | `Point` on the wire |
|---|---|---|---|
| `Ristretto255`, `ristretto255` | `std/groups/ristretto255.mb` | 32 bytes, little-endian | 32 bytes. The identity is 32 zero bytes. |
| `Secp256k1`, `sec1_compressed` | `std/groups/secp256k1.mb` | 32 bytes, big-endian | 33 bytes, `02` or `03` then x. The identity has no encoding. |

A module without such a protocol imports the library module, as in `import "std/groups/ristretto255.mb" as g;`, and writes `g::Scalar` and `g::Point`. A function over these types takes values of any protocol with the same pair.

The clause accepts only catalog names. Use a user-defined group by naming its type and leaving the clause out. A protocol cannot give `Scalar` or `Point` a second meaning beside a `group` line. In a protocol with a `group` line, `random(Scalar)` draws 64 bytes for Ristretto255 and 48 for Secp256k1. A new curve becomes available to the clause only when the catalog, its codec and its symbolic theory all support it.

### Wide moduli

**M22. Target.** A residue modulus and a named field modulus may exceed 256 bits. The storage width of `Residue<M>` is `word_bits(M)`, and it must not exceed `max_integer_bits`. Operations return the mathematical result whatever temporary width they need. A larger `Residue` modulus never turns the type into a field.

A named field accepts any odd prime modulus m ≥ 3 with `word_bits(m)` within the same limit. The existing [validation rules](../../crates/milkybar-lang/README.md#41-declaration) apply at every width. A modulus above 64 bits needs a listed prime or a primality certificate. A probable-prime test is never enough. This agrees with T7, since the field declaration and not an integer type sets the modulus. Existing fields keep their operations and cost.

```ebnf
field = [ "pub" ], "field", id, "=", constSum, [ "by", certificate ],
        [ "encoding", ( "big_endian" | "little_endian" ) ], ";" ;
```

`certificate` is the existing braced form. A suffixed literal such as `17u256` is also accepted as the modulus. The `encoding` clause sets the byte order in M25 and defaults to big-endian. For an integer of any unsigned width, `F::new` returns `Option<F>` and rejects a noncanonical value, and `F::reduce` reduces it. `F::value` returns the canonical representative as `UInt<word_bits(F::MODULUS)>`. The existing built-in `pow` accepts an unsigned exponent of any width. At a role draw site outside M21, `random(F)` reads `SIZE + 16` bytes, where `SIZE` is given in M25. It interprets them in the byte order of the field and reduces modulo m. Since m is at most 2 to the power 8 · `SIZE`, the statistical distance from uniform is below 2⁻¹²⁸. This holds in sequential and event protocols. H15 says which bytes a draw gets in an event protocol.

```milkybar
const M: UInt<512> = 115792089237316195423570985008687907853269984665640564039457584007913129639937;

test "a 257-bit modulus" {
    let x: Residue<M> = Residue::reduce(M - 1);
    let one: Residue<M> = Residue::reduce(1u256);
    assert(x * x == one);
}
```

This M is 2²⁵⁶ + 1, so x represents −1. Its storage width is 512 bits. A 381-bit field has the same storage width and a 48-byte encoding.

### Runtime moduli

**M23. Target.** `Modular<const B: usize>` holds a value and its modulus, both `UInt<B>`. Use it when the modulus is an input. Its type cannot tell two moduli apart, so every operation checks them. Mixing different moduli returns `ModulusMismatch` before any arithmetic. It never reduces one operand by the modulus of the other, picks a common modulus or compares the values.

| Operation | Success | Error |
|---|---|---|
| `Modular::new(x, m)` | The value x modulo m | `InvalidModulus` if m < 2, then `NotCanonical` if x ≥ m |
| `Modular::reduce(x, m)` | The canonical representative of x | `InvalidModulus` if m < 2 |
| `Modular::add`, `sub`, `mul` on (a, b) | The exact result modulo m | `ModulusMismatch` |
| `Modular::equal(a, b)` | A `bool` | `ModulusMismatch` |
| `Modular::neg(a)`, `Modular::pow(a, e)` | The exact result modulo m | None. `pow` with e = 0 gives one. |
| `Modular::inverse(a)` | The inverse modulo m | `NotInvertible` |

Every operation in the table returns `Result<_, ArithmeticError>`, except `neg` and `pow`, which return `Modular<B>`. `Modular::value` and `Modular::modulus` read the parts. `Modular` implements none of the interfaces in M13, since `zero()` could not know its modulus. It has no operators, including `==`. Convert explicitly through `value` to combine it with a `Residue` or a named field.

A `Modular` also has no encoding. Send the `UInt<B>` value and rebuild it with a modulus the receiver already trusts. If the protocol must send the modulus, send it as its own integer and validate it.

### Binary fields

**M24. Target.** `Binary<const F: nat>` with F ≥ 2 is the ring of polynomials over GF(2) modulo one polynomial. Bit i of F is its coefficient of xⁱ. The degree k is `bit_len(F) - 1`. An element is an integer below 2ᵏ with the same reading of bits, stored in `UInt<256 * ((bit_len(F) + 254) / 256)>`.

Addition and subtraction are bitwise exclusive or, and negation is the identity. Multiplication is the carry-free product reduced modulo F. `Binary` implements `Field` with the `inverse` of M18, which returns `None` for an element with no inverse. Only an irreducible F makes it a field, and this is a property to test. `Binary::new` accepts an unsigned integer of any width and returns `Result<Binary<F>, ArithmeticError>`, with `NotCanonical` for 2ᵏ or more. `Binary::reduce` reduces the integer as a polynomial and `Binary::value` returns the stored integer. It has no literals, order, bit operators or conversion to integer arithmetic.

```milkybar
const AES: u256 = 0x11Bu256;
type Byte = Binary<AES>;

test "bytes of GF(256)" {
    let a: Byte = Binary::reduce(0x57u256);
    let b: Byte = Binary::reduce(0x83u256);
    assert(Binary::value(a * b) == 0xC1u256);
    assert(Binary::value(a + b) == 0xD4u256);
}
```

The module `std/binary.mb` declares `Binary`. A format that numbers bits from the other end, such as GHASH, must reverse them explicitly.

### Canonical encodings

**M25. Target.** The type of a message fixes its encoding. R6 covers integers, arrays, structures, variants and bounded vectors. This rule adds mathematical and opaque types and applies wherever R6 needs a component encoding. There is no type tag, length prefix or padding. For a modulus m define `SIZE = (bit_len(m - 1) + 7) / 8`.

| Type | Bytes | Layout | Reject |
|---|---:|---|---|
| Named field with modulus m | SIZE | Canonical representative as an unsigned integer, big-endian unless its declaration says `encoding little_endian` | Any integer of m or more |
| `Residue<M>` | SIZE for M | Canonical representative, big-endian | Any integer of M or more |
| `Binary<F>` of degree k | (k + 7) / 8 | Stored integer, big-endian | Any set bit at position k or above |
| `Rational<I>` | Twice the size of I | Numerator then denominator under R6 | Denominator below 1, terms not lowest, zero not written 0/1 |
| `Vector`, `Matrix`, `Polynomial`, `Quotient` | Sum of elements | Transparent structures of M8, M9 and M18. Ascending index, row-major for a matrix, ascending power for coefficients. Trailing zeros are included. | Any invalid element |
| `curve::Point<C>` | 1 + twice the base size | `04`, x, y, when the base has a fixed-size encoding | Another first byte, an invalid coordinate or any pair that `Point::new` rejects |
| Other opaque structure | Its `Codec::SIZE` | Its `Codec::encode` | As described below |

An opaque type never falls back to the encoding of its fields. Its module provides one by implementing this trait from `std/algebra.mb`. Without it the type cannot occur in a message.

```milkybar
pub trait Codec {
    const SIZE: usize;
    fn encode(value: Self) -> Option<[u8; Self::SIZE]>;
    fn decode(wire: [u8; Self::SIZE]) -> Option<Self>;
}
```

The language supplies `Codec` for every other type whose encoding has one fixed length: `bool`, integers, named fields, `Bytes<N>`, and arrays, distinct types and transparent structures whose components all have a `Codec`. `Bytes<N>` is its N bytes. The supplied `encode` returns the R6 bytes, or `None` if a component does. The supplied `decode` applies the same checks as a delivery. User code cannot replace it. If another trait that the type implements supplies the same name, `Type::name` means that one, and a call of `Codec::encode` or `Codec::decode` means the supplied one. A variant or `Vec` has no `Codec` but remains a valid message under R6. One type has one encoding. For a second format declare a wrapper type.

**Send.** Encode the snapshot at the send position. If any component's `encode` returns `None`, reject the entry at the send site under V1. Nothing is delivered. The identity of `curve::Point` has no encoding, like `Point` of a Secp256k1 `group` line.

**Receive.** Process the payload before the receiving computation starts.

1. For a fixed-length type compare the payload length with the type's length. Reject any difference.
2. Decode components in order. Read the exact length of each and apply the table. Never reduce, normalize or substitute a value.
3. For an opaque component with a user `Codec`, call `decode`. Reject on `None`. On `Some(v)`, call `encode(v)` and reject unless it returns `Some` of the bytes received.
4. Reject bytes left over after the last component.

Step 3 means an accepted payload is always the encoding of the value it produced, even if a user `decode` is too permissive. A rejection reports the endpoint, the type and the first bad component under O3 and rejects the entry under R2 or H4. Codec functions are pure. A trap inside one is a trap of the entry.

Two fields with the same modulus have the same bytes but remain incompatible endpoint types, as distinct wrappers do in R6. Encoding keeps secrecy labels. A send therefore follows E3, with an explicit release in an event protocol and the label checks in a sequential one. This rule fixes no storage layout. It doesn't change the encodings of `Scalar` and `Point` from a `group` line (M21) or of `Counter` (Y12).

With `field F = 17u256;`, `field Q = 3329u256;`, `field L = 3329u256 encoding little_endian;` and `struct Reply { s: Q, ok: bool }`:

| Type | Value | Bytes | Rejected bytes |
|---|---|---|---|
| `F` | 16 | `10` | `11`, `00 10` |
| `Q` | 3328 | `0d 00` | `0d 01`, `00` |
| `L` | 3328 | `00 0d` | `01 0d` |
| `[F; 2]` | [16, 2] | `10 02` | `10 11`, `10` |
| `Reply` | s = 258, ok = true | `01 02 01` | `0d 01 01`, `01 02 02` |
| `Residue<256>` | 255 | `ff` | None of length one |
| `Residue<257>` | 256 | `01 00` | `01 01` |
| `Rational<i8>` | −3/4 | `fd 04` | `fa 08`, `03 fc` |
| `Binary<283>` | 0x57 | `57` | None of length one |

### Three complete programs

**M26. Target.** The following roots use only the constructs above. Their parameters are far too small to be secure. They fix the expected values for C68, C72 and C79. The directory `examples/unified` holds them as `schnorr.mb`, `ring_lwe.mb` and `pairing.mb`. The last two continue with a protocol that sends the values of their test.

**Schnorr over a user-defined group.** The group is the subgroup of order 11 in the nonzero integers modulo 23, generated by 2.

```milkybar
import "std/algebra.mb" as algebra;

field P = 23u256;
field Zq = 11u256;

opaque struct Element { value: P }

fn member(value: P) -> Option<Element> {
    if pow(value, 11u256) == 1 {
        return Option::Some(Element { value: value });
    }
    return Option::None;
}

impl algebra::Equal for Element {
    fn equal(a: Self, b: Self) -> bool { return a.value == b.value; }
}
impl algebra::Additive for Element {
    fn zero() -> Self { return Element { value: 1 }; }
    fn add(a: Self, b: Self) -> Self { return Element { value: a.value * b.value }; }
}
impl algebra::AdditiveGroup for Element {
    fn neg(a: Self) -> Self { return Element { value: pow(a.value, 10u256) }; }
}
impl algebra::Module for Element {
    type Scalar = Zq;
    fn scale(k: Self::Scalar, x: Self) -> Self {
        return Element { value: pow(x.value, Zq::value(k)) };
    }
}
impl algebra::Group for Element {
    fn generator() -> Self { return Element { value: 2 }; }
}
impl algebra::Codec for Element {
    const SIZE: usize = P::SIZE;
    fn encode(value: Self) -> Option<[u8; Self::SIZE]> { return P::encode(value.value); }
    fn decode(wire: [u8; Self::SIZE]) -> Option<Self> {
        return match P::decode(wire) {
            Option::Some(value) => member(value),
            Option::None => Option::None,
        };
    }
}

fn accepts<T: algebra::Group>(key: T, nonce: T, c: T::Scalar, s: T::Scalar) -> bool {
    return s * T::generator() == nonce + c * key;
}

protocol Schnorr {
    role Prover {
        secret x = random(Zq);
        public X = x * Element::generator();
    }
    role Verifier { knows Prover.X; }

    step commit {
        Prover {
            nonce k = random(Zq);
            let R = k * Element::generator();
        }
        Prover -> Verifier: R;
    }
    step challenge {
        Verifier { let c = random(Zq); }
        Verifier -> Prover: c;
    }
    step respond {
        Prover { let s = k + c * x; }
        Prover -> Verifier: s;
    }

    verify Verifier { assert accepts(X, R, c, s); }
}

test "fixed transcript" {
    let g = Element::generator();
    let x: Zq = 7;
    let k: Zq = 3;
    let c: Zq = 5;
    let key = x * g;
    let nonce = k * g;
    assert(accepts(key, nonce, c, k + c * x));
    assert(!accepts(key, nonce, c, k));
    assert(Element::encode(nonce) == Option::Some([8u8]));
    assert(Element::decode([5u8]) == Option::None);
}
```

The key is 13, the nonce 8 and the response 3 + 5 · 7 = 5 modulo 11. Both sides of the check are 9. No send in the program needs a release under [E3](#labels-in-sequential-protocols). A session with these draws sends `08`, `05` and `05`. The byte `05` is not a valid R because 5 lies outside the subgroup.

**Ring-LWE encryption.** The ring is the polynomials over the integers modulo 97, modulo x⁴ + 1. A one bit becomes the coefficient 48.

```milkybar
import "std/algebra.mb" as algebra;
import "std/quotient.mb" as quotient;

field Zq = 97u256;
struct Negacyclic {}

impl quotient::Modulus for Negacyclic {
    type Base = Zq;
    const DEGREE: usize = 4;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0, 0, 0]; }
}

type Rq = quotient::Quotient<Negacyclic>;

struct PublicKey { a: Rq, b: Rq }
struct Noise { r: Rq, e1: Rq, e2: Rq }
struct Ciphertext { u: Rq, v: Rq }

fn embed(bits: [bool; 4]) -> Rq {
    let mut coeffs: [Zq; 4] = [0, 0, 0, 0];
    for i in 0..4 {
        if bits[i] { coeffs[i] = 48; }
    }
    return Rq::from_coeffs(coeffs);
}

fn encrypt(key: PublicKey, bits: [bool; 4], noise: Noise) -> Ciphertext {
    return Ciphertext {
        u: key.a * noise.r + noise.e1,
        v: key.b * noise.r + noise.e2 + embed(bits),
    };
}

fn decrypt(s: Rq, sent: Ciphertext) -> [bool; 4] {
    let noisy = sent.v - sent.u * s;
    let mut bits = [false, false, false, false];
    for i in 0..4 {
        let c = Zq::value(noisy.coeffs[i]);
        bits[i] = c > 24 && c < 73;
    }
    return bits;
}

test "encrypt and decrypt" {
    let s = Rq::from_coeffs([1, 0, -1, 1]);
    let a = Rq::from_coeffs([12, 85, 3, 40]);
    let e = Rq::from_coeffs([0, 1, 0, -1]);
    let key = PublicKey { a: a, b: a * s + e };
    let noise = Noise {
        r: Rq::from_coeffs([1, -1, 0, 1]),
        e1: Rq::from_coeffs([0, 0, 1, 0]),
        e2: Rq::from_coeffs([1, 0, 0, -1]),
    };
    let bits = [true, false, true, true];
    let sent = encrypt(key, bits, noise);
    assert(sent.u == Rq::from_coeffs([64, 70, 73, 49]));
    assert(sent.v == Rq::from_coeffs([16, 48, 7, 89]));
    assert(Ciphertext::encode(sent) == Option::Some([64u8, 70, 73, 49, 16, 48, 7, 89]));
    assert(decrypt(s, sent) == bits);
}
```

The key has b = [27, 26, 48, 63]. Decryption sees [46, 2, 47, 46] before rounding. With all secret and noise coefficients in {−1, 0, 1}, the error is at most 9 and rounding tolerates 23. In a protocol, `Ciphertext` is an eight-byte message.

**A pairing equation.** The curve is y² = x³ + x modulo 43. It has 44 points and a subgroup of order 11. The pairing maps its second argument (x, y) to (−x, iy) over GF(43²) and runs a Miller loop for 11 = 1011 in binary.

```milkybar
import "std/algebra.mb" as algebra;
import "std/curve.mb" as curve;
import "std/quotient.mb" as quotient;

field Fp = 43u256;
field Zr = 11u256;
struct RootOfMinusOne {}
struct Toy {}

type Fp2 = quotient::Quotient<RootOfMinusOne>;
type Point = curve::Point<Toy>;
type Affine = curve::Coordinates<Fp>;

impl quotient::Modulus for RootOfMinusOne {
    type Base = Fp;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0]; }
}

impl curve::Curve for Toy {
    type Base = Fp;
    type Scalar = Zr;
    const COFACTOR: nat = 4;
    fn a() -> Self::Base { return 1; }
    fn b() -> Self::Base { return 0; }
    fn generator() -> curve::Coordinates<Self::Base> {
        return curve::Coordinates { x: 4, y: 5 };
    }
}

opaque struct Target { value: Fp2 }

impl algebra::Equal for Target {
    fn equal(a: Self, b: Self) -> bool { return a.value == b.value; }
}
impl algebra::Additive for Target {
    fn zero() -> Self { return Target { value: Fp2::one() }; }
    fn add(a: Self, b: Self) -> Self { return Target { value: a.value * b.value }; }
}
impl algebra::AdditiveGroup for Target {
    fn neg(a: Self) -> Self { return Target { value: algebra::power(a.value, 10u256) }; }
}
impl algebra::Module for Target {
    type Scalar = Zr;
    fn scale(k: Self::Scalar, x: Self) -> Self {
        return Target { value: algebra::power(x.value, Zr::value(k)) };
    }
}
impl algebra::Group for Target {
    fn generator() -> Self { return Toy::pair(Point::generator(), Point::generator()); }
}

fn affine(p: Point) -> Affine {
    return match curve::Point::coordinates(p) {
        Option::Some(c) => c,
        Option::None => curve::Coordinates { x: 0, y: 0 },
    };
}

fn line(s: Point, t: Point, at: Affine) -> Fp2 {
    let a = affine(s);
    let b = affine(t);
    let mut slope: Fp = 0;
    if a.x != b.x {
        slope = (b.y - a.y) / (b.x - a.x);
    } else {
        if a.y != b.y { return Fp2::one(); }
        slope = (3 * a.x * a.x + 1) / (2 * a.y);
    }
    return Fp2::from_coeffs([slope * (at.x + a.x) - a.y, at.y]);
}

fn miller(p: Point, q: Point) -> Fp2 {
    if p == Point::zero() || q == Point::zero() { return Fp2::one(); }
    let at = affine(q);
    let bits = [false, true, true];
    let mut f = Fp2::one();
    let mut t = p;
    for i in 0..3 {
        f = f * f * line(t, t, at);
        t = t + t;
        if bits[i] {
            f = f * line(t, p, at);
            t = t + p;
        }
    }
    return algebra::power(f, 168u256);
}

impl algebra::Pairing for Toy {
    type Scalar = Zr;
    type G1 = Point;
    type G2 = Point;
    type GT = Target;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT { return Target { value: miller(p, q) }; }
}

fn verified<E: algebra::Pairing>(key: E::G2, hash: E::G1, signature: E::G1) -> bool {
    return E::pair(signature, E::G2::generator()) == E::pair(hash, key);
}

test "signature equation" {
    let g = Point::generator();
    let x: Zr = 7;
    let hash = 3 * g;
    let key = x * g;
    let signature = x * hash;
    assert(verified::<Toy>(key, hash, signature));
    assert(!verified::<Toy>(key, hash, hash));
    assert(Toy::pair(hash, key) == 10 * Toy::pair(g, g));
    assert(Toy::pair(hash, key) == Target { value: Fp2::from_coeffs([26, 23]) });
}

property bilinear(a: Zr, b: Zr) {
    let g = Point::generator();
    assert Toy::pair(a * g, b * g) == a * b * Toy::pair(g, g);
}
```

The points are hash = (14, 36), key = (23, 8) and signature = (4, 38). The final exponent is (43² − 1)/11 = 168. It removes the vertical lines, which take values in GF(43), so `line` returns one for them. Both sides of the equation are 26 + 23i. The property completes all 121 cases.

## Primitives

These rules fix the bytes behind `hash`, the declared primitives and `be_bytes`. They hold in sequential and event protocols. In this section LE32(x) is x as four little-endian bytes, `||` joins byte strings and w is the wire length of a value.

### Hashes

**Y1. Target.** A protocol has one hash suite. It fixes the function and a domain prefix that starts every digest input. The function is SHA-256 (FIPS 180-4), the only scheme of this draft. The declaration `hash H = sha256;` names it. Omitting that line changes no digest except as the table shows. Reject a second `hash` line, an unknown scheme such as `sha3_256`, and a scheme that differs from the `hash` clause of the `group` line.

| Protocol | Domain prefix |
|---|---|
| `group` line for `Ristretto255`, `ristretto255` | The 11 ASCII bytes `milkybar-v1` |
| `group` line for `Secp256k1`, `sec1_compressed` | `milkybar-v2` \|\| id(`Secp256k1`) \|\| id(`sec1_compressed`) \|\| id(`sha256`) |
| No `group` line, at least one `hash`, `mac`, `kdf`, `aead`, `sig`, `kem` or `psk` declaration | `milkybar-v2` \|\| id(`none`) \|\| id(`none`) \|\| id(`sha256`) |
| None of these declarations | As for `Ristretto255` |

Here id(s) = LE32(length of s) || s in ASCII. The prefix does not contain the protocol, role or declaration name. Adding the first declaration to a protocol of the last row changes its digests. Write the `group` line to prevent that.

**Y2. Target.** `hash(tag, x1, ..., xn)` returns `Bytes<32>`, and `hash_scalar(tag, x1, ..., xn)` returns `Scalar`. The tag is a nonempty string literal, and n is at least 1. `H.hash(...)` is the same call as `hash(...)` when `H` is the declared hash. There is no `H.hash_scalar`. A result is secret when any operand is secret. The names `hash`, `hash_scalar` and `be_bytes` are reserved in a protocol. A module that declares a protocol cannot define functions with these names.

| Operand type | Type tag | Encoded bytes |
|---|---|---|
| `Scalar` | 1 | Its wire form in M21 |
| `Point` | 2 | Its wire form in M21 |
| `Bytes<N>` of any supported N, including a byte literal, a slice and a `++` result | 3 | The N bytes |
| A type of a declared primitive (Y5) | 3 | Its bytes |
| `Counter` | 6 | Eight bytes, big-endian |

Every other type is a type error at the operand. This covers `bool`, integers, `[u8; N]`, `bytes`, structures, group types from outside the `group` line, and strings after the tag. Nothing is converted implicitly. In a protocol with a group, an unsuffixed decimal literal has expected type `Scalar` here. Without a group it is an error, as is `hash_scalar`. The Secp256k1 identity has no encoding, so evaluating it as an operand rejects the entry at that operand.

Both calls are legal in a role body and in a verification block. A module function called from a role may call `hash`, which uses the suite of the calling protocol. A test, property or contract has no suite. Reject one that reaches such a function, at the call. `hash_scalar` in a function body is an error.

**Y3. Target.** The digest input is

```text
prefix || counter || LE32(length of tag) || tag || item(x1) || ... || item(xn)
item(x) = type tag || LE32(length of encoded bytes) || encoded bytes
```

The counter and the type tag are one byte each. `hash` uses counter 0 and returns the 32-byte SHA-256 digest. The tag contributes its UTF-8 bytes after escapes are resolved. Items keep their argument order. The length prefixes make `hash(t, a, b)` differ from `hash(t, a ++ b)`. A declared value and a `Bytes<N>` with equal bytes give equal digests, so separate them with the tag.

For `hash("vector-v1", b"abc", b"\x01\x02")` under a Ristretto255 `group` line the input is these 40 bytes.

```text
6d696c6b796261722d7631 00 09000000 766563746f722d7631
03 03000000 616263  03 02000000 0102
```

| Call with tag `"vector-v1"` | Suite | Result |
|---|---|---|
| `hash` of `b"abc"`, `b"\x01\x02"` | Ristretto255 | `c05dc9b09165352e578d3a78f5962768320570dc9cd580e61739d51db2903313` |
| The same | Secp256k1 | `923bed9bc98f2c9b669818d3a56ce77528ca44b380117dd3cf74b82cfc331fc1` |
| The same | `hash H = sha256;`, no group | `277712cfbdba79f37a4964b0fff4e0d82dbcc46dd2c9b8765a79071c8b07c8e3` |
| `hash` of `b"abc" ++ b"\x01\x02"` | Ristretto255 | `3274a14e3f8265355290b054c79ff96fd37a4058c3a92cadda2799b10ea6e688` |
| `hash` of the scalar 1 and the generator | Ristretto255 | `890fb3814d346826ae4b66840c42d474d89a3f42b599a4e0a71963ce1e381771` |

**Y4. Target.** `hash_scalar` computes two digests of the Y3 input, with counters 1 and 2, and joins them in that order. For Ristretto255 all 64 bytes are read as a little-endian integer. For Secp256k1 the first 48 bytes are read as a big-endian integer. The result is that integer modulo the group order. It can be zero, although no input is known that gives zero. For the scalar 1 and the generator with tag `"vector-v1"` the wire bytes are as follows.

| Suite | `hash_scalar("vector-v1", 1, G)` |
|---|---|
| Ristretto255 | `c3cd7ee9ead1d0b0e1a3add649ff2eed91f80be57edf471b74710d534a0a5403` |
| Secp256k1 | `39657f2bd5b2cf8f3369288f2ed07e58aca3fd7811bcd9e6efee69dc0f5b8cb8` |

### Declared primitives

**Y5. Target.** `KIND NAME = SCHEME;` in a protocol declares a primitive. Its operations are `NAME.op(...)` and its types are `NAME.Type`. A name must differ from every role, generator, helper and other declaration, and from the built-in names. An unknown scheme is an error at the scheme.

| Kind | Schemes | Types with their widths in bytes | Operations |
|---|---|---|---|
| `mac` | `hmac_sha256` | `Key` 32, `Tag` 32 | `mac` |
| `kdf` | `hkdf_sha256` | `Prk` 32 | `extract`, `expand` |
| `aead` | `chacha20_poly1305` | `Key` 32, `Nonce` 12, `Ct` w + 17 | `enc`, `dec` |
| `sig` | `ed25519`, `bip340`, `ecdsa_secp256k1` (Y11) | `Sk` 32, `Pk` 32, `Sig` 64 | `pk`, `sign`, `verify` |
| `kem` | `dhkem_x25519_hkdf_sha256`, and `ml_kem_512`, `ml_kem_768`, `ml_kem_1024` (Y11) | `Sk`, `Pk`, `Coins`, `Ct`, `Key`, 32 each | `pk`, `encaps`, `key`, `decaps` |

Every declared type is distinct from `Bytes<N>` and from the types of every other declaration, even one with the same scheme (T2). There is no conversion in either direction. Such a value supports `==` and `!=` against its own type, delivery, storage, and use as an operand below. It cannot be sliced or joined. In particular `Bytes<12>` is not a nonce. `random(T)` accepts `Key`, `Nonce`, `Prk`, `Sk` and `Coins` and takes the same bytes as `random(Bytes<w>)`. The other types cannot be drawn. The wire form is the raw bytes. A delivery of another length rejects under R2.

An **item** is an operand that is authenticated or signed. It is encoded as item(x) in Y3, with no prefix, tag or counter before it. An item is a `Scalar`, a `Point`, a `Bytes<N>` or a declared value. Convert a `Counter` with `be_bytes`. A string literal is an item only where a rule below says so. It then has type tag 5 and its UTF-8 bytes, so `"a"` and `b"a"` differ. An unsuffixed decimal literal and a value without an encoding behave as in Y2. Every other operand type is a type error.

| Result | Secret when |
|---|---|
| `mac`, `enc` | The key is public and any other operand is secret |
| `pk`, `encaps`, `verify` | Never |
| `sign` | Any item is secret |
| `extract`, `expand`, `dec`, `key`, `decaps` | Any operand is secret |

These operations are legal in a role body and in a role verification block. A module function cannot call them. In a verification block over all roles they are unsupported.

**Y6. Target.** `psk NAME: TYPE shared R1, R2;` gives two or more distinct roles one secret value. `TYPE` is the `Key` type of a declared `mac`, `aead` or `kem`. Every listed role must exist and must not bind `NAME` itself. Setup draws the value once, before all role draws and in the declaration order of the `psk` lines. It keeps that value in all sessions. The binding is secret in each sharing role and invisible to the others. The declaration sends nothing, and a delivery cannot overwrite the value.

**Y7. Target.** HMAC-SHA256 follows RFC 2104 and HKDF follows RFC 5869. A MAC is checked by computing it again and comparing with `==`.

| Operation | Result |
|---|---|
| `M.mac(k, x1, ..., xn)`, n ≥ 1 | `M.Tag`, HMAC(k, item(x1) \|\| ... \|\| item(xn)). `k` is an `M.Key`. String literals are not items here. |
| `K.extract(salt, x1, ..., xn)`, n ≥ 1 | `K.Prk`, HMAC(salt, item(x1) \|\| ... \|\| item(xn)). The salt is a string literal, a `Bytes<N>` or a declared value and is used raw, without framing. String literals are not items here. |
| `K.expand(prk, info)` | HKDF-Expand(prk, item(info), L). `info` is one item or a string literal. |

`expand` is the complete initializer of a binding with a type annotation, and the annotation fixes L. It is a declared `Key`, `Nonce`, `Prk`, `Sk` or `Coins`, with L its width, or `Bytes<N>` with L = N and 1 ≤ N ≤ 8160. An implementation limited to `Bytes<32>` reports another N as unsupported at the annotation. Every other annotation is an error. L is not part of the HKDF input, so the same `prk` and `info` give a nonce that is a prefix of the key. Use a different `info` for each output.

```milkybar
protocol Channel {
    mac M = hmac_sha256;
    kdf K = hkdf_sha256;
    aead E = chacha20_poly1305;

    role A {}
    role B {}

    step derive {
        A {
            let prk = K.extract("salt", b"input key");
            let key: E.Key = K.expand(prk, "enc");
            let nonce_value: E.Nonce = K.expand(prk, "nonce");
            let mac_key: M.Key = K.expand(prk, "mac");
            let ct = E.enc(key, nonce_value, "data", b"0123456789abcdef0123456789abcdef");
            let tag = M.mac(mac_key, nonce_value, ct);
            let plain: Bytes<32> = E.dec(key, nonce_value, "data", ct);
        }
    }
}
```

| Binding | Bytes |
|---|---|
| `prk` | `69dab5b25d988b2769f9c3e6b64f6576137c74da491d3d8ae524f071fb266edf` |
| `key` | `1168a57f49e04ba7d9ff6eff379a470a493d77273e54b48c00ec7b84022b7139` |
| `nonce_value` | `91d9184e67b6fbb0d67fff04` |
| `mac_key` | `c688ea79c83c1d81bae24b195c3d40233fb912e9b2349dfcac422c72050019a7` |
| `ct` | `6982ff60a5fe667e36dfbd06c57ca72b0877dca15193f63849cdcb37a6352c70f8d5fcc368bb495e743a46dbb415b264ca` |
| `tag` | `ae0f48437697bf4556b41bda357c824db18ebea94964f3c2e6cb6562fa9d6504` |

**Y8. Target.** `E.enc(k, n, ad, m)` returns an `E.Ct` under ChaCha20-Poly1305 (RFC 8439). The associated data is item(ad), where `ad` is one item or a string literal. The plaintext is one sort byte followed by the wire form of `m`. The sort byte is 1 for `Scalar`, 2 for `Point`, and 3 for `Bytes<N>` or a declared value. The 16-byte tag follows the ciphertext, which gives w + 17 bytes. `m` is an item and not a string literal.

`E.dec(k, n, ad, c)` is the complete initializer of a binding annotated with a type that `m` may have. An annotation whose width the ciphertext cannot hold is an error before execution. An implementation limited to `Bytes<32>` reports another `Bytes<N>` as unsupported at the annotation. The annotations `bool`, `Counter` and `E.Ct` are errors. An `E.Ct` carries its length, as `Bytes<N>` does, and comparing two of different lengths is an error.

Decryption fails if the tag is wrong, if the sort byte does not match the annotation, or if the bytes are no canonical encoding of the annotated type. **A failed decryption rejects the entry at the `dec` site**, exactly as a failed assertion under V1. The role takes no further part in the session. Nothing is bound, and there is no error value to test. The cause of the failure is not visible to the program. Two declared types share sort byte 3, so decrypting a `Bytes<32>` as an `M.Key` succeeds. Put the purpose in `ad`.

The program supplies the nonce and the compiler never invents, stores or increments one. A nonce comes from `random(E.Nonce)`, `expand`, `dec` or a delivery. Using one nonce binding for two `enc` calls in a block gives the warning M0502. A secrecy goal cannot be `HOLDS` unless each nonce is a fresh draw of its own block used once. Report `UNKNOWN` for it.

**Y9. Target.** `S.pk(sk)` returns the `S.Pk` of an `S.Sk`. `S.sign(sk, x1, ..., xn)` returns an `S.Sig`, and `S.verify(pk, x1, ..., xn, sig)` returns `bool`, both with n ≥ 1. The message is item(x1) || ... || item(xn), and string literals are items. Write the same literal forms on both sides, since `"dh"` and `b"dh"` are different messages.

| Scheme | Definition |
|---|---|
| `ed25519` | RFC 8032 Ed25519 with the 32-byte seed as `Sk`. Verification also rejects noncanonical encodings and a key or R that is the identity or outside the prime-order subgroup. |
| `bip340` | BIP 340 with 32 zero bytes of auxiliary randomness and the x-only `Pk`. An `Sk` that is zero or not below the group order has the all-zero `Pk`, for which nothing verifies. |

Both signatures are deterministic and consume no draw. `verify` returns false for a bad signature or key and never rejects by itself. Write `assert S.verify(...)` to reject the entry. The scheme is independent of the `group` line. With `prk` from Y7, let `sk` be `K.expand(prk, "sig")`. Signing the items `"dh"`, `b"abc"` gives these results.

| Scheme | `Pk` | `Sig` |
|---|---|---|
| `ed25519` | `a496af007e2882774eafe407e5e662e85724e63e621dd0fc5526dc158cda931e` | `9871c53fcf42d37f926b50f2d1bc8d42e62b889f34159574eae827a63ee346bce92fdfdc94f7d797b49ce52b418ddd7133d2b8edab413ffea2cba70e8b42450b` |
| `bip340` | `d18a60bca94237f2760ca4cae7836629e45468d21ebe0e2ac2e641779a397fe4` | `ca1bca61c2822ec998d84ede0ce9c7ffc947341fe222d1964ef26ad65c67af3094528c4a3bcc079f9324438e55b6b087dfe20742d4a000143707a33c4b2aef66` |

**Y10. Target.** A `kem` splits encapsulation in two pure operations over explicit coins. `Q.pk(sk)` returns `Q.Pk`. `Q.encaps(pk, r)` returns the ciphertext `Q.Ct`, and `Q.key(pk, r)` returns the matching `Q.Key`. `Q.decaps(sk, c)` returns the `Q.Key` of the receiver. All operands have the declared types, so no item framing applies. `key` and `decaps` are each the complete initializer of a binding.

`dhkem_x25519_hkdf_sha256` is DHKEM(X25519, HKDF-SHA256) of RFC 9180, KEM identifier `0x0020`. The coins are the ephemeral secret key, used directly without DeriveKeyPair. `encaps` depends only on the coins. If the X25519 output is all zero, `key` and `decaps` reject the entry as a failed decryption does. A changed ciphertext otherwise yields another key and no failure, so confirm the key with a `mac` or an `aead`.

With `prk` from Y7, `sk` from the info `"kem"` and `r` from the info `"coins"`, the ciphertext is `dd4a5157d571aa71c239145eb063329a7f22a2d1c9eb91e60bb3127fbf9b4541` and both keys are `460712b327cc85d663f5a097a8c80d54d0474a7e381760c51741ccb027cf970c`.

**Y11. Target.** `ecdsa_secp256k1`, `ml_kem_512`, `ml_kem_768` and `ml_kem_1024` are valid schemes without an executable implementation. A program that declares one is a valid program with an unavailable backend (O1). It never fails as a source error, and it is never run with a substitute.

| Command | Result |
|---|---|
| `check` | Every check applies as for the other schemes and can pass |
| `check --all`, `build`, `run` and VM tests of the protocol | Diagnostic M1001 at the scheme in the declaration, even if no operation uses it. Stage `lower` is `unsupported`, later stages are `skipped`, `ok` is false. Nothing is published or executed. |
| `scan` | The symbolic theory applies. An attack that cannot be replayed on the VM is `UNKNOWN`. No goal that depends on ECDSA is `HOLDS`, because its signatures can be altered. No goal that depends on an ML-KEM decapsulation failure is `HOLDS`. |

The widths in Y5 do not apply to these schemes.

### Counters

**Y12. Target.** `Counter` holds an integer from 0 through 2⁶⁴ − 1 and needs no `group` line. It is distinct from `u64` (T3). An unsuffixed decimal literal takes this type beside a `Counter`, in a binding annotated `Counter` and in a `set` of a `Counter` field. The operations are `c + 1`, with the literal 1 on the right, and `==`, `!=`, `<`, `<=`, `>` and `>=` between two counters. Every other arithmetic is a type error, and a `Counter` cannot be drawn. At the maximum, `c + 1` rejects the entry as a failed assertion does. This differs from the trap of `u64` under X3. In a verification block over all roles `c + 1` is unsupported.

`be_bytes(c)` takes one `Counter` and returns its eight big-endian bytes as `Bytes<8>`, with the secrecy label of `c`. It accepts no integer, literal or `Bytes<N>`. It is legal in a role body and in every verification block, and a module function cannot call it. The wire form of a `Counter` is the same eight bytes. The type tags still differ, so `hash(t, c)` and `hash(t, be_bytes(c))` are different digests. For c = 258 under Ristretto255 with tag `"vector-v1"` they begin `f34ed09e` and `f25868c2`.

A persistent field of any type here follows R4, E5 and E6. A rejected entry commits nothing (V1). This includes an entry rejected by a failed decryption, an all-zero X25519 output, an operand without an encoding or a counter at its maximum. Fields staged earlier in that entry keep their committed values and its sends are not delivered. Draws stay consumed under E7.

```milkybar
role Receiver {
    state public seen: Counter = 0;
}

step open {
    Receiver {
        set seen = seen + 1;
        let text: Bytes<32> = E.dec(key, n, "msg", ct);
    }
}
```

A forged `ct` rejects the entry, and `seen` keeps its old value although `set` comes first.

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
           [ where ], roleBody ;
sizes    = "<", sizeParam, { ",", sizeParam }, ">" ;
sizeParam = "const", id, ":", "usize" ;
formals  = formal, { ",", formal } ;
formal   = "peer", id, [ "[", size, "]" ] | "index", id ;
instance = "role", id, [ "[", size, "]" ], "=", id, [ "::", id ],
           [ "<", constSum, { ",", constSum }, ">" ], "(", [ bindings ], ")", ";" ;
size     = constSum ;
bindings = id, "=", endpoint, { ",", id, "=", endpoint } ;
endpoint = id, [ "[", index, "]" ] ;
source   = "from", id, [ "[", index, "]" | "[", "*", "]", [ "as", id ] ] ;
send     = "send", expr, "to", id, [ "[", ( "*" | expr ), "]" ], ";" ;
update   = "set", id, [ "[", expr, "]" ], "=", expr, ";" ;
setupImport = "knows", id, [ "[", ( index | "*" ), "]" ], ".", id,
              "as", id, ":", type, ";" ;
```

`where` and `constSum` are those of M12. `roleBody` is the event role body from H1, `size` is positive, and `index` is a constant in range. Here `expr` and `type` are the Target forms. An argument of an instance is a `usize` and may be zero unless it is used as a size. A `constSum` contains no `>`, so the first one closes the arguments. `source` belongs to a receive handler, `send` and `update` to a handler body, and `setupImport` to a role body.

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

**H8. Target.** Select one policy before execution. Record it with the initial event list and positive event limit. The [event list](schemas/events-v1.schema.json) is a JSON file. The default limit is 10,000 dispatches. Both policies run the same handler bodies. Never choose a policy from the presence or absence of a supplied reply.

| Policy | Initial input | Committed send |
|---|---|---|
| `replay-v1`, default | H2 ordered events | Record the output only |
| `fifo-v1`, opt-in | Same ordered events | Record it and enqueue one delivery at the current tick |

Assign supplied events sequence numbers in original input order. Assign generated events consecutive numbers after all supplied numbers in commit order, then send order. Dispatch the smallest pair of logical tick and sequence number. Already queued events at the same tick precede new deliveries. New deliveries precede later ticks. A later sequence number never advances time on its own. No background clocks, inferred timeouts, random tie breaking or parallel dispatch.

**H9. Target.** Every attempted dispatch counts once, including an unmatched or rejected event. Stop on the first unmatched event, failed entry or exhausted resource, retaining earlier commits. Check for pending events before reporting the dispatch limit. An empty queue on the last permitted event is complete. Pending events at the limit yield an incomplete result with the next endpoint and tick. An undelivered outbox in replay mode is an observation, never a pending event.

With one Desk timeout at tick 7, replay emits one boolean and leaves both counters at zero. FIFO runs Desk, Worker[0], then Desk at tick 7. Worker[0] and Desk each finish at 1, while Worker[1] remains at zero. A limit of two stops before Desk processes the reply.

### Which participant is this?

**H10. Target.** A template may declare one formal `index name`. It is an immutable `u64` holding the instance's position in its family, from zero. A singleton has index zero. It is readable in field initializers, handlers and role helpers without an effect. A handler written `from F[*] as name` binds the member index of the envelope's source as an immutable `u64` for that handler. Reject either name if it collides with a field, peer, import, parameter or visible module value.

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

The following changes authenticate the holders of [the reconstruction program](#worked-program-threshold-reconstruction). They use its import and declarations, and add `import "std/ed25519_sig.mb" as ed;`, `import "std/hmac_sha256.mb" as hmac;` and `import "std/sha256.mb" as sha;`. First the shared definitions.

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

fn signature_bytes(sig: [u8; 64]) -> bytes {
    let half = hmac::bytes32([0u8; 32]);
    let mut out = half + half;
    for i in 0u64..64u64 {
        out[i] = sig[i];
    }
    return out;
}
```

Then the replacement body of `ShareHolder`. The library sets `ok` to false only for a seed that isn't 32 bytes long, so `b` always holds the key and the signature here.

```milkybar
secret sk: [u8; 32] = random([u8; 32]);
public vk: [u8; 32] = declassify(ed::ed25519_public_key(hmac::bytes32(sk)).b, "published key");
state public share: F = dealt_share(me);

on timeout {
    let sig = ed::ed25519_sign(hmac::bytes32(sk), share_statement(me, share)).b;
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
    assert ed::ed25519_verify(hmac::bytes32(keys[j]), share_statement(j, parsed.v), signature_bytes(m.sig));
    assert !option::is_some(shares[j]);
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

**H13. Target.** A template is general in its `const` size parameters. It states their constraints in one `where` clause of M12 predicates over those parameters and module constants. All of them must hold. `where` is part of composition. Evaluate it for every instance declaration in every build and execution mode, unlike a runtime contract under F2. A protocol fixes each size with a constant expression in the source. No invocation option changes it. In a `where` clause or a type, sizes are exact integers under M12. Elsewhere in a role or verification body a size constant is a `u64` value, as M10 does for loop bounds.

Check a composition in this order. Any failure is a source or profile error that allocates no state, consumes no draw and dispatches nothing.

1. Evaluate size arguments and family sizes. Overflow or a zero family size is an error.
2. Evaluate the predicates of each `where` clause in order. A false or failed evaluation is an error at the instance declaration, related to the predicate.
3. Compare each peer family's declared size with the bound family.
4. Check the total instance count and the limits of H18 against the profile.
5. Resolve routes under H7.

For `Collector<const N: usize, const T: usize>` below, `where 1 <= T, T <= N, N <= 16` covers the threshold and also keeps every evaluation point nonzero in the 17-element field. A member at point 17 would hold the secret itself.

| Instance declaration, with five holders | Result |
|---|---|
| `Collector<5, 3>(holders = Holder)` | Accepted |
| `Collector<2 * THRESHOLD - 1, THRESHOLD>(holders = Holder)` with `THRESHOLD` 3 | Accepted, the same sizes |
| `Collector<5, 5>(holders = Holder)` | Accepted, every share is needed |
| `Collector<5, 0>(holders = Holder)` | `1 <= T` is false |
| `Collector<5, 6>(holders = Holder)` | `T <= N` is false |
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

**H15. Target.** In an event protocol `random(T)` is legal as the complete initializer of a role-level binding or of a local binding in a handler body. It is invalid in a helper, an assertion, a larger expression, a verification block or a `where` clause. The drawn value is secret. Releasing it follows E3.

A run has one ordered stream of 64-byte draw slots. Each executed draw consumes the next whole slots, only as many as hold the bytes its type needs, and derives its value from those slots alone. Setup draws come first, in the expansion order of H6 and then declaration order. Handler draws follow in dispatch order, then evaluation order within the entry. There is no stream per instance and no discarded candidate.

| Type | Value taken from the draw's slots |
|---|---|
| `bool` | Low bit of the first byte |
| Fixed integer of B ≤ 512 bits | First B/8 bytes, decoded as in R6 |
| `Bytes<N>` or `[u8; N]`, 1 ≤ N ≤ 64 | First N bytes |
| Named field | First `SIZE + 16` bytes, converted as in M22 |
| Distinct wrapper | The value for its underlying type |
| Existing group and primitive types | Their established derivation from the start of the slot |

Any other type is unsupported before execution. Draw its components separately. Every draw takes one slot, except that a field with `SIZE` above 48, or a distinct wrapper of one, takes more. With `SIZE` 66 it takes two slots and uses their first 82 bytes.

A seeded run starts one fresh `sha256-ctr-drbg-v1` stream (F7), separate from any property's. Slot k is its bytes 64k through 64k + 63. The replay record holds the generator ID and seed, or the consumed slots in order. It reveals every secret the run drew, so treat it as secret. A draw with too few recorded slots left consumes none and stops the run as an exhausted resource. Never substitute a default.

A handler that later rejects or traps keeps the slots of the draws it executed consumed. Its drawn values are discarded with its pending state and never published. Draws after the failing point were not executed and consume nothing. An unmatched event or invalid payload consumes nothing. Interpreter and VM must report the same number of consumed slots for every entry, including failed ones.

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

For the all-zero seed the first bytes of slots 0 through 4 are 44, 151, 147, 21 and 183. As other types slot 0 is `false`, 11,316 as a `u16` and 12 in the 17-element field. In the fields `Q` and `L` of M25, which differ only in byte order, it is 1,262 and 1,117.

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
| Draw slots in one entry | Static maximum, at most `max_entry_draws`, 64 bytes each. A draw counts every slot it takes under H15 |
| Dispatches | The event limit L (H8) |
| Recorded messages | At most L × the largest static send count |
| Pending deliveries in FIFO | At most the supplied events plus the recorded messages |
| Draw slots in a run | Setup slots plus L × the largest static slot count |
| Verification entries | Verification blocks × members of the named role |

| Limit | Default | Researcher | Custom profile |
|---|---:|---:|---|
| `max_entry_sends` | 4,096 | 262,144 | 1 through 262,144 |
| `max_entry_draws` | 256 | 4,096 | 1 through 4,096 |

Under the defaults a run therefore records at most 10,000 × 4,096 = 40,960,000 messages. The commit-then-reveal program below dispatches 2n² − n events for n parties. Seventy parties need 9,730 dispatches and complete under the default limit. Seventy-one need 10,011 and are incomplete.

Record the three effective limits in the nested event format of O9. The profile in `build.json` is closed and does not list them.

### Worked program: threshold reconstruction

This complete root reconstructs a secret from any T of N Shamir shares. The dealt polynomial is x² + 3x + 10 over the 17-element field, so the secret at zero is 10. It is written in the source to make the trace reproducible. A real dealer draws its coefficients. Member i holds the value at i + 1. Shares are public here because reconstruction opens them. The library module `std/option.mb` has [helpers](14b-library-reference.md#options-and-results) for `Option`, and the next program uses it too.

```milkybar
import "std/option.mb" as option;

const HOLDERS: usize = 5;
const THRESHOLD: usize = 3;

field F = 17u256;

fn filled<V, const N: usize>(slots: [Option<V>; N]) -> u64 {
    let mut n = 0u64;
    for i in 0..N {
        if option::is_some(slots[i]) {
            n = n + 1u64;
        }
    }
    return n;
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
        if option::is_some(shares[i]) {
            let mut num: F = 1;
            let mut den: F = 1;
            for j in 0..N {
                if j != i && option::is_some(shares[j]) {
                    num = num * point(j);
                    den = den * (point(j) - point(i));
                }
            }
            total = total + option::unwrap_or(shares[i], 0) * num / den;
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
    where 1 <= T, T <= N, N <= 16
{
    state public shares: [Option<F>; N] = [Option::None; N];
    state public opened: Option<F> = Option::None;

    on receive(raw: u256) from holders[*] as j {
        let parsed = F::from_u256(raw);
        assert parsed.ok;
        assert !option::is_some(shares[j]);
        set shares[j] = Option::Some(parsed.v);
        if filled(shares) == T {
            set opened = Option::Some(secret_at_zero(shares));
        }
    }
}

protocol Reconstruct {
    role Holder[HOLDERS] = ShareHolder(combiner = Combiner);
    role Combiner = Collector<HOLDERS, THRESHOLD>(holders = Holder);

    verify Combiner { assert option::is_some(opened); }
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
import "std/option.mb" as option;
import "std/sha256.mb" as sha;

const PARTIES: usize = 3;

type Commitment = distinct [u8; 32];
struct Opening { value: u8, blind: [u8; 32] }

fn filled<V, const N: usize>(slots: [Option<V>; N]) -> u64 {
    let mut n = 0u64;
    for i in 0..N {
        if option::is_some(slots[i]) {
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
    where 2 <= N, N <= 256
{
    state secret mine: u8 = 0u8;
    state secret mask: [u8; 32] = [0u8; 32];
    state public commits: [Option<Commitment>; N] = [Option::None; N];
    state public values: [Option<u8>; N] = [Option::None; N];

    on timeout {
        assert !option::is_some(commits[me]);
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
        assert !option::is_some(commits[j]);
        set commits[j] = Option::Some(c);
        if filled(commits) == N {
            set values[me] = Option::Some(open_value(mine));
            send opening(mine, mask) to group[*];
        }
    }

    on receive(o: Opening) from group[*] as j {
        assert filled(commits) == N;
        assert !option::is_some(values[j]);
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

**F3. Target.** Enumerate bounded integer domains in increasing order, booleans false then true, and tuples in declaration order with the last input varying fastest. Enumerate a fixed array in index order and a structure in declaration order, each with its last component varying fastest, and an enum in the declaration order of its alternatives and then by payload. An empty array has one value. `Bytes<N>` is enumerated as the array of its N bytes. Report any other type as unsupported before the first attempt, also inside one of these. This covers `bytes`, `Vec`, `Checked`, distinct types and opaque structures. Count the cases before starting. A domain above the case budget runs up to it and is incomplete. Count attempted and completed cases. A property-level input restriction excludes inadmissible inputs before execution. A failed function precondition inside the body is a failure, never a skipped case. A nonempty finite domain is exhaustive only after every admissible input completes successfully. Record the exact bounds. Sampling must report count and seed separately. A counterexample records the input and failing site.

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

**O1.** A request reports the strongest result actually established for each selected stage. Aggregate success requires every required stage to complete successfully. A failure preventing later stages marks them skipped with a reason. Preserve diagnostic codes and source sites. `check`, `build` and `run` decide no goal, so after a successful analysis each of them also names the protocol's goals as unchecked. See the [command contract](09d-cli.md) for selection and output.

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

**O4.** Unified `check`, `build`, `run` and `test` with `--json` use UTF-8 JSON Lines v2. The [record schema](schemas/unified-jsonl-v2.schema.json) determines object shapes. O4–O6 determine stream validity. `scan --json` is not part of this stream and keeps its [documented output](../../crates/milkybar-cli/README.md#milkybar-scan---json). Check JSON v1 is retired, and no command writes it. Human progress belongs on stderr. A usage error before a valid invocation produces no stream and exits nonzero. If `check`, `build` or `run` left goals unchecked, the `summary` record may name them in source order in `unchecked_goals` and say how to check them in `help`.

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

**O6.** Property counts are unsigned decimal strings without leading zeros except `"0"`. Require `sampling` exactly for sample mode. Require `failure_attempt` for a failing candidate. A runner records the exact bounds of an enumeration (F3) in `domain`, which lists each input with its name, its type with any label, and its first and last value. Readers accept a record without it. Excluded plus completed cannot exceed attempted. Only `sampled` and `exhaustive` are successful property outcomes. Reject duplicate object keys, unknown versions, unknown record kinds, unknown statuses, inconsistent counts and truncated streams. Readers may ignore additional object fields within v2. A breaking change requires a new integer version. Never interpret a missing summary as success.

Example **single property record** for four attempts in the `small_cap` example.

```json
{"v":2,"kind":"property","name":"small_cap","mode":"sample","outcome":"sampled","attempted":"4","excluded":"0","completed":"4","contracts":true,"reason":null,"sampling":{"id":"uniform-v1","seed":"0x0000000000000000000000000000000000000000000000000000000000000000","requested":"4"}}
```

### Persistent artifact compatibility

**O7.** New unified builds publish an immutable directory with `build.json` conforming to [milkybar-build-1](schemas/build-v1.schema.json). This outer manifest records language revision, compiler identity, root, selected entry, kind, contract mode, effective numeric profile, ISA, gas schedule and inventories of source and output bytes. A new build names the [language revision](#language-revision) `milkybar-0.1`. A reader accepts `unified-0.3` as the same revision. It does not change existing VM bytecode. The format version, language revision, ISA, gas schedule and JSONL version advance independently.

| Consumer input | Decision |
|---|---|
| `milkybar-proto-manifest-5`, or the older `milkybar-lower-manifest-2`, `milkybar-lower-manifest-3` or `milkybar-lower-map-1` | Keep the reader and validation rules. Never rewrite on read. |
| `milkybar-build-1` with supported nested formats | Validate the complete bundle before selecting its entry |
| `milkybar-event-manifest-1` or `milkybar-event-manifest-2` | Keep the reader and validation rules, except as the next row says. Never rewrite on read. |
| `milkybar-event-manifest-1` without the fields for role families, or without `fifo-v1` in `policies` | Refuse before execution. Rebuild from source. |
| Unknown format, unsupported language revision, ISA or gas schedule | Report unsupported before execution. Never fall back to another reader. |
| Missing file, duplicate path, digest mismatch or incompatible profile | Reject without executing or replacing a previously selected build |
| New producer with a different compiler version | Compiler identity alone does not determine compatibility. Validate the declared formats and limits. |

The first row covers standalone entries and nested files alike. A standalone entry is bytecode with its entry manifest and, for `milkybar-lower-manifest-3`, its map. `lower exec` reads one wherever it is, also in a directory that the retired `compile` command wrote. Such a directory holds a `milkybar-proto-manifest-5` but no `build.json`, so it is a set of standalone entries and not a build. No command has run one as a session, and `run` reports that it holds no build. The same protocol manifest is read inside a `milkybar-build-1`, also one from an earlier compiler with older entry manifests.

Builds of protocols with handlers are the one exception to keeping old readers. Preview compilers wrote two earlier layouts of `milkybar-event-manifest-1`, one before role families (H7) and one before `fifo-v1` (H8). Neither is retained. Never fill in a missing field or policy with a default.

**O8.** Sort inventories by logical UTF-8 path. Hash exact file bytes with SHA-256 and encode as 64 lowercase hex digits. `sources` includes the root, imports and embedded modules used. Source digests record provenance. Executing a complete bundle does not require the source tree. `files` covers all published payloads except `build.json`. Output paths are normalized relative paths within the bundle with no symlinks, absolute paths or parent traversal. `manifest` names exactly one inventoried protocol or entry manifest matching `kind`. Every referenced binary and sidecar must be present and verified. Reject conflicting inner and outer metadata. Validate artifacts using the existing VM verifier before execution.

**O9.** Retain current nested manifest formats only where they can represent all required semantics. No information may be discarded to squeeze an event plan into a sequential format. For an unrepresentable feature, report unsupported artifact export until a separately versioned nested format is implemented. An event protocol uses the nested format `milkybar-event-manifest-1`, which records the entry limits of H18. It has no field for a declared primitive, a threat or a goal. A protocol that declares one of them uses `milkybar-event-manifest-2`, which adds `primitives`, `goals` and `threat` and has no field for a `never` goal. Reject one that contradicts the roles, state, acceptance conditions or sources of the build. A unified build uses `milkybar-lower-manifest-4` for each entry and `milkybar-lower-map-2` for the source map that the entries of an artifact share. They record the site of every place in the code that can fail, of every rejection, of every handler and of every message that an entry of a step receives, so that a failure in a build has the site and the related sites of a run from source. They hold no source text. The build lists the map as a `source_map` file. Reject a missing or mismatched map and one that contradicts itself or the build. Two older layouts remain readable, and no command writes them now. The retired `compile` command wrote `milkybar-lower-manifest-3` with `milkybar-lower-map-1`. Its `--legacy-sidecars` flag and the retired `lower compile` command wrote `milkybar-lower-manifest-2`. Both layouts record only lines of the root. A build that contains them still runs and reports those lines. Schema changes to the closed build envelope require a new manifest version. Publication follows the [safe output plan](01a-outputs.md). A rejected build cannot change the active build.

### Project files

**O10.** A project file is JSON that conforms to [milkybar-project-1](schemas/project-v1.schema.json). It names the [language revision](#language-revision) by either of its names, and lists targets, each with a root and the entry and profile it is built with. Only `--project` selects one for a command, and a command that names a source file never looks for a project file. The language server reads `milkybar.json` in each workspace folder that the editor names, and no other. Its targets are roots, and an open document that no target loads is a root of its own. A file that the server would refuse under this rule gives no targets. Validate the whole file before reading any root. Reject a missing or unknown field, a duplicate key, a wrong type, a gas limit without the researcher profile and an empty list of targets as an invalid request under O4. Report another format or language revision as unsupported. A new field requires a new format version.

**O11.** `root` and `out` are relative to the directory of the project file, with forward slashes and without `.`, `..`, an empty part, a backslash or a colon. Imports of a root follow N1. A target name consists of ASCII letters, digits, `-` and `_`, and two names differ in more than case. A target is the same request as the explicit command with its root, entry and profile and the output directory `<out>/<name>`. It publishes the same build, which does not record the project.

**O12.** The operands name the selected targets. Without one, `check`, `test` and `build` select every target, and `run`, `audit` and `inspect` need the project to have only one. An option that the file sets is a usage error. Every other option applies to each selected target. Targets run in the order of the file, also after one failed, and each reports its own stages. The exit status is zero only if every target passed. `--json` requires exactly one selected target, because a stream has one `begin` and one `summary`.

### Changes to commands and formats

**O13.** A change to a command or a format is breaking if a consumer that followed its contract could now fail, or could read a weaker result as a stronger one. Classify the change, and choose the new version, before changing the producer. This rule decides for a surface or a change that O14 does not list. It covers commands and formats, and S4 covers the language. The compiler version says nothing about compatibility.

**O14.** Use this table for the listed surfaces. A field also counts as changed if its type or its meaning changes.

| Surface | Compatible | Breaking | For a breaking change |
|---|---|---|---|
| JSONL v2 (O4) | A new field that the schema does not require, a new diagnostic code, new message wording | A field removed, renamed or changed. A new `kind`, `command`, stage, `status`, `severity`, `mode`, `outcome` or sampler `id`, because the schema closes these lists. | A new `v` |
| `scan --json` | A new field, after it is in the [documented output](../../crates/milkybar-cli/README.md#milkybar-scan---json) | A field removed, renamed or changed. A new `verdict`, `kind` or `status`. | A new `v` |
| `build.json` (O7) | A new `language`, `isa`, `gas_schedule` or profile name, which an existing reader reports as unsupported | A field added, removed, renamed or changed, or a new `kind` | A new `format`. Keep the old reader. |
| Nested manifests and source maps (O9) | A new value that an existing reader reports as unsupported | A field added, removed, renamed or changed. Some readers ignore an unknown field, so an addition would be lost without an error. | A new `format`. Keep the old reader unless a rule names the format it drops, as O7 does for preview builds with handlers. |
| Project files (O10) and [event lists](#delivery-policies) (H8) | A new `language` in a project file, which an existing reader reports as unsupported | Any other change to the fields or their values, because both files are closed | A new `format`. Keep reading the old one. |
| Certificates | None | A change to a field or to a value that the checker pins | A new certificate version. Keep the checker of the old one. |
| Commands, flags and exit statuses | A new command or flag | A command, flag or flag value removed or renamed. An exit status with another meaning. | Refuse the old spelling as a usage error, before reading any file |

The new values that the table calls unsupported are the one exception to O13. An existing reader refuses a file with such a value, but it cannot misread it. The `format` therefore stays, as O7 allows for a language revision, ISA or gas schedule. If the schema lists the values, extend the list in the same change.

Every object of `scan --json` has its version in `v`, which is 1. A reader refuses another version and may ignore additional fields, as O6 says for v2.

**O15.** Announce every breaking change in the [changelog](../../CHANGELOG.md), and every new value that existing readers report as unsupported. Never reuse a diagnostic code for a different failure. A code that no command reports any more stays registered, and `milkybar explain` says that it is retired.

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
| C177 | Target · F3 | Run a property over `[bool; 4]`, `Option<bool>`, `Bytes<1>` and `[u256; 0]` in turn. Then run one over `[u8; 4]` with case limit 1000. Then give one an input `Vec<bool, 1>`. | Exhaustive for 16, 3, 256 and 1 cases, the first from all false to all true with the last element fastest. Incomplete after 1000 cases. Unsupported before the first attempt. |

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
| C168 | Target · E7, H18 | In a role block of a step draw a `bool`, then in `for i in 0..3` a `u8` and, if it is below 100, a `u16`, then a `u32`. Let another role draw afterwards. Repeat with an assertion that fails in the second iteration. Then bound the loop by a drawn value. | Each executed draw takes the next bytes of the stream and a skipped one takes none. The other role continues after the last executed draw, also after the rejection. The last loop is rejected with L0206 at that bound. |
| C169 | Target · R5 | Put a send in an `if` and in a `for`, inside a role block and directly in a step | Each is rejected with L0464, at the send or at the statement around it |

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
| C63 | Target · M5, M12 | Reduce 18446744073709551621 into `Residue<18446744073709551616>`, then declare `[bool; 18446744073709551616]` | Value 5. The array length is outside `usize`. |
| C64 | Target · M12 | In a function generic over N and M return a `Polynomial<T, N + M - 1>` as `Polynomial<T, M - 1 + N>`, then as `Polynomial<T, 2 * (N + M - 1) / 2>` | First accepted. Second is a type error at the definition, before any use. |
| C65 | Target · M13 | Delete the `AdditiveGroup` implementation of Element in the Schnorr program | Reject its `Module` implementation, naming the missing `AdditiveGroup` |
| C66 | Target · M14 | Beside a local trait `Show` implemented for every `Residue<M>`, implement it for `Residue<12>`. Separately write `impl<T: algebra::Ring> Show for T`. | Overlapping implementations at both sites. Then an invalid implementing type. |
| C67 | Target · M14 | Evaluate `Two::depth()`. Then add `fn deeper<U: Depth>() -> u64 { return U::depth(); }` and make the `Nest<T>` body return `deeper::<Nest<Nest<T>>>()`. Separately nest 20,000 structures that aren't generic. | Value 2. Then a resource-limit error at nesting 64, naming the instance. The structures are accepted. |
| C68 | Target · M16, M26 | Run the Schnorr program test, then replace `c * key` in `accepts` with `nonce * key` | Key 13, nonce 8, response 5, both sides 9. Then a type error at `*`. |
| C69 | Target · M16, M17 | Compare two values of an `opaque struct` that has no `Equal` implementation. Separately implement `algebra::Additive` for `u64`. | No equality on an opaque type. Then an implementation the module does not own. |
| C70 | Target · M18 | Run the extension arithmetic test, then evaluate `NotAField::one() / NotAField::from_coeffs([-4, 1])` | Coefficients [13, 7] and [0, 6], absent inverse. Then a trap at `/`. |
| C71 | Target · M19 | On Toy call `Point::new` with (4, 5), (4, 6) and (0, 0) | A point, then `None` off the curve, then `None` for a point of order 2 |
| C72 | Target · M20, M26 | Run the pairing test and enumerate `bilinear` | Both sides 26 + 23i, 121 completed cases |
| C73 | Target · M21 | Run one Schnorr session under a Ristretto255 `group` line, then with the types and generator of `std/groups/ristretto255.mb` and the same scalar values | Identical message bytes and verification. The scalars are 32 bytes, little-endian. |
| C74 | Target · M22 | Run the 257-bit modulus test. Then use a modulus M where M − 1 needs 4,097 bits under default. | x · x = 1 with a 33-byte encoding. Then a resource limit, 4,097 bits requested against 4,096. |
| C75 | Target · M23 | Add 30 and 9 modulo 35 as `Modular<256>` values, then add 30 modulo 35 to 9 modulo 33 | Value 4. Then `ModulusMismatch` with no arithmetic. |
| C76 | Target · M24 | Run the GF(256) test, invert 0x53, then invert 3 in `Binary<5>` | 0xC1 and 0xD4, then 0xCA. Then `None`, since x² + 1 = (x + 1)² over GF(2). |
| C77 | Target · M25 | Encode every value in the M25 table and deliver every rejected payload | Exact bytes. Each rejected payload rejects before the receiving computation. |
| C78 | Target · M25 | Deliver `05`, `17` and `1f` as R in the Schnorr program. Then make `Element::decode` call `member(P::reduce(wire[0]))` and deliver `1f` again. Separately send the identity of `curve::Point`. | All three reject. `1f` still rejects, since 31 reduces to 8 and re-encodes as `08`. The send rejects its entry. |
| C79 | Target · M18, M25, M26 | Run the ring-LWE test and send the ciphertext | Bits recovered, eight bytes `40 46 49 31 10 30 07 59` |
| C146 | Target · X3, X5, M3 | For each width of `iN` evaluate the minimum and maximum, then as constants and at run time minimum − 1, maximum + 1, −(minimum), minimum / −1, minimum % −1, minimum −% 1 and −1 as `uN`. Separately shift an `i8` and apply `~` to it. | The two literals are accepted and their neighbours are not. Overflow for the first four and for the cast, zero for the remainder, the maximum for `-%`. Then two type errors. |
| C147 | Target · R6, H15 | For each width of `iN` send −2, the minimum and the maximum, alone and inside a structure and an array. Then deliver the minimum, −1, 0 and the maximum, and a payload one byte short and one byte long. Separately draw `random(iN)`. | Two's complement of N/8 bytes, big-endian. Each payload of the right length yields its value, the others reject. The draw is the value of its first N/8 bytes. |
| C148 | Target · M22 | In a sequential protocol make one draw per fresh run with the all-zero seed, from the 17-element field, from `Q` and `L` of M25 and from a field modulo 2⁵²¹ − 1 | 12, 1,262 and 1,117, one slot each. The last value ends in hexadecimal `9e1a72004db61f12` and takes two slots. C100 asks the same of an event protocol. |
| C149 | Target · M22 | For the 17-element field and for one with a modulus above 256 bits evaluate `F::value`, `F::reduce` of a `u8`, a `u256` and a `UInt<1024>`, and `pow` with a `UInt<512>` exponent. Separately call `to_u256`, `F::from_u256` and `F::reduce_wide` for the wide field, and declare its modulus without a certificate. | Exact values in the interpreter and the VM. The three calls and the declaration are rejected. |
| C166 | Target · M22, E10 | For the 17-element field and for one with a modulus m above 256 bits, evaluate `F::new` of 0, m − 1, m and 2 to the power 512 plus m − 1, as every unsigned type that holds the value. Then match on `F::new` of a secret. | `Some(0)`, `Some(m − 1)`, `None` and `None` on both engines. The match is L0401. |
| C150 | Target · T6, X8 | Declare a function, a structure and a constant named `UInt`, then `Int`. Separately write `UInt` without a width as a type. | Every declaration is rejected with L0202 at the name. Then an unknown type. |
| C164 | Target · M13, M14, M15 | Call a function of a private trait that the module of a type implements, once from that module and once from an importer. Implement a trait without a label that it declares. Implement a trait for `[u8; 3]`. | The importer has no such function. Another signature. An invalid implementing type. |
| C165 | Target · M17, M25 | From another module construct an `opaque struct`, read a field and assign to one. Send one without `Codec`. Sample a property over one. | Private at each site. No encoding. Unsupported sampling. |

### Primitives

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C130 | Target · Y1, Y3 | Run `hash("vector-v1", b"abc", b"\x01\x02")` under the first three suites of Y1. Add `hash H = sha256;` beside each `group` line and call `H.hash`. | The three digests in Y3. The added line changes nothing. |
| C131 | Target · Y1, Y2 | Separately call `hash` with an empty tag, without an operand, with `true`, with a second string, and with a `[u8; 2]`. Declare `hash H = sha3_256;`, then two `hash` lines. | Seven errors, each at the argument, call or declaration at fault |
| C132 | Target · Y2, Y3 | Join the two operands of C130 with `++`. Separately hash an `M.Key` and a `Bytes<32>` with the same bytes. | `3274a14e…a6e688` under Ristretto255. Then equal digests. |
| C133 | Target · Y4 | Run `hash_scalar("vector-v1", 1, G)` under both groups | The two scalars in Y4 |
| C134 | Target · Y2 | Call `hash_scalar` without a `group` line, call `H.hash_scalar`, call `hash_scalar` in a function, and reach `hash` from a root test through a function | Four errors, no digest |
| C135 | Target · Y5 | Declare two `mac` lines `M` and `N`. Pass an `M.Key` to `N.mac`, bind an `M.Key` as `Bytes<32>`, slice it, use `b"0123456789ab"` as an `E.Nonce`, and draw an `M.Tag`. | Five type errors at the use |
| C136 | Target · Y6 | Encrypt from client to server under a `psk` of type `E.Key`. Then list one role, an unknown role, the type `K.Prk`, and a role that already binds the name. | The server decrypts and the key is on no channel. Then four errors at the declaration or binding. |
| C137 | Target · Y7, Y8 | Run Channel | The six values in Y7 and `plain` equal to the message |
| C138 | Target · Y7 | Expand into `Scalar`, into `M.Tag`, without an annotation, and into `Bytes<16>`. Pass a `Scalar` as the salt. | Three errors. Then the first 16 bytes of the `Bytes<32>` output, or unsupported at the annotation. Then an error at the salt. |
| C139 | Target · Y8 | Encrypt twice with one nonce binding in a block and scan a secrecy goal for the plaintext | Warning M0502 at the second nonce, `UNKNOWN` |
| C140 | Target · Y8, V1 | In Channel change the `ad` of `dec`. In the exchange of C136 flip one bit of the delivered ciphertext. Separately encrypt the scalar 1 and decrypt it as `Bytes<32>` in a protocol with a group | The role rejects at `dec` each time. The result is not bound, nothing later in that role runs and the run fails. |
| C141 | Target · Y9 | Sign and verify the Y9 message under both schemes, then verify with `b"dh"` in place of `"dh"`, without `assert` | The four values in Y9 and true. Then false with no rejection. |
| C142 | Target · Y10 | Run the Y10 exchange, then deliver 32 zero bytes as the ciphertext | The values in Y10 and equal keys. Then `decaps` rejects the entry. |
| C143 | Target · Y11, O1, O2 | `check`, `run` and `scan` a protocol with `ml_kem_768`, then one with `ecdsa_secp256k1`, then one that declares ECDSA without using it | `check` passes. `run` reports M1001 at the scheme, `lower` unsupported, later stages skipped and a nonzero exit. No ECDSA goal is `HOLDS`. |
| C144 | Target · Y12 | With `n` = 258, evaluate `be_bytes(n)`, `hash("vector-v1", n)` and `hash("vector-v1", be_bytes(n))`. Separately write `n + 2`, `1 + n`, `be_bytes(5)` and a `u64` bound to `n`. Declare a `Counter` in a protocol without a group. | `0000000000000102`, then the two digests in Y12. Four type errors. The declaration is valid. |
| C145 | Target · Y12, V1 | Deliver a forged `ct` to Receiver at `seen` = 0, then a genuine one in the next session. Separately evaluate `c + 1` at 2⁶⁴ − 1. | `seen` stays 0, then becomes 1. The last entry rejects with no commit and no wraparound. |

### Coverage and diagnostics

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C37 | Target · F4 | Run bounded_square with budgets 16 and 256 | Incomplete, then exhaustive with 16 completed and 240 excluded |
| C38 | Target · F4 | Remove the filter from bounded_square | First failing input is 16 at multiplication |
| C39 | Target · F5 | Run additive_identity for F | 17 completed cases for this field |
| C40 | Target · H4 | Replay the four Worker events in order | Outputs 1, 1, 2, then rejection with count 2 |
| C41 | Target · T4 | Remove the Declined match arm | Non-exhaustive match naming the missing variant |
| C42 | Target · O3 | Pass a two-coordinate argument to the three-column example across a module boundary | Primary argument site, related matrix declaration, both dimensions |
| C170 | Target · O3, V2, V3, F2 | Through a function of the root, call an imported function that traps, that rejects, that breaks a contract, that runs out of memory and that runs out of gas. Do it in a test, a property, a step and both kinds of `verify`. | The site in the imported function relates every call that was open, innermost first, on the interpreter and the VM. Sites that were related before come first and no site is listed twice. Out of memory keeps each engine's own site (V3), the statement on the VM and the expression in the interpreter, with the same related calls. Out of gas has the site of the test or entry and no call. |
| C171 | Target · O3, T2 | Across a module boundary use a value of one field, structure, array of a field and `Option` of a field as another. Then pass a `u64` for a `u8`. | Each of the first four relates both declarations once, in their own file. A built-in type relates none. |
| C160 | Target · T2, R6 | Send `None` and `Some(7)` as `Option<u8>`, then `Ok(7)` and `Err(258)` as `Result<u8, u16>`. Deliver the index 2 for each type. | `00 00 00 00`, `00 00 00 01 07`, `00 00 00 00 07` and `00 00 00 01 01 02`. Index 2 rejects. |
| C162 | Target · T5 | Push two values to an empty `Vec<T, 2>`, then a third. Call `get` and index at the last element and at the length. Push to a `Vec<T, 0>`. | The third push gives `Err(CapacityError::Full)` and its input is unchanged. `get` gives the last element, then `None`. Indexing gives the last element, then traps. The last push gives the same error. |
| C163 | Target · T5, R6 | Send an empty `Vec<u16, 3>` and one with 258 and 7. Then deliver a count of 4, a count of 2 with one and a half elements, and a byte after the last element. | `00 00 00 00` and `00 00 00 02 01 02 00 07`. The other three reject before the receiver computes. |

### Source text cases

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C161 | Preview · L1, L2 | Put a carriage return without a line feed in a comment, between tokens, in a string and a byte literal, at the end of the file, before CRLF and in an imported file. Then end every line of A1 with CRLF. | Each is rejected at that byte, with its file, line and column. The CRLF file has the outcomes of A1. |

### Project file cases

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C151 | Preview · O10 | Put an invalid `milkybar.json` next to a root and run every command on the root | Output and exit status as without the file |
| C152 | Preview · O11 | Build targets with and without a profile, two of them with the same entry name, then run the explicit commands | The same build names and bytes. Every build exists. |
| C153 | Preview · O10 | Add an unknown field at each level, repeat a key, omit each required field, list no targets and give the default profile a gas limit | Each is refused with the field or position, without a stream |
| C154 | Preview · O10 | Name another format, then another language revision. Then name the revision `milkybar-0.1` and `unified-0.3` in turn. | The first two are unsupported, distinct from an invalid file. The last two give the same output and build. |
| C155 | Preview · O11 | Use absolute, climbing, backslash and colon paths. Run a valid project from another directory. | Refused. The result does not depend on the current directory. |
| C156 | Preview · O11 | Name two targets `cap` and `Cap`, one `a/b` and one with an empty name | Refused in each case |
| C157 | Preview · O12 | Give a project command `--profile`, then a sampling request | Usage error. Then every target samples with that seed. |
| C158 | Preview · O12, O5 | Put a type error in the first of three targets. Then test a target without tests. | The other two complete and the exit status is 1. The `test` stage fails. |
| C159 | Preview · O12, O4 | Pass `--json` with two selected targets, then with one | Usage error without a stream. Then the stream of the explicit command. |
| C167 | Preview · O10 | Start the language server in a folder whose `milkybar.json` lists a target that is not open. Then make the file invalid, then remove it. | The target shows the findings of `check`. Then the refusal is shown and no target is checked. Then only open documents are roots. |

### Labels, built-ins and buffers

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C90 | Target · E9 | Label a `let`, a parameter, a result, a field and an array element. Then label a constant, a cast target, `Checked<secret u64>` and `()`, and write `secret [public u8; 2]`. Name a parameter `secret`. | The first five are accepted. Each of the next five is rejected with L0411. The name is accepted. |
| C91 | Target · E10 | Put a secret operand at every sink of E10, once directly and once through an imported function. Run `same` and each change to it. | The listed code directly, L0402 at the call through the function. `same` gives one release and no error. |
| C92 | Target · E10 | Store a secret in one field of a structure and in one array element, then branch on the other field and the other element. Branch in a loop on a variable that the same loop later sets to a secret. Assign a secret to a `public` variable after an inner block declares the same name. | The field is accepted. The element and the loop variable are L0401. The assignment is L0409. |
| C93 | Target · E11 | Release a structure with a `secret` field and branch on the field. Release the field instead. Omit the reason, use `""`, release a constant expression and release inside a constant. | L0401, then accepted. L0410 twice, a warning L0412, then rejected. |
| C94 | Target · E10, E12 | Import `std/prims.mb` and pass a secret scalar to `prim_sw_smul_vt`, then to `prim_sw_smul`. Separately import a function that releases its argument and audit the root. | L0407 at the first call. The second is accepted. The audit lists the release in the imported file. |
| C95 | Target · X7 | Run the built-in results test in the interpreter and the VM. Evaluate `select(true, 1u64, 1u64 / z)` with z = 0. Branch on the `ok` of a `checked_add` with a secret operand. | The test passes in both. Division by zero. L0401. |
| C96 | Target · X8, N2, N5 | Declare a function `len`, then `select`, in the root, in an imported module and as a role helper, without calling it. Name an alias `len` and a structure `Checked`. Name a local `select` and call `select(true, 1u64, select)`. | Every declaration is rejected with L0202 at its own site. The local is accepted and the call returns 1. |
| C97 | Target · X9 | In the 17-element field evaluate `sqrt(2)`, `sqrt(3)`, `try_inv(0)`, `inv(0)` and `F::from_u256(17u256)`. For modulus 3329 evaluate `to_be_bytes(258)` and `to_le_bytes(258)`. Call `inv` on a secret. | 6 with `ok` true, then `ok` false and 0 twice, then a trap, then `ok` false and 0. `[1, 2]` and `[2, 1]`. L0427. |
| C98 | Target · X11, X12 | Run the frames test and each change to it. Index with the `u256` value 2⁶⁴. Copy a buffer, take a slice of it and change the copy. | The listed observations in the interpreter and the VM. Index out of bounds. The original and the slice keep their bytes. |
| C99 | Target · L4, X10 | Use `b"abc"` where `bytes`, `[u8; 3]`, `Bytes<3>` and `[u8; 2]` are expected. Slice a `[u8; 3]`, join a `bytes` with a `[u8; 3]` and put a `bytes` in a message. | The first three are accepted. All others are type errors before execution. |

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
| C60 | Preview · O7 | Read a valid older entry artifact using its existing command | Same outcome, no rewritten bytes |
| C61 | Preview · O8 | Change one byte of an inventoried payload | Reject before execution and preserve the active build |
| C62 | Preview · O9 | Supply an unknown bundle version containing a familiar inner manifest | Unsupported bundle, no fallback |
| C172 | Target · V2, V3, O1, O3, O9 | Build and run a trap in a step, in setup and in `verify` without a role, a false assertion, a value without an encoding and a blocked role. Repeat in an imported module, in `std/`, in the implementation of an operator and in a false contract. | The code, status, message, site, related sites and transcript of a run from source with the same seed. Paths are those in `sources`. |
| C173 | Target · O8 | Delete the sources of a build that fails, then put other files in their place | The same report each time, without a line of code |
| C174 | Target · O7, O9 | Run a build with `milkybar-lower-manifest-3` and `milkybar-lower-map-1`, then one with `milkybar-lower-manifest-2`. Run `lower exec` on an entry of each and of a new build. | The outcome is the same. The older builds report lines of the root as before, and no file changes. |
| C175 | Target · O8, O9 | With valid digests give a map a source that the build does not list, an index past the end of its list, an end before its start, a line or column 0 and a position out of order or outside every function | Reject before execution |
| C176 | Target · O8, V3 | Build one program twice, then add a file that `build.json` does not list | Both builds have one name, and the build runs as before |
| C80 | Target · H10, H11 | In Reconstruct, forge `Holder[4]` with share 0 after genuine shares 14 from 0 and 11 from 2. Repeat with the H11 changes, genuine signatures and 64 zero signature bytes on the forgery. | First binds index 4 and opens 4. Second rejects the forgery at the signature check with slot 4 empty. |
| C81 | Target · H7, H12 | Send one timeout to `Node[1]` in Notice in both policies. Add `assert false;` after the send. Separately deliver from `Node[1]` to itself. | Outputs to 0, 2, 3 in order. One dispatch in replay, four in FIFO. No output after the failed assertion. The self delivery is unmatched. |
| C82 | Target · H5, H13 | Instantiate `Collector` for five holders with thresholds 0, 1, 5 and 6, then with N = 4 | 1 and 5 accepted. 0 fails `1 <= T`, 6 fails `T <= N` and 4 fails the peer family size, all before allocation or draws. |
| C83 | Target · H14 | Deliver 7 then 8 from member 1 to an empty three-slot array, with asserting and tolerating handlers | Asserting handler rejects the second. Tolerating handler commits it. Slots are None, 7, None in both. |
| C84 | Target · E6, E7, H15 | Run Sampler with the all-zero seed on true, true, false, then on false, true, true | Five slots consumed, `kept` 2, `last` 21. Then one slot consumed, `kept` 0, run stopped. |
| C100 | Target · M22, H15 | In an event protocol make one draw per fresh run with the all-zero seed, from the 17-element field, from `Q` and `L` of M25 and from a field modulo 2⁵²¹ − 1 | 12, 1,262 and 1,117, one slot each. The last value ends in hexadecimal `9e1a72004db61f12` and takes two slots. |
| C85 | Target · H16 | Run CommitReveal in FIFO with limits 15 and 14, then supply the replay in which the adversary opens 9 and 5 | Accepting. Incomplete with nobody accepting. Complete with only `Party[1]` accepting. |
| C86 | Target · H17 | Add a step to Pool | Reject the Worker instance declaration and relate the step |
| C87 | Target · H18 | Compose CommitReveal under custom profiles with `max_entry_sends` 3 and 4. Run 70 and 71 parties in FIFO at the default event limit. | 3 is rejected with required capacity 4, and 4 is accepted. Complete in 9,730 dispatches, then incomplete at 10,000. |
| C88 | Target · H10, H14, H16 | Run Reconstruct in FIFO with timeouts to holders 0, 2 and 4. Separately replay shares from 0, 2, 2 and 4. | Six dispatches, `opened` 10, accepting. The duplicate stops the replay at dispatch 3 with two shares and `opened` None. |
| C89 | Target · H12, H14–H16 | Run CommitReveal in FIFO with the all-zero seed. Separately replay an opening before the last commitment, then one with value 10 against a commitment to 9. | Values 44, 147, 183 after 15 dispatches. Both replays stop at the opening, at dispatches 3 and 4, and never record the opened value. |

### Protocol secrecy

Each code in C101–C107 is expected at the site given in K1 and with no other diagnostic, unless stated otherwise.

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C101 | Target · E3, K1 | Send without `reveal` a secret, the product of a secret and a received point, `k + x - (k + 0)`, `2 * k + x`, and `k + 2 * j` for nonces k and j. Separately write `public y = x;`. | M0501 each time, at the sent name and at `x` |
| C102 | Target · E3, K1 | After sending `k + x`, send in separate programs a `let` copy of it, `k + 2 * x` and `hash("t", x, k)`. Separately send two commitments blinded by `k`, and a commitment after `reveal` of `k`. | M0502 at the later name each time |
| C103 | Target · E3, K1 | Declare `k` in the role and send `k + x` under `sessions` 2, then 1. Repeat with `k` declared in the step. | M0502 at the sent name for the first program only |
| C104 | Target · E3, K1 | `reveal` k after sending `k + x`. In separate programs `reveal` the values `x * k`, `k == x` and `hash("t", k)`. Then send `hash("t", x, k, j + 0)` and `reveal` k. | M0503 each time, at the name after `reveal` |
| C105 | Target · E3, K1 | `nonce k = 5;`, `let r = random(Scalar) + 1;`, `assert random(Scalar) == a;`, and a draw as an argument of a function | M0504 at the binding, the initializer, the asserted expression and the draw |
| C106 | Target · E3, K1 | With `secret x = 5;` compute `x * G` in a role block and do not send it. Repeat with `x` drawn, with `-x` for a drawn x, with `x + 1` for a drawn x, and with `x = 5` inside an assertion. | M0506 at the product for the first and the fourth |
| C107 | Target · E3, K1 | `reveal` a hash of `x` alone. Send a commitment to x and y, then `reveal` its nonce and `x`. `reveal` a masked value. Encrypt twice with one AEAD nonce in a block, then in two blocks. | Warnings M0507 at the hash, M0508 at the nonce, M0509 at the value, M0502 at the second use, then none |
| C108 | Target · K1 | Send `s = k + x` and `t = k + 2 * x` to Bob, then `t` to Carol, then let Bob compute with `t` and send the result. Separately call `fn pk(s: Scalar) -> Point { return s * G; }` for two secrets that are not drawn. | M0502 at each send of `t` and nothing for Bob. One M0506, in `pk`. |
| C109 | Target · E3, K2 | Screen and its seven changes | As listed in K2 |
| C110 | Target · K2 | Send `n = pick(x == limit)` without `reveal`, for a secret x and `fn pick(flag: bool) -> u64 { let mut n = 0u64; if declassify(flag, "test") { n = 1u64; } return n; }`. Repeat with `limit == limit`. Separately declare a `nonce` in a branch of a role block. | M0501 at `n`. Then no M05xx code. Then unsupported at the `nonce`. |

### Protocol shapes

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C111 | Target · R7 | Run DiffieHellman, then with `!=` in the global block, then with a failing assertion in Bob's `derive` block. Separately let a role fail that the block does not name. | Passes. Fails at the global assertion. Global assertion not run. Global assertion passes and the run fails. |
| C112 | Target · R7, R8 | In DiffieHellman use a bare `left` in the global block, `Alice.missing`, `Alice.a` in Bob's `derive` block, and `Alice.left` in `verify Alice`. Separately add `goal agreement Alice accepts with Bob on { B };`. | Unknown name twice, `Role.name` not allowed twice, then no acceptance condition for Alice (M0802) |
| C113 | Target · R9 | Convert `generator_basis_sum_leak`, `corrupt_goal` and `unsupported_goals`, which have no steps. Check, run and scan them. | Accepted. The runs succeed without a message. `VIOLATED`, `VACUOUS`, and two times `UNSUPPORTED`. |
| C114 | Target · R9 | Convert `vacuous_empty_verify`, `vacuous_verify_tautology`, `vacuous_verify_commuted_tautology`, `vacuous_verify` and `vacuous_corrupt_goal`. Then remove the empty block from the first. | Four times `VIOLATED`, then `VACUOUS` for both goals. Without the block, M0802. |

### Protocol goals

Verdicts are those of `scan`. Where a case expects `UNKNOWN`, a better analysis may decide the goal unless J2 or J10 requires `UNKNOWN`.

| ID | Scope and rule | Input or change | Expected observation |
|---|---|---|---|
| C115 | Target · J1 | In Login write `goal privacy Prover.x;`, `goal secrecy Prover.x healing;`, `goal secrecy Prover.x after step commit;`, a setting `quantum;`, and a second `threat` block. Put a goal before a step. Name a role value `goal`. | M0106, M0101 twice, M0105, M0104, a syntax error. The name is accepted. |
| C116 | Target · J1 | Give Prover 0, then 9 sessions. Give it a count twice. Write `network active; network passive;`. Repeat `corrupt Verifier;`. | M0105 four times, at the count, the count, the second name and the second setting. The repetition is accepted. |
| C117 | Target · J3 | Name an unknown role, an unknown step and a value that the role never holds, once in the threat block and once in a goal. Use the generator as `Prover.G`. | M0304 at each name, from `check` |
| C118 | Target · J3 | In Login remove the `verify` block. Separately write `goal agreement Verifier accepts with Verifier on { X };` and `goal soundness Verifier accepts => knows Verifier.c;`. Let both roles hold a `w`, a `Scalar` in one and a `Point` in the other, and list it. | M0802 for both goals at Verifier, M0802 at the second Verifier twice, M0401 at `w`, all from `check` |
| C119 | Target · J2, J4–J7 | Login and its nine changes | The verdicts in J7 |
| C120 | Target · J2, J4 | In a step of a role draw `public p` and `let q`, and send neither. State secrecy of p, of q, and of a role-level secret with `forward`. | `VIOLATED` with the warning M0803, `HOLDS`, `VIOLATED` |
| C121 | Target · J5 | Notice, then with `non_injective`. Let V accept twice where P has one session and every role two in the engine. | `VIOLATED` by replay, then no `VIOLATED`. No `HOLDS` for the last. |
| C122 | Target · J6 | `goal zero_knowledge Prover.x;` and `goal never { Prover.x == Verifier.c };` in Login. Then use a bare `x`, `random(Scalar)` and a value that is not a `bool` in `never`. | `UNSUPPORTED` twice, and the other goals keep their verdicts. Then three errors from `check`. |
| C123 | Target · J2, K1 | Send `k + x` for a nonce k declared in role P, under `threat { sessions V = 2; }`, then without the block | M0502 at the sent name, then no diagnostic |
| C124 | Target · J7, O2 | Run Login with the all-zero seed, then without its threat block and goals. Scan the second program. | Identical runs. No verdict and no success from `scan`. |
| C125 | Target · J8 | Convert `timed/corrupt_after`. In a protocol with two sessions and a passive network let B draw z in the step after s, then use `corrupt B after step s;` and `leak B.z after step s;` separately. | `VIOLATED`, `HOLDS`, `HOLDS`, `VACUOUS`. Secrecy of z is `HOLDS`, then `VIOLATED`. |
| C126 | Target · J8, J9 | Rekey and its three changes. Convert `timed/forward_secrecy` and `timed/healing`. | The verdicts in J10. Then `HOLDS`, `HOLDS`, `VIOLATED` and `HOLDS`, `VIOLATED`. |
| C127 | Target · J3, J9 | In Rekey write `healing after step second` for `Alice.new`, and `healing after step first` for `Alice.x1` | M0802 at the value each time, from `check` |
| C128 | Target · J10 | On an active network A sends one draw in s0 and one in s1, and draws an unsent t in s0. State secrecy of t with `forward`, `forward after step s0` and `forward after step s1`. Repeat the second goal with a passive network. | `HOLDS`, `UNKNOWN`, `HOLDS`, then `HOLDS` |
| C129 | Target · J10, J7, O9 | Scan Rekey with two interleaved sessions on an active network. Build Rekey with a nested format that has no field for a timed goal. | Both `healing` goals are `UNKNOWN`. The build is unsupported at the first timed goal and publishes nothing. |

## Draft 0.3 decisions

| Area | Decision | Rules | Cases |
|---|---|---|---|
| Module labels, built-ins and buffers | Labels outside type identity, sinks checked through every call, releases listed by `audit`, reserved built-in names, buffers as values without implicit conversion | [E9–E12](#secrecy-labels), [X7–X9](#built-in-functions) and [X10–X12](#byte-buffers) | C90–C99 |
| Numeric precision | Fixed compile-time widths with profile limits and one execution budget | [T6–T8](#wide-integers) | C43–C46, C150 |
| Role composition | Static families, named peers, replay by default and opt-in FIFO | [H5–H9](#role-families-and-composition) | C47–C52 |
| Sampling | Explicit uniform sampling with replacement, versioned replay and counted exclusions | [F6–F8](#reproducible-sampling) | C53–C56 |
| Interchange | JSONL v2 for unified commands, build manifest v1 for new bundles, readers for older artifacts retained | [O4–O6](#unified-diagnostic-stream) and [O7–O9](#persistent-artifact-compatibility) | C57–C62, C172–C176 |
| Algebra | Constant parameters compared by normal form, traits with static dispatch, operators through interfaces, one canonical encoding per type | [M12–M26](#constant-parameters) | C63–C79, C148, C149, C166 |
| Many-party protocols | Own and sender indices, sends to a family, sizes fixed in the source, ordered draw slots and acceptance by `verify` | [H10–H18](#which-participant-is-this) | C80–C89, C100 |

These decisions date from draft 0.3. The [release criteria](10-release.md) track what is left.
