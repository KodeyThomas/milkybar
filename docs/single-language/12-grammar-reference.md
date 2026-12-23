# 12 · Grammar reference

[Plan](README.md) / [Known limitations](12a-known-limitations.md) / [Specification](SPEC.md)

This page lists the syntax that the unified frontend accepts today. The [specification](SPEC.md) says what a program means, and the [CLI reference](../../crates/milkybar-cli/README.md#unified-language-preview---unified) describes the commands. Until the [default switch](10-release.md#default-switch) every command needs `--unified`.

A program that fits this grammar can still be rejected by a later check, or be valid and [unsupported](12a-known-limitations.md). The grammar of [G1](SPEC.md#grammar) is the smaller Preview subset. Where the specification has more syntax than this page, the difference is a [listed limitation](12a-known-limitations.md#language).

To learn the language, start with the [tutorials](../tutorials/README.md). Complete programs are in [examples/unified](../../examples/unified).

## Notation

The notation is that of [G1](SPEC.md#grammar). Quoted text is literal, a comma joins parts, `{ }` repeats zero or more times, `[ ]` marks an optional part and `|` separates alternatives. These productions are defined in the specification and accepted as written there:

| Productions | Rule |
|---|---|
| `generics`, `where`, `typeArgs`, `constSum`, `path` | [M12](SPEC.md#constant-parameters) |
| `structure`, `trait`, `impl`, `bounds` | [M13](SPEC.md#traits-and-associated-items) |
| `template`, `instance`, `source`, `send`, `update`, `setupImport` | [H5](SPEC.md#role-families-and-composition) |
| `threat`, `goal` | [J1](SPEC.md#declaring-a-threat-and-a-goal) |

## Tokens

| Token | Form | Rules |
|---|---|---|
| Identifier `id` | `[A-Za-z_][A-Za-z0-9_]*` | [L1](SPEC.md#source) |
| Comment | `//` to the end of the line. There are no block comments. | L1 |
| Line break | A line feed or CRLF. A carriage return alone is an error. | L2, C161 |
| Integer | Decimal, `0b` binary or `0x` hexadecimal, with single `_` between digits. An optional suffix from `u8` to `u256` or `i8` to `i256` follows directly. | [L3](SPEC.md#source), [X3](SPEC.md#expressions) |
| Hexadecimal integer | Needs a suffix. Without one, `0x41` could be an integer or bytes and is an error. | L3 |
| String | `"..."` on one line, with the escapes `\"` and `\\` | L3 |
| Byte literal `bytes` | `b"..."` with printable ASCII and the escapes `\"`, `\\`, `\n`, `\t` and `\xNN` | L3, [L4](SPEC.md#literal-decisions) |

A string is not a value. It can be a test name, an import path, the reason of a `declassify`, the tag of a hash, or an operand of a [declared primitive](SPEC.md#declared-primitives) where its rule allows one.

### Reserved words

`import`, `as`, `pub`, `fn`, `bool`, `return`, `test`, `let`, `assert`, `true`, `false` and `Self` cannot be declared as names. All other words, such as `role`, `if` and `match`, are keywords only in their place.

- The [built-in functions](SPEC.md#built-in-functions) and the types `Checked`, `UInt` and `Int` cannot be redefined by a module or a role helper (X8, C96).
- `hash`, `hash_scalar` and `be_bytes` are reserved in a protocol and in the functions of its module ([Y2](SPEC.md#hashes)).

## Modules

```ebnf
module      = { import }, { item } ;
import      = "import", string, "as", id, ";" ;
item        = [ "pub" ], ( function | alias | enum | constant | fieldDecl )
            | structure | trait | template
            | impl | test | property | protocol ;

alias       = "type", id, "=", [ "distinct" ], type, ";" ;
enum        = "enum", id, [ generics ], [ where ],
              "{", variant, { ",", variant }, [ "," ], "}" ;
variant     = id, [ "(", type, { ",", type }, ")" ] ;
constant    = ( "const" | "table" ), id, ":", type, "=", expr, ";" ;

fieldDecl   = "field", id, "=", expr, [ certificate ],
              [ "encoding", ( "big_endian" | "little_endian" ) ], ";" ;
certificate = "by", "{", [ factor, { ",", factor }, [ "," ] ], "}" ;
factor      = postfix, [ "^", integer ], ":", postfix, [ certificate ] ;

function    = "fn", id, [ generics ], "(", [ params ], ")", [ "->", type ],
              [ where ], contract, block ;
params      = id, ":", type, { ",", id, ":", type } ;
contract    = { "requires", expr }, { "ensures", expr } ;

test        = "test", string, block ;
property    = "property", id, "(", [ params ], ")", [ "where", expr ], block ;
```

- Imports come first. A module has at most one protocol ([N1, N2](SPEC.md#names)).
- `structure`, `trait` and `template` include their own optional `pub`. An `impl`, a `test`, a `property` and a `protocol` have none.
- A function without `->` returns nothing. Do not write `-> ()`.
- The body of a test or a property contains at least one `assert`, possibly in a nested block.
- The `where` of a property is an ordinary `bool` expression ([F4](SPEC.md#choose-the-scope-of-a-claim)). Every other `where` compares constant expressions (M12).
- Parameters and arguments have no trailing comma.

## Types

```ebnf
type = [ "secret" | "public" ], ( path, [ typeArgs ] | "[", type, ";", constSum, "]" )
     | id, ".", id ;
```

The last form names a type of a declared primitive, such as `S.Sk`, and is legal only in a protocol.

| Types | Rules |
|---|---|
| `bool`, `u8` to `u256`, `i8` to `i256` | [T1, T2](SPEC.md#types) |
| `UInt<B>`, `Int<B>` | [T6](SPEC.md#wide-integers) |
| `[T; N]`, `bytes`, `Bytes<N>` | T2, [X10](SPEC.md#byte-buffers) |
| Declared aliases, distinct types, structures, enums and fields | T2, [T4](SPEC.md#constructing-and-inspecting-values) |
| `Option<T>`, `Result<T, E>`, `Vec<T, N>`, `CapacityError` | T2, T5 |
| `Checked<T>` | [X7](SPEC.md#built-in-functions) |
| `Scalar`, `Point` in a module with a `group` line, or `g::Scalar` after an import of `std/groups/` | [M21](SPEC.md#legacy-group-declarations) |
| `Counter`, only in a protocol | [Y12](SPEC.md#counters) |

Labels belong to the positions of [E9](SPEC.md#secrecy-labels). In a role of a protocol with steps, write `secret name = value;` instead of a label in the type.

## Statements

```ebnf
block     = "{", { statement }, "}" ;
statement = block | binding | assign | assert | if | for | return | callStmt
          | update | send ;
binding   = "let", [ "mut" ], id, [ ":", type ], "=", ( expr | draw ), ";" ;
draw      = "random", "(", type, ")" ;
assign    = place, "=", expr, ";" ;
place     = id, { ".", id | "[", expr, "]" } ;
assert    = "assert", expr, ";" ;
if        = "if", expr, block, [ "else", ( if | block ) ] ;
for       = "for", id, "in", expr, "..", expr, block ;
return    = "return", [ expr ], ";" ;
callStmt  = call, ";" ;
```

| Form | Legal in |
|---|---|
| `return` | Functions and role helpers |
| `draw` | Role bodies, step blocks and handlers, not with `mut` ([E7](SPEC.md#stateful-helpers), [H15](SPEC.md#draws-in-handlers)) |
| `update`, as in `set name = value;` | Step blocks and handlers. A helper with `effects(state)` writes `name = value;` ([E5](SPEC.md#stateful-helpers)). |
| `send`, as in `send value to Role;` | Handlers ([H12](SPEC.md#sending-to-a-family)) |

## Expressions

```ebnf
expr       = and, { "||", and } ;
and        = equality, { "&&", equality } ;
equality   = order, { ( "==" | "!=" ), order } ;
order      = bitOr, { ( "<" | "<=" | ">" | ">=" ), bitOr } ;
bitOr      = bitXor, { "|", bitXor } ;
bitXor     = bitAnd, { "^", bitAnd } ;
bitAnd     = shift, { "&", shift } ;
shift      = sum, { ( "<<" | ">>" ), sum } ;
sum        = product, { ( "+" | "-" | "+%" | "-%" | "++" ), product } ;
product    = cast, { ( "*" | "/" | "%" | "*%" ), cast } ;
cast       = unary, { "as", castType } ;
castType   = id | ( "UInt" | "Int" ), "<", constSum, ">" ;
unary      = ( "!" | "~" | "-" ), unary | postfix ;
postfix    = primary, { ".", id | "[", expr, "]" | "[", expr, "..", expr, "]" } ;
primary    = integer | bytes | "true" | "false" | path | call | release
           | literal | array | match | "(", expr, ")" ;

call       = ( path, [ "::", typeArgs ] | id, ".", id ), "(", [ args ], ")" ;
args       = arg, { ",", arg } ;
arg        = expr | string ;
release    = "declassify", "(", expr, ",", string, ")" ;
literal    = path, "{", [ entry, { ",", entry }, [ "," ] ], "}" ;
entry      = id, ":", expr ;
array      = "[", [ expr, { ",", expr }, [ "," ] ], "]"
           | "[", expr, ";", constSum, "]" ;
match      = "match", expr, "{", arm, { ",", arm }, [ "," ], "}" ;
arm        = path, "::", id, [ "(", id, { ",", id }, ")" ], "=>", expr ;
```

The productions run from the loosest operator to the tightest, as in the table of [X2](SPEC.md#expressions). Binary operators associate left.

- **Structure literals in headers.** In the condition of an `if`, the bounds of a `for`, the subject of a `match`, a `where` and a contract, a name before `{` is a value. Put a structure literal there in parentheses.
- **`match` is an expression.** Each arm names a variant and gives a value. There is no wildcard and no arm with a block (T4).
- **Type arguments of a call** follow `::`, as in `sum::<F, 3>(xs)` ([M15](SPEC.md#calls-to-generic-functions)).
- **`id.id(...)`** calls an operation of a declared primitive or hash, as in `S.sign(sk, x)`. Values have no methods.
- **Slices** need both bounds.
- **Operators on library types** call the interfaces of [M16](SPEC.md#operators-on-user-types).

## Protocols

```ebnf
protocol    = "protocol", id, "{", { algorithm }, ( sequential | events ),
              [ threat ], { goal }, "}" ;

algorithm   = "group", ( id, "=", id, [ suite ] | id, suite ), ";"
            | "hash", id, "=", id, ";"
            | ( "mac" | "kdf" | "aead" | "sig" | "kem" ), id, "=", id, ";"
            | "psk", id, ":", type, "shared", id, ",", id, { ",", id }, ";" ;
suite       = "encoding", id, "hash", id ;

helper      = "fn", id, "(", [ params ], ")", [ "->", type ],
              [ "effects", "(", effect, [ ",", effect ], ")" ], block ;
effect      = "state" | "time" ;
```

The parts come in this order: algorithms, roles, steps, verification, threat, goals. A protocol has steps or handlers, never both ([H1](SPEC.md#events)). The schemes behind each algorithm word are listed in [Y1](SPEC.md#hashes) and [Y5](SPEC.md#declared-primitives) and the groups in [M21](SPEC.md#legacy-group-declarations).

### With steps

```ebnf
sequential  = role, { role }, { step }, { verify } ;
role        = "role", id, "{", { roleItem }, "}" ;
roleItem    = declaration | persistent | helper | "knows", id, ".", id, ";" ;
declaration = ( "let" | "secret" | "public" | "nonce" ), id, [ ":", type ], "=",
              ( expr | draw ), ";" ;
persistent  = "state", ( "secret" | "public" ), id, [ ":", type ], "=",
              ( expr | draw ), ";" ;
step        = "step", id, "{", action, { action }, "}" ;
action      = id, "{", stepItem, { stepItem }, "}"
            | [ "reveal" ], id, "->", id, ":", id, ";" ;
stepItem    = declaration | statement ;
verify      = "verify", [ id ], "{", { assert }, "}" ;
```

- A send names one binding and stands directly in its step ([R5](SPEC.md#message-and-storage-lifetimes), C169).
- `secret`, `public` and `nonce` stand directly in a role or a role block, not inside a nested statement ([K2](SPEC.md#values-outside-the-engine-input)).
- `verify` without a role checks all roles and reads their values as `Role.name` ([R7, R8](SPEC.md#verification-across-roles)).
- Steps are optional and a `verify` block may be empty ([R9](SPEC.md#protocols-without-steps-or-assertions)). A step and a role block may not.

### With handlers

```ebnf
events      = eventRole, { eventRole }, { "verify", id, "{", { assert }, "}" } ;
eventRole   = "role", id, "{", { eventItem }, "}" | instance ;
eventItem   = declaration | persistent | helper | setupImport | handler ;
handler     = "on", ( "timeout" | "receive", "(", id, ":", type, ")", source ), block ;
```

- `nonce` is not a declaration here. Use `secret`, and release each sent value with `declassify` ([E3](SPEC.md#labels-in-sequential-protocols), [E12](SPEC.md#labels-across-boundaries)).
- The body of a `template` is that of an `eventRole`. A protocol with an `instance` has handlers, even if the module declares the template elsewhere ([H17](SPEC.md#steps-and-families)).
- `now()` gives the tick of the event in a handler or a helper with `effects(time)`.

## Change the grammar

A change to the parser updates this page, or [Known limitations](12a-known-limitations.md) if it removes one, together with the [conformance page](10a-conformance.md#land-a-stage). The parser is in [preview/parse.rs](../../crates/milkybar-lang/src/preview/parse.rs) and its [submodules](../../crates/milkybar-lang/src/preview/parse). Tokens and expressions are in [scan.rs](../../crates/milkybar-source/src/scan.rs).
