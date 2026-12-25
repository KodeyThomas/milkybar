# milkybar-lang

The VM-independent front end: parser, type checker, typed IR (`ir.rs`),
pretty-printer and reference interpreter.
`milkybar-lower` compiles the typed IR to `milkybar-vm` bytecode. The libraries
written in the language are in `lib/lang/` (see its README). The crate has no
dependencies.

```sh
milkybar check FILE.mb                # parse, type-check, check effects and secrecy
milkybar test FILE.mb --interpreter   # run the `test` blocks in the interpreter
milkybar inspect FILE.mb --ir         # print the typed IR
milkybar audit FILE.mb                # list every declassify and secret flow
```

Each takes a root file and loads its imports (see "Modules (WS17 design)").

The WS14, WS16, WS17 and WS20 designs below name a generator that wrote implementation text for each
protocol. It is deleted. [Direct lowering](../milkybar-proto/README.md#direct-lowering-unified-language-p8)
does its work.

## Standard library table

`stdlib::FILES` holds the text of every `std/` module. The build script
(`build/main.rs`) generates it from `lib/lang/manifest.txt`, so adding a module
needs no Rust edit; `lib/lang/README.md` gives the steps.

`build/manifest.rs` parses and validates the manifest, and holds no build-script
code, so `tests/stdlib_manifest.rs` includes the same file and checks its errors
without a failing build. The table is sorted by import path and names sources
relative to `CARGO_MANIFEST_DIR`, so it is the same text for any manifest order
and checkout. It leaves out the class of a module: the compiler treats every
class alike, and only the tests of the
[library policy](../../docs/single-language/14b-library-reference.md#library-policy)
read it.

The build script watches the manifest and the files it lists, not the directory:
watching the directory would rebuild the crate when a README or a gas list there
changes. A new `.mb` file that is not in the manifest is therefore reported by
the `stdlib_manifest` test and not by the build.

## Array lengths

The length in `[T; N]` and the count in `[value; N]` are integer constant
expressions, in every place an array type or a repeat may appear: parameters,
results, struct fields, `let`, `const` and `table` types, and nested arrays. A constant may come from another module.

```text
import "limits.mb" as limits;

const N: u64 = 4u64;
struct Frame { head: [u8; N], body: [u8; limits::BODY] }
table ZEROS: [[u8; N]; N] = [[0; N]; N];
fn widen(a: [u64; N]) -> [u64; N * 2u64 + 1u64] {
    let mut out = [0u64; N * 2u64 + 1u64];
    for i in 0..N { out[i] = a[i]; }
    return out;
}
```

- The checker evaluates a length with the constant evaluator, so checked
  arithmetic applies, and keeps only the number. `[u64; N]` and `[u64; 4]` are
  one type when `N` is 4, with the same ABI, and diagnostics print `[u64; 4]`.
- The constant may have any unsigned type; its value must fit `u64`, as a
  literal length must. Zero is allowed.
- A struct, a function, a `const` or a `table` may use a constant declared after
  it, in its type as in its value.
- A private constant may size an array in a `pub` signature: the caller sees
  only the number.
- Evaluating a length does not use up the compile-time budget of the constants
  (65,536 words); each length has a budget of that size to itself.

A bad length is an error at the length expression, and stops the check before
function bodies when it is in a declaration:

| Code | Length |
|---|---|
| L0203 | names nothing |
| L0204 | is not an integer |
| L0205 | is negative, or does not fit `u64` |
| L0206 | names a parameter, a local, a function or a type, calls a function, or divides by zero |
| L0210 | depends on itself, directly or through other constants and structs; the note gives the chain |
| L0420, L0421 | overflows in `+ - *` or in a narrowing `as` |

A constant of a signed type is no length, even if it is positive (M12).

A constant may have the type `usize`, and `bit_len(n)` and `word_bits(n)` give
the bits needed to write n and the storage width for values below n:

```text
const ORDER: u256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
const BYTES: usize = word_bits(ORDER) / 8;
fn encode(x: u256) -> [u8; BYTES] { .. }
```

- The value of a `usize` constant, a length that uses either function, a field
  modulus and the entries of its certificate are computed over the exact
  integers with `+ - * / %`. A step may be negative or larger than `u64`; only
  the result must fit. The constants in it may have different widths.
- An expression that expands to more than 1,024 terms, or whose numbers need
  more than 262,144 bits in total, is L0214.
- The operands of `/`, `%`, `bit_len` and `word_bits(n)`'s `n - 1` must not be
  negative, and a divisor must not be zero.
- In any other expression a `usize` constant is a `u64`.

`constant.rs` holds the evaluator. It rewrites an expression as a polynomial
with integer coefficients in which a parameter, `/`, `%` and `bit_len` are
indivisible symbols, so two expressions with the same normal form are equal for
every value of their parameters. An expression without parameters becomes a
number. `integer.rs` holds the exact integers and shares its limb loops
(`limbs.rs`) with `U256`.

The check orders constants, structs and fields by what each one needs, with an
iterative walk that also finds the cycles. A constant may use one that is
declared later.

## Wide integers

`UInt<B>` and `Int<B>` are the unsigned and the signed integers of B bits (T6 to
T8 of the language specification):

```text
const WIDTH: usize = 512;
const LIMIT: UInt<WIDTH> = (1 << 300) - 1;

fn total(sum: UInt<512>, delta: u64) -> UInt<512> { return sum + (delta as UInt<512>); }
fn double<const B: usize>(x: UInt<B>) -> UInt<B> { return x + x; }
```

- B is 8, 16, 32, 64, 128 or a multiple of 256, written as a constant expression
  under the rules of an array length. Up to 256 bits the type is another name
  for `uN` or `iN`, so `UInt<256>` is `u256`. `u512` is not a type.
- `UInt` and `Int` cannot be declared (L0202), as `Checked` cannot.
- There is no suffix above 256 bits. A literal takes the type its context
  expects, and may have up to 65,536 bits. In a unified file a hexadecimal
  literal needs a suffix, so a constant above 256 bits is written in decimal.
- Operators, casts, the `checked_*` and `saturating_*` functions, `select` and
  the secrecy rules are those of `uN` and `iN`. An overflow is a trap, or L0420
  in a constant. It never gives a wider type.
- `as` keeps the value or traps, so the `Int<1024>` value -1 has no `UInt<1024>`.
- An index, a slice bound, a shift amount and the bounds of a `for` loop may be
  wide. An index or an amount must be unsigned.

A width is checked before any value of its type is evaluated:

| Code | The width |
|---|---|
| L0203 | is missing, as in `x: UInt` |
| L0204 | is a type, as in `UInt<UInt<8>>` |
| L0205 | is one that no integer type has, such as 257 |
| L0207 | is followed by a second argument |
| L0214 | is above `max_integer_bits`; the message gives the bits requested and the limit |

A width that is not a constant of an unsigned type has the codes of a bad length.

`max_integer_bits` is the most bits that an integer type, a field modulus or a
`nat` argument may have. A profile sets it, and the caller passes it to
`preview::check_within`. `preview::check` uses
`wide::DEFAULT_INTEGER_BITS`, 4,096. No profile allows more than
`wide::MAX_INTEGER_BITS`, 65,536.

`wide.rs` holds the range and the arithmetic of these types over the exact
integers of `integer.rs`. A value counts as B / 256 words towards the budget for
constants and the memory of the interpreter. The interpreter also charges a
product or a quotient for the square of that number, and a power, an inverse or
a root for the products it takes.

## Type and constant parameters

A function or a structure may have type and constant parameters, in both
frontends (M1, M9, M12, M14, M15 and G4 of the unified language specification):

```text
struct Poly<T, const N: usize> where N >= 1 { coeffs: [T; N] }

fn poly<T, const N: usize>(coeffs: [T; N]) -> Poly<T, N> { return Poly { coeffs: coeffs }; }

fn mul<const N: usize, const M: usize>(a: Poly<u64, N>, b: Poly<u64, M>) -> Poly<u64, N + M - 1> {
    let mut coeffs = [0u64; N + M - 1];
    for i in 0..N { for j in 0..M {
        coeffs[i + j] = coeffs[i + j] + a.coeffs[i] * b.coeffs[j];
    } }
    return poly(coeffs);
}

fn reduce<const M: nat>(x: u256) -> u256 where M >= 2 { return x % M; }
```

- Nothing is known of a type parameter without a bound, so its values can be bound,
  copied, stored, passed and returned, and nothing else. In particular they have no
  `==`, and neither has a type that contains one. Only a unified module has
  [bounds](#traits-and-implementations).
- A `usize` parameter is a `u64` in an ordinary expression. A `nat` parameter
  is an exact number of at most `max_integer_bits` bits, and acts as an unsuffixed literal:
  it takes the integer type of its context and is an error without one.
- A call fixes the parameters from its operands, then from the expected result.
  Only a parameter that stands alone as a type, a length, an integer width or an
  argument is fixed, so `N + 1` fixes nothing. An operand counts if it has a type
  without its context (`check/shape.rs`). An unsuffixed literal has none, so
  `id(5)` is an error where nothing expects a type, and `poly([1, 2])` gives only
  N.
  `reduce::<12>(x)` and `poly::<u8, 2>([1, 2])` write every argument. A
  structure literal takes them from the expected type or from its fields.
- An operand of `==` without a type of its own takes the type of the other one.
- `where` takes comparisons of constant expressions, separated by commas.
- In `Poly<T, N>` the kind of each parameter decides whether a name alone is a
  type or a constant. The linkers know it, so a `TypeArg` that reaches the
  checker is one or the other. A type parameter hides an item of its module, and
  a constant parameter hides one wherever a constant can stand.
- An `enum` takes the same parameters. A variant takes them from the expected type
  or from its payload, as a structure literal does from its fields, so
  `let b: Buffer<3> = Buffer::Empty;` needs its type.

**The two passes.** `check.rs` runs twice on a program with a generic item. The
type of a size is a parameter of `Type`, of the typed IR and of the checker:

1. With `NormalForm` as the size, every parameter stands for itself: a type
   parameter is a `Type::Param`. This checks each definition once, without a use,
   and compares sizes by normal form. The secrecy check then runs on the result,
   so a leak in a function that nothing calls is still an error. A parameter N
   counts as any number there, so no bound proves that `x * N` fits. `audit`
   takes the releases of a generic function from its definition.
2. With `u64`, it checks the rest of the program again and collects the
   instances it needs. Each body is then checked with its arguments, which
   evaluates every constant expression as it is written, not as it was simplified.
   The fields come from the first pass, which has proven their moduli.

Only the second pass gives a program, so the interpreter and the lowering see
ordinary functions and structures, named `mul<3, 4>` and `Poly<u64, 6>`. One
definition has one instance for each list of arguments. Instances follow the
declared functions in the order of their first use. A program without generic
items is checked once, as before.

An error of the first pass is at the definition. What only an instance can get
wrong is a range, a `where` predicate or a limit. It is reported at the first
use outside a generic function, with a note for each generic item on the way:

| Code | Use |
|---|---|
| L0204 | gives a type for a constant or a constant for a type |
| L0201 | needs two instances that are written alike, which takes a structure called `u8` or a module path with a comma |
| L0205 | gives a negative or too large length, argument or literal, or a width that no integer type has |
| L0207 | has the wrong number of arguments |
| L0213 | leaves a parameter open |
| L0214 | needs more than 4,096 instances, types nested more than 64 levels deep, a constant or an integer type of more than `max_integer_bits` bits or type arguments of more than 16,384 characters |
| L0215 | makes a `where` predicate false |

A generic structure is one level deeper than the deepest of its type arguments
and fields. So is a `Checked`, and an array of anything but scalars. The limit on
characters bounds a type that repeats itself, such as `Pair<T, T>` with a `Pair`
for `T`: its name doubles at each level.

An index or shift amount that depends on a parameter is a run-time check, so
`if N == 0 { return 0; } return xs[0];` is allowed. A generic function that calls
itself with any arguments is rejected (L0210): without a compile-time branch such
an expansion cannot end.

## Traits and implementations

A unified module may declare traits, `impl` blocks and `opaque struct`s (M2, M3, M7, M13, M14, M17
and the lookup in M15). An implementation file has none of them.

```text
trait Depth { fn depth() -> u64; }
struct Leaf {}
struct Nest<T> { inner: T }
impl Depth for Leaf { fn depth() -> u64 { return 0; } }
impl<T: Depth> Depth for Nest<T> { fn depth() -> u64 { return 1 + T::depth(); } }
```

**Every call is resolved before the typed IR.** Generic functions are monomorphised, so traits are
too: there is no dictionary, and the interpreter, the lowering and the secrecy check see calls of
ordinary functions. A function of an `impl` block is a function of the program whose parameters are
those of the block and then its own (`FuncDef::owner`). It is named `<Element as Additive>::add`, or
`Element::make` in a block without a trait. An associated type is a type and an associated constant
a number by the time the IR is built. Instances count towards the same limits.

**Definitions.** The first pass checks a definition against its bounds alone:

- An associated type of a parameter is a `Type::Param` whose name is a path, `T::Scalar`, unless a
  bound such as `Module<Scalar = F>` fixes it. An associated constant is a symbol `T::SIZE` in the
  normal form of a size.
- `T::add(..)` calls a function `Additive::add` that has a signature and no body. For the secrecy
  check it is a function whose result holds all its arguments, with the labels that the trait
  declares. So a leak that the trait does not rule out is an error at the definition, and the check
  of each instance then sees the function that is really called. No label is lost at a call.
- An instance of a structure that depends on the bounds of a definition is kept apart from that of
  another definition, since `T::Scalar` may be fixed in only one of them.

The traits that supply `T::name` come from the bounds as written, in both passes. The second pass
finds the same trait and only then the implementation for the concrete type.

**Mismatched arguments.** The first argument that fixes a parameter decides the types of the later
ones. If a later one disagrees, L0204 is reported there and relates the argument that fixed the
parameter: the declaration of a local, otherwise the argument itself. For `Matrix::apply(a, x)` that
is the place that says how many columns `a` has (O3).

**Selection** (`check/traits.rs`). An `impl` is selected by matching its type, without its bounds.
Then its `where` clause and its bounds are checked, and a failure there is an error, never a reason to try
another block. A question that needs its own answer is L0210.

`Type::name` is an inherent function first, then a function of the field type, then one of a trait.
A trait counts if the calling module declares it, if a directly imported module exports it, or if
the module of the type implements it and it is `pub` or of the calling module. If two of
them have the name, `Trait::name(..)` says which, and finds the type from the operands or the
expected result. `ast::Program::scopes` tells the checker which module a span belongs to.

**Coherence** (`check/coherence.rs`), once and before any body:

| Code | An `impl` |
|---|---|
| L0218 | whose type unifies with that of another block for the trait, or that defines an inherent function again |
| L0219 | in a module that declares neither the type nor the trait |
| L0220 | for a parameter, an array, `()` or `Checked`, with an argument that is neither a parameter nor a number, or with a parameter that the type does not use |
| L0221 | without an item of its trait, with another one, or with another signature, labels included |

L0217 is a type without a trait that a bound, an associated type or another trait requires, and L0222
a name that two traits supply. A trait that requires itself is L0210. In a header a bound may fix
an associated type only to types declared before it, so replacing such types ends.

**The language's own implementations.** `std/algebra.mb` writes them out. `impl Additive for UInt<B>`
fits every unsigned width. `impl Additive for field`, which only that file may write, stands for
each named field: the checker instantiates it on use and supplies `MODULUS` and `LITTLE_ENDIAN`.
In that file alone `content(x)` is the array of a `Bytes<N>` and `Bytes(x)` its inverse. `Equal` has no block for a
type with a built-in `==`; a call of `equal` on one is that `==`.

**Encodings** (`check/codec.rs`, M25). `std/algebra.mb` implements `Codec` for the built-in types. For an array, a
distinct type or a transparent structure whose parts all have a `Codec` the checker supplies `SIZE`, the sum of theirs,
and generates `<Reply as Codec>::encode` and `decode`, which go through the parts in order and stop at the first
`None`. Both branch on it, so a secret needs a release first. An `impl` of `Codec` for any type that is not opaque
is L0218, or L0219 outside its module. If the source gives a type another trait with an item `SIZE`, `encode` or `decode`, that one is
`Type::SIZE`.

**Opaque structures.** Only the module that declares one constructs it or uses its fields
(L0445). It has no entry layout and no sampled inputs, and neither has a type
that holds one. A message may hold one if its module implements `Codec`, and is L0217 otherwise.
`ir::Program::encodings` has the length of each one in a message. The entries encode the `Residue<M>` of
`std/residue.mb` and the `Binary<F>` of `std/binary.mb` directly as the integer that the one field stores
(`preview/element.rs`), with the bytes of their `Codec`. A type with a field labelled `secret` cannot be sent, because the
entry branches on whether it has an encoding. An opaque structure has `==` only through an implementation of `Equal`. `Checked::with_items` skips
these rules, because the generated entries store and load the fields of checked programs.

**Operators** (`check/operator.rs`, M16). An operator on a parameter or a declared type becomes calls of the
functions of its interface, so the typed IR has no operator that is not built in.

- The types of the operands decide, before their contents are checked. An operand without a type of
  its own takes that of the other one, and a literal beside a value takes `Module::Scalar`.
- The first pass records what each operator of a generic definition means, by its span
  (`Operations`), and the second pass repeats it in every instance. This is observable. `a - b` on a
  `T` is `add(a, neg(b))`, which overflows for the `i8` −128, and `k * x` stays `scale` where the
  scalar of the argument is its own type.
- `x * k` and `a / b` call `scale_left` and `divide`, private functions of `std/algebra.mb`. The
  first keeps the operands in source order and the second traps where `inverse` returns `None`.
- `==` on a type that holds an opaque one calls a generated function `<[Key; 2] as Equal>::equal`. It
  compares in the order of the parts, with `select` instead of an early exit. It skips the payload
  of other variants and the elements past the length of a `Vec`, whose zeros need not be valid values.
- `ir::Program::operator_calls` holds the spans of the operators that call a function. A run that stops
  inside one reports the outermost such operator and relates the place. `OpenCalls` finds it among the
  calls that were open. The interpreter collects them on the way out. For compiled code
  `Lowered::open_calls` repeats the run with an observer, so the VM and its outcomes are unchanged. It
  leaves out the wrapper of an entry and the runtime of wide types, which the source does not call. A
  stored build has no spans of operators and reports the inner line.

## Variants in the typed IR

An `enum` is a structure (`StructDef::variants` is not empty). Its first field,
`<variant>`, is the `u32` index of the variant. The payload fields of every variant
follow in declaration order, as `Variant.0`, `Variant.1` and so on. A constructed
variant is a `StructLit` in which the fields of all other variants hold zeros, so
each value has one representation and `==` compares fields. Equality, copies, calls
and constants need no rule of their own.

`Expr::Match` has one arm for each variant. It evaluates its subject once, then
only the selected arm, whose bindings are immutable locals and may shadow others.
The interpreter moves the payload out of the evaluated subject and charges for it
as for a field read. The printer shows `Name::Variant(x)` and
`match s { Name::Variant(a) => .., Name::Other => .. }`.

`check/variant.rs` checks variants and patterns. A `match` without an arm for every variant is
L0216. Building the zeros takes one expression for
each part of the other payloads, so an `enum` whose payloads have more than 4,096 parts, counting
each array element type once, is refused (L0214) where a variant is constructed.

`Option<T>` and `Result<T, E>` are ordinary generic enums that `preview/library.rs` declares and
a unified module can name without an import. The loader adds the declaration to a program that
uses it. The variants are `None`, `Some(T)` and `Ok(T)`, `Err(E)`, in this order, which also
numbers them in a message. The names are not reserved (X8): in a module that declares its own
`Option`, the name means that declaration. If the root is such a module, the typed program calls
the library's one `std::Option`.

`Matrix::transpose` works for every element type and for a matrix without rows or columns, so it has
no element to fill its result with first. In `std/linear.mb`, and nowhere else, the field `unused` of a
`Vec` is the storage behind it, which holds zeros in `Vec::empty()`. A zero need not be a valid value
of the element type, so `transpose` overwrites every cell before it returns.

## Fixed bytes in the typed IR

`Bytes<N>` (X10 of the unified language specification) is a structure whose one field, `<bytes>`,
is a `[u8; N]` (`StructDef::fixed_bytes`). No source can name the field, so nothing reads it as an
array, and equality, copies, layouts and labels need no rule of their own. No module declares the
structure. `check/bytes.rs` adds one for each width a program uses, as it adds a `Checked`, so a
program with a `Bytes<N>` is not a generic one and is still checked once. The width is a size, so
it may name a parameter (`Bytes<N + M>`).

The linker rewrites `Bytes<N>` to `std::Bytes<N>` unless the module declares a type of that name.
The typed program calls the structure `Bytes<16>`, or `std::Bytes<16>` if the root has a generic
`Bytes`.

`x ++ y` is `Builtin::Join` and a slice is `Builtin::Slice`. The syntax tree holds a join as a call
of `++`, which no source can write. A slice has its two bounds as literals, already checked against
the width, so neither operation can trap. The lowering copies the operands of a join next to each
other. A slice is an address inside its operand, as a field is.

A byte literal without a context is a `Bytes<N>` (L4), but it has no type of its own when a call
infers its arguments (M15): `f(b"ab")` fixes no parameter of `f`.

## Hashes in the typed IR

`hash("tag", x, ..)` and `hash_scalar("tag", x, ..)` (Y2 of the unified language specification) are
`Builtin::Hash`, with the tag as the first argument and the result type telling them apart. A
function does not know the suite of the protocol that will call it, so the checked program keeps
this form, which only `preview::expand` makes executable. It turns each one into calls of
`std/groups/` for a `Suite`, and frames a `Bytes<N>` after `Builtin::Reinterpret` made it a
`bytes`. A Secp256k1 point gets a function of its own, `$encoded_N`, whose assertion has the span of
the operand, so a rejection of the identity names it. Without that step the interpreter stops at a
hash and the lowering reports it as unsupported.

The parser reads a string only as the tag, and marks such a call as `$hash`, which no source can
write. The linker then decides what the call is. In a module without a protocol, a function that
the module declares keeps the name. `H.hash` is `hash` for the name `H` of the `hash` line.

A test, a property and a contract have no suite. Once the program is typed, `preview/hash.rs`
follows the calls and refuses (`L0464`) each one by which any of them reaches a hash.

## Declared primitives in the typed IR

A line such as `sig S = ed25519;` (Y5) gives the program one structure for each type of the
declaration, called `S.Sk`. Its one field is that of a `Bytes<N>`, so messages, the state, draws and
hashes treat both alike. `StructDef::declared` tells them apart, and the checker takes no such type
for a `Bytes<N>` in a literal, a join, a slice or a generic argument.

`S.sign(sk, "dh", x)` is a `Builtin::Primitive`, which names the operation and the first type of the
declaration. A string literal stays an operand of type `bytes`, which no other operand can have.
The linker writes the call as `$sig:S.sign` and the literal as a call of `$text`, so that a program
can be checked again without its protocol. `preview::expand` replaces each operation with a call to
the library and frames the signed values as those of a hash. `Q.key` and `Q.decaps` get a function
of their own, `$fails_decaps_N`, whose assertion has the span of the call.

## Symmetric primitives in the typed IR

An `E.Ct` has the width of its plaintext, so it is one structure `E.Ct<49>` for each width.
`Checker::ciphertext` makes them when `enc` is checked. A source writes only `E.Ct`, as the type of a
binding whose value has the width. No source can write the name with a width, which a typed item of
the lowering uses.

The type of a binding decides what `expand` and `dec` return. The checker gets it as the expected
type of the call, and refuses a call without one (`M0210`). Decryption becomes a function
`$fails_dec_N(key, nonce, ad, c)` in the expansion, with assertions that have the span of the call,
so a failure is reported there. The framed `ad` is an argument of it, so an operand without an
encoding is still reported at the operand. `$first_N` copies N bytes of a `bytes` into an array. The
sort byte and the decoding of a secret plaintext are in `std/mb_sealed.mb` and the group modules.

## Persistent fields and counters in the typed IR

`state` is `Declaration::is_persistent`, and a `set` is a `Stmt::Assign` whose target is such a
field. Only the syntax tree tells a `set` from another assignment (`ast::Stmt::Assign::set`), so
that the checker can refuse one for the other (`M0226`). A role has several entries, so
`milkybar-proto` checks that none sets a field twice.

A role helper leaves the syntax tree before the names are linked. `preview/helper.rs` makes
`increment` of `Desk` the module function `Desk.increment`, with a further parameter for each
persistent field that it or a helper it calls uses. One that changes fields returns the structure
`Desk.increment.outcome` of its result and the new values. One with `effects(time)` takes the tick as
its last parameter, `events::NOW`. A call in a step or a handler first keeps the
structure in a binding `increment@N`, then has a `set` for each field, and then uses the result.
No source can write these names. The rest of the compiler sees functions and `set` statements only,
so labels, both engines and the limit of one update on a path apply to a helper without a rule of
their own. `f` of a role template `T` becomes `role T.f`, because a role of the protocol can have the
name of the template. It takes the sizes of the template, and the index is one of its fields that
needs no permission (H10).

`Counter` is the structure of that name in `std/counter.mb`, which the loader adds if the protocol
mentions `Counter` or `be_bytes`. No source can construct one or read its field. A literal is a
`StructLit`, a comparison compares the two fields, and `c + 1` and `be_bytes(c)` call `next` and
`be_bytes` of the module. `preview::expand` gives each `c + 1` a copy of `next`, `$next_N_M`,
whose assertion has the span of the expression, so a rejection at the maximum names it.

## Bounded collections in the typed IR

`Vec<T, N>` is a structure of the same library with two fields, which no source can name: the
`u32` length `<length>` and the array `<items>` of N elements (`StructDef::vector`). The elements from the length on are zeros, so
`==` compares fields here too. `Vec::empty()` becomes a `StructLit`. `push` and `get` are
generic functions whose bodies `preview/library.rs` builds, at an empty span because no source has
them. A program has them only if it calls them, as `std::push` if the root declares a `push`.
`Checked::is_library` tells their instances from functions without a declaration.

`Expr::Index` and `Place::Index` take a `Vec` as they take an array. The interpreter and the
lowering check the index against the length. `Vec::empty()` is refused (L0214) for a type of more
than 4,096 parts, as a variant is. A property cannot take a `Vec` as an input.

A contract clause that reads a parameter which the body shadows is evaluated under a
renamed copy of it. `contract::enforce` renames a binding of that name in a `match` of the
clause as well, so the binding still hides the parameter in its arm.

## Secrets (WS14 design)

The commands `milkybar lang`, `milkybar compile` and `vm-run` in this design are
[retired](../../docs/single-language/10-release.md#retired-commands).

Status: M1 (syntax), M2 (the checker, in `secrecy.rs`) and M3 (`milkybar
audit`, in `audit.rs`) are implemented, and M4 (the `lib/lang` cleanup)
is done: no secret reaches a sink in any bundle (`lib/lang/README.md`,
"Secrets"). Since M5 a secret reaching a sink is an error: `milkybar check`
and every command that runs or builds a root fail on it, while L0412 stays a
warning. `scripts/check-lang-libs.sh` runs `check` on every library module and
fails on a warning too. The lowerings for analysis (`scan`, `fuzz
--unchecked`) do not stop at the check (decision 10). The entries of a protocol have the labels of its
values ([Entries](../milkybar-proto/README.md#entries)), and the check runs on them too. Since M6,
`milkybar lower ct` takes its secret arguments from the entry's `secret`
parameters when no `--secret-arg` is given, and `scripts/check-lower-libs.sh`
runs it on every `secret`-annotated `lib/lang` function at the ISA it checks
(CI runs both). M7 onwards are design. The owner approved all 13 numbered
decisions in §9 on 2026-12-19.

**`milkybar audit`** reads one root and its imports. The output has no colour or
timing, so it is byte-stable when piped. The first line lists the files, and
then come:

- one `declassify FILE:LINE:COL in FUNCTION: "reason"` line per `declassify`;
- one `error[CODE] FILE:LINE:COL in FUNCTION: message` line per sink a
  secret reaches (or `warning[L0412]` for a `declassify` of a public value),
  as `check` reports it, followed by a `flow:` line giving the call path
  when the sink is in a callee;
- a count of each;
- if there are any, the number of releases in tests and properties of imported
  modules, which are not listed.

Both lists are in source order. The golden lists in `tests/audit/` hold this
output for every `lib/lang` bundle: the nine of §4, with their entry
parameters marked `secret`, and `prims`, `keccak`, `sha256` and `sha512` on
their own. `tests/audit_libs.rs` compares every line with them, in any order and
without the path before an imported name, so a new `declassify` or a changed
secret flow in `lib/lang` shows up in review as a diff. After an intended
change, write the lists that differ again with
`MILKYBAR_BLESS=1 cargo test -p milkybar-lang --test audit_libs`.

The design lives in this crate rather than in `lib/lang/README.md` because the
rules are part of the type checker. `lib/lang/README.md` will gain one
paragraph per library once its annotations land (M4).

### 1. The problem, measured

The Fable audit (finding H3) noted that constant-time checking today comes from
sampling, not types. `milkybar lower ct` runs an entry on sampled secrets and
compares control flow, memory addresses and gas. The VM-level results agree
with the audit (built at `193da210`):

```
$ cat h.mb
fn h(key: u256) -> u256 {
    if key == 12345u256 {
        return 1u256;
    }
    return 0u256;
}
$ milkybar lower ct h.mb --entry h --profile researcher --gas 100000 --secret-arg key --samples 1000
NO LEAK OBSERVED over 1000 samples (control flow, memory addresses and gas agree; not a proof)

$ cat div.mb
fn f(key: u256, m: u256) -> u256 { return key / m; }
$ milkybar lower ct div.mb --entry f --profile researcher --gas 100000 --secret-arg key
NO LEAK OBSERVED over 32 samples (control flow, memory addresses and gas agree; not a proof)
```

The first is a sampling miss: a branch on a secret that no sample hits. The
second is correct at the VM level, since `DIV` has static gas, but it misses a
host-level leak. The VM implements `DIV` and `MOD` with Knuth's algorithm D
(`crates/milkybar-vm/src/u256.rs`, `divrem`), which skips the dividend's
leading zero limbs and returns early when the dividend is shorter than the
divisor. Reading the rest of the interpreter turns up two more cases: `LT`/`GT`
compare limbs with an early exit (`impl Ord for U256`), and `SHL`/`SHR` loop
over `4 - s / 64` limbs. `scripts/measure-secret-taint.sh timing` runs a
lowered function on the host with a fixed class and a random class of `key`.
Each sample is the mean of 8 runs; inputs are precomputed and the classes
interleaved; the top 5% is cropped. With `m` fixed and public, 100,000
samples per class (run 2 of 4):

| function | fixed class | gas (fixed / random) | mean host ns (fixed / random) | Welch t, runs 1–4 |
|---|---|---|---|---|
| `key / m` | `key = 1` | 122 / 122 | 330.7 / 343.6 | -134.6, -303.2, -56.6, -301.4 |
| `key % m` | `key = 1` | 122 / 122 | 328.0 / 339.6 | -179.8, -272.9, -96.8, -359.2 |
| `m >> (key & 255)` | `key = 0` | 123 / 123 | 332.1 / 334.3 | -53.5, -49.7, -7.9, -37.7 |
| `key < m` | `key = m` | 120 / 120 | 325.5 / 324.5 | 15.1, 17.8, 1.2, 4.6 |
| `key == m` | `key = m` | 117 / 117 | 306.4 / 306.5 | 0.4, -1.3, -0.5, 1.6 |
| `key * m` (control) | `key = 1` | 119 / 119 | 305.4 / 305.4 | -0.5, -1.0, 2.3, -1.6 |
| `key ^ m` (control) | `key = 1` | 117 / 117 | 303.6 / 303.6 | -0.2, 1.6, -0.8, -0.1 |

Runs 3 and 4 were taken at a load average of about 50 (other builds on the
machine), and run 4 used 300,000 samples per class. Within each row the gas
is identical, so no VM-level check can see any of these. Division leaks about
10 ns per operation and is detected in every run. A secret shift amount leaks
about 2 ns and is detected in every run. `<` leaks about 1 ns and is detected
only on a quiet machine. The controls and `==` stay within |t| < 2.4. The
`_VT` precompiles are variable-time by design. The VM's implementation is out
of scope for this workstream (decision 13), so the language keeps secrets away
from both operands of `/` and `%`, from shift amounts, and from ordering
comparisons.

#174 (open) makes `/` and `%` trap on a zero divisor. Lowering adds
`DUP1; JUMPI ok; TRAP 5`, so a secret divisor becomes a secret-dependent branch
as well. Both reasons lead to the same rule (§3).

### 2. Syntax and semantics

**Qualifiers.** `secret T` and `public T` are type qualifiers. They are
allowed wherever a type is written: `let` annotations, parameters, results,
struct fields, array elements. A qualifier applies to every leaf of the value:
`secret EPoint` makes `x`, `y`, `z` and `t` secret. `secret bytes` makes the
content secret and keeps the length public (§3). Labels form a two-point
lattice, `public ≤ secret`. Flow from public to secret is implicit. Flow from
secret to public goes only through `declassify`. `secret` and `public` are
contextual: they qualify only when a type follows, so they remain usable as
names. A qualifier elsewhere, on a cast target or a `const` type, is L0411:
constants are public, and the IR has no slot to keep a cast's label.

```text
fn emul(k: secret u256, p: EPoint) -> EPoint { ... }       // result inferred: secret if k or p is
fn ed25519_sign(seed: secret bytes, msg: bytes) -> public Ed25519Sig { ... }
struct RoleOut { state: secret [u8; 96], outbox: [u8; 64] }
let d: secret u256 = be_at(sk, 0u64);
```

The interpreter and the lowering ignore qualifiers. They change no IR node
except `declassify`, so bytecode and gas are byte-identical with and without
annotations. That property is tested (M1).

**Inference, not mandatory annotation.** Every function without annotations is
secrecy-polymorphic. The checker computes a summary for it, bottom-up over the
call graph (recursion is already rejected, so this terminates). For each
parameter leaf the summary records two things: whether the leaf must be public
(it reaches a sink, §3, directly or through a callee), and which result leaves
it flows into. A call site instantiates the summary with its arguments'
labels. Annotations are optional contracts, and they are checked:

- A `secret` parameter is checked at the definition. If the body puts it in a
  sink, the error is reported at the library line, not at every caller. Public
  library APIs that take secrets (`emul`, `pmul`, the signing functions) carry
  `secret` annotations for this reason.
- A `public` result means that returning a secret-dependent value is an error
  unless it is declassified.
- **Entry points** (a lowered `--entry`, or a generated role entry): an
  unannotated parameter is `public` and an unannotated result must be
  `public`. This matches the manifest-5 rule "a missing label is treated as
  `public`" (#175, §5). An unannotated program has no secrets, so every
  existing program checks unchanged.

**Generics over secrecy.** There is no syntax for this; inference provides it.
In the seeded call graphs of §4, 21 functions are called with secret
arguments at one site and public arguments at another (`fe_mul`, `eadd`,
`mont_mul`, `to_be32`, `from_be32`, `encode`, four SHA-256 functions and
others). With monomorphic labels, each of them would need a second copy. A
`fn f<L>(a: L u256) -> L u256` syntax would only spell out what the summary
already records. It is left out unless a user-facing need appears (decision 1).

**Declassification.** `declassify(e, "reason")` is a built-in expression. Its
result is public, and it is the identity at run time (no bytecode). The reason
must be a non-empty string literal. `milkybar audit FILE` lists every
`declassify` with its span, reason and enclosing function. The lists for
`lib/lang` are pinned by a test, so adding a declassification shows up in
review as a diff. The protocol tier keeps its own word, `reveal`. The language
uses `declassify` only, so that the two tiers do not share a keyword with
different meanings.

**Constants** (`const`, `table`), literals, `len(..)` and `target_isa()` are
public.

### 3. Taint rules

Values carry labels per leaf. Struct fields are tracked separately. An array
has one label for all its elements: array indices are public (see below), so
per-element labels would rarely help. A variant value also has one label, which covers
its payload and which variant it is, since the choice of the variant may depend on
the same secret. A payload type with a `secret` field makes the whole value secret, and
`declassify` does not release such a field (E11), so no such value can be matched. A `Vec`
has one label with its length too. Every
operator joins the labels of its operands. The result of a `match` joins the labels of its
arms and its subject. A **sink** demands a public operand:

| Sink | Why it leaks in the VM | Lowering today |
|---|---|---|
| `if` condition | `JUMPI`: control flow, gas | `emit.rs` `Stmt::If` |
| subject of `match` | `JUMPI` on the variant | `lower_match` |
| left operand of `&&`, `\|\|` | short-circuit `JUMPI` | `BinOp::And`/`Or` |
| `for` bounds | loop count | `Stmt::For` |
| `assert` condition | failure is a `REVERT` or a trap, visible | `Stmt::Assert` |
| array or `bytes` index, read or store | bounds-check `JUMPI` and the memory address | `bounds_check_read`/`_write` |
| a `Vec` that is indexed, read or store | bounds-check `JUMPI` on its length | `bounds_check_bytes_read` |
| slice bounds `b[lo..hi]` | bounds check and copy length | `TRAP_SLICE_OUT_OF_BOUNDS` |
| either operand of `/`, `%` | divisor: the #174 zero check; dividend: host time (§1) | `DIV`, `MOD` |
| shift amount of `<<`, `>>` | static gas, but host time depends on the amount (§1) | `SHL`, `SHR` |
| operands of `<`, `<=`, `>`, `>=` | static gas, but host `LT`/`GT` exit early (§1); `borrow_mask` is the branch-free form | `LT`, `GT` |
| `==`/`!=` on `bytes`, or on an array or struct that contains `bytes` | the comparison exits early at the first differing byte; aggregates holding `bytes` do not lower today, but the rule is by type so it holds once they do | `bytes_eq` |
| modulus or descriptor of a `prim_*` | the precompile's gas depends on the public `m` and descriptor | `XOP` |
| scalar operands of `prim_*_vt`, `prim_*_msm_vt2` (`EC_SMUL_VT`, `EC_MSM_VT`) | variable time by contract (VM README §5) | `XOP` |

`==` on integers, and on arrays and structs of fixed-word leaves (no `bytes`),
is constant-time: the lowering ANDs the words together, so secrets may be compared and the resulting `bool` is
secret. A secret `bool` can be stored, compared and returned, but it cannot be
branched on. The libraries use masks instead (`ct_select`, `borrow_mask`).
`b as uN` (decision 12) is the way from a `bool` to a mask: it keeps `b`'s
label, is not a sink, and `0u256 -% (b as u256)` is all ones or zero.
`bytes` lengths are public by definition. `len(b)` is public even for
`secret bytes`, and concatenation and `bytes` loops have public cost.

**Implicit flows.** Branches, loops and asserts on secrets are all rejected,
so no implicit flow can arise. Inside a declassified branch the condition is
public by fiat. The checker therefore needs only explicit data-flow taint plus
the sink table; it needs no program-counter label. **Early return** is an
`if` with a `return` inside, which is covered by the `if` rule. **Traps**:
the lowering's own traps (bounds, slices, #174 division, the entry `bytes`
overflow) are all guarded by a sink above. A user trap is an `assert`.

**`_VT` precompiles.** The `prim_*` functions are the precompile contracts.
At isa 2 their bodies are replaced by one `XOP`. Their summaries come from
the contract, not the body: every operand flows to the result; for the field
and curve prims the first operand (modulus or descriptor) is public; `_vt`
scalars are public; the hash compressions have no public operand. Their
bodies are still checked as ordinary functions, since they run at isa 1 and
in the interpreter. Only two sites failed: `pc_sw_mul` (`prims.mb:565`) and
`pc_te_mul` (`prims.mb:711`), the references that skipped leading zero bits.
M4 made both scan all 256 bits (decision 7).

**What a well-typed entry guarantees.** Take two runs whose public inputs and
declassified values are equal. They have the same control flow, the same
memory-address trace and the same gas, at both ISAs (both `target_isa()`
arms are checked). This is the property `lower ct` samples, so it becomes a
cross-check (M6). A guarantee about host time would need one more assumption, about the
opcodes that can still see a secret operand: `ADD`, `SUB`, `MUL`, `AND`, `OR`,
`XOR`, `NOT`, `EQ`, `ISZERO`, the shifted value of `SHL`/`SHR`, stored values,
and the constant-time precompiles. They must take operand-independent host
time. Reading `u256.rs` supports this: the loops have fixed counts, and the
one possible early exit, the derived `==` behind `EQ`, measured flat in §1.
The timing harness (§6) is meant to test it and has not established it (VM
README §5).

### 4. Impact on `lib/lang`, measured

`scripts/measure-secret-taint.sh` (taint mode) is a throwaway prototype of
exactly the rules in §3 over the typed IR. It is field-sensitive, and it
evaluates arrays as one element. It compiles each bundle of
`lib/lang/README.md`, computes the polymorphic summaries, and seeds the secret
parameters of the bundle's entry points:

- `emul`/`emul_base`/`pmul`/`pmul_base` `k`;
- `encode` and `rist_encode` `p`;
- `ed25519_sign`/`ed25519_public_key` `seed`;
- `ecdsa_sign`/`ecdsa_public_key` `sk`;
- `bip340_sign` `sk` and `aux`, `bip340_key` `sk`;
- `ecdh_shared` `scalar`;
- in both protocol adapters, `mbg_mul` `k`, `mbg_encode` `p`, `mb_hash_scalar`
  `payload`, `mbg_scalar_encode` and `mb_item_scalar` `k`.

At `193da210`, over 330 distinct non-test functions:

| | count |
|---|---|
| functions with an inferred public-only parameter leaf | 212 (444 leaves) |
| functions a seeded secret reaches | 124 (180 parameters, 124 results) |
| of those, also called with only public arguments | 21 |
| annotations needed with inference (§2) | 11 library signatures (`emul`, `emul_base`, `pmul`, `pmul_base`, the 6 signing and key functions, `ecdh_shared`), plus the `declassify` sites below |
| annotations needed if they were mandatory | 180 `secret` parameters, 124 results, 21 duplicated functions, and `public` on most of the 444 public-only leaves |

Per file (total functions / with a public-only leaf / reached by a secret /
mixed):

```
bip340.mb 12/8/5/0          ecdh_secp256k1.mb 7/5/1/0     ecdsa_secp256k1.mb 11/8/5/0
ed25519.mb 64/43/32/3       ed25519_sig.mb 13/7/6/0       mb_protocol.mb 11/4/5/1
mb_ristretto255.mb 16/10/5/0  mb_secp256k1.mb 15/10/4/0   prims.mb 73/46/0/0
ristretto255.mb 11/8/6/0    secp256k1.mb 69/49/37/13      sha256.mb 16/7/12/4
sha512.mb 12/7/6/0
```

**Every sink a seeded secret reaches: 30 lines in 22 functions.** Neither
ISA arm reaches a `_VT` op, a secret index, a secret loop bound or a `bytes`
comparison. Every secret ordering comparison is already inside a rejected
`if`, so that rule adds no site. The rejected lines fall into seven groups:

| # | Group | Sites | Proposed change |
|---|---|---|---|
| A | dead generic arm: `fe_mul(a, b)` → `mulmod(a, b, P)`, whose `m == P` dispatch is public, but whose fallback `mulmod_ref` branches on `b` (`ed25519.mb:82,84`, `secp256k1.mb:93,95`) | 4 | `fe_mul`/`smul` call `mulmod_mont` directly; `mulmod` becomes public-only (a summary cannot see that the arm is dead) |
| B | secret dividends `a % m` (`fm_in` ×2, `fe_pow_p58`, `powmod` ×2, `mont_pow`, `mb_scalar_wide`, `mbg_scalar_from_wide`) | 8 | a branch-free `ct_reduce` (conditional subtractions under masks; Montgomery reduction for the 512-bit wide inputs) |
| C | range checks on scalars that are always reduced: `a >= L \|\| b >= L` in `sadd`, `smul_mont` (both curves), `a >= N \|\| a == 0` in `sinv` | 5 | mask the `ok` flag; with WS16's `Scalar<Q>` the range becomes a type invariant and the check disappears |
| D | invalid key, rejected once after a branch-free check (`ecdsa_public_key:54`, `ecdsa_sign:122`, `bip340_prepare:75`) | 3 | `declassify(.., "invalid key is rejected")` |
| E | negligible-probability retries: RFC 6979 `kk`/`r`/`s0`/`found` (`ecdsa_sign:146,149,152,157`), BIP-340 `k' == 0` (`bip340_sign:137`) | 5 | `declassify(.., "probability < 2^-128")` |
| F | values the scheme publishes, still tainted: BIP-340's `R` reaches `bip340_challenge:112`; ECDSA's `r`, `s` reach the DER shifts `ecdsa_put_int:73,82` | 3 | declassify `R` and `(r, s)` once, where they are computed |
| G | secp256k1 identity: `encode:797` `if p.inf`, `mbg_encode:43` `assert(!p.inf)` | 2 | `declassify(p.inf, "k = 0 mod N; every protocol rejects it")`, or make `encode` mask-based |

The group sizes add up to 30; two of A's lines are dividends as well. In total: about 12 `declassify` calls (D, E, F, G), 2 refactors
(A), 1 helper with 8 call sites (B), and 5 masked checks (C). The prototype
re-run with `SKIP=` set to those lines reports no remaining sink, so nothing
is hidden behind a first error. With the `prim_*` contracts replaced by their
bodies, only the two references of §3 are added. Groups B and C change gas.
M4 reports both before and after with `scripts/check-lower-libs.sh
--gas-report`. Group B's `a % m` sits on both ISA arms, including the
operand of `prim_fpow` at isa 2.

**Estimated churn:** about 45 changed lines in `lib/lang` across 4 PRs (one per
group pair), 11 annotated signatures, and no change to any conformance
vector. Generated code (§5) is machine-written and adds no hand churn.

### 5. The protocol tier: one labelling function

#175 (§5, "Relation to WS14") fixes the contract: **one function in
`milkybar-proto` derives the labels from the protocol and feeds both the
manifest-5 `labels` and the qualifiers the generator emits**, so the two views
cannot drift. It also replaces `milkybar-fuzz`'s `timing::secret_lines`, which today
derives the same labels a second time.

Manifest-5 labels and their lang qualifiers:

| Protocol binding (manifest-5 label) | Qualifier on the state field and draw | Where the generator declassifies |
|---|---|---|
| `secret x = ...` (`secret`) | `secret` | never; a `reveal` send of `x` declassifies at the send, reason `reveal` |
| `nonce k = ...` (`nonce`) | `secret` (single use is the analyzer's and WS20's concern, not a qualifier) | at a `reveal` send |
| `public X = x * G` (`public`) | public | at the binding, reason `public binding` (the analyzer has already checked that the RHS is strictly public) |
| `let v = ...` (`let`) | inferred from the RHS, as in `secret_lines` | at each send the analyzer accepted: affine-masked by a nonce, hash-masked, or `reveal`, with the analyzer's flow class as the reason |
| received message (`received`) | public (inbox) | not needed |
| `knows Owner.v` (`knows`) | public | not needed |
| `verify` asserts over secrets | not applicable | **one** combined `declassify` over the AND of the block's conditions, not one per assert. Acceptance is public, but which check failed is not. That is exactly the gas signal `milkybar-fuzz`'s timing oracle finds today |

**Entry shapes.** A role entry is `(state: [u8; S], msgs: [u8; M], rand:
[u8; 64k]) -> [u8; S + O]` (`crates/milkybar-proto/README.md`, "Entries"). One
array-level label cannot separate the secret and public fields of `state`, or
the state from the outbox. The design:

- `state: secret [u8; S]` and `rand: secret [u8; 64k]`. Each public field and
  public draw is declassified right after its load, with reason
  `label:public` or `label:knows`. The load helpers then run under the secret
  label and are checked. The alternative, labelling the buffer public and
  raising labels after the load, would leave the helpers unchecked.
- `msgs: [u8; M]` is public.
- The result becomes `RoleOut { state: secret [u8; S], outbox: [u8; O] }`. The
  lowering's entry ABI flattens a struct of byte arrays to `S + O` bytes, so
  the host, the manifest offsets and every golden byte are unchanged
  (decision 9, milestone M7). Writing a secret-dependent byte into `outbox`
  without a `declassify` is then an ordinary L-error. That error is the
  language-level form of the analyzer's "secret cannot be sent without
  reveal".

**Cross-checks.** A test in `milkybar-proto` asserts that for every protocol in
`examples/`, the qualifiers of the generated program are exactly the manifest
labels (#175's agreement test). Under WS18, the symbolic VM's taint recomputes
the same labels a third time. A hand-written lang role gets its manifest
labels from its entry qualifiers (#175 decision 10).

**Protocols that fail `check` but compile for analysis** (#175 decision 1, 35
files): the generator emits no `declassify` for a send the analyzer
rejected. The secrecy check runs in report-only mode for that artifact, and
the manifest records the downgrade. `milkybar compile` still refuses such a
protocol (decision 10).

**WS16 and WS20.** WS16's checked-by-default arithmetic would trap on
overflow, and a trap on a secret operand is a secret-dependent exit. So on a
secret operand, checked `+ - *` is rejected and the code must use the
explicit wrapping ops or the field types `Fe<P>`/`Scalar<Q>`, whose arithmetic
cannot trap. Those field types also absorb group C. WS20 adds labels rather
than qualifiers: a `psk` and a weak secret (password) are both `secret` here
(entropy is the attacker model's concern), and a `state` value is `secret` if
its binding is. A MAC or AEAD tag check is the `bytes ==` sink, so WS20's
symmetric primitives need a `ct_eq` in `lib/lang`. The `verify` rule above
covers the accept bit.

### 6. Timing harness (dudect)

There are three tiers. Tier V uses VM traces, Tier H the host's wall clock,
and Tier N the precompiles called natively.

- **Tier V (deterministic, gating).** For each annotated entry, run a fixed
  class and a random class of the `secret` parameters. The fixed class cycles
  through edge values: 0, 1, all ones, the high bit, the modulus minus one.
  Public inputs are held equal. The harness compares gas and the
  `TraceDigest` of every run. The VM is deterministic, so any difference is a
  leak, with zero variance; a t-test adds nothing here, and the report is the
  first differing event, as in `lower ct`. This replaces `--secret-arg` with
  the qualifiers, and adds class structure to `lower ct`'s sampling.
- **Tier H (statistical, host time).** Run the lowered entry with
  `VerifiedArtifact::execute` in a release build. Inputs are precomputed and
  classes interleaved at random. Each sample is the mean of 8 runs, and
  results are cropped at several percentiles (dudect's crops). The test is
  Welch's t; a run fails at max |t| > 4.5 over the crops, the VM README's
  threshold, with at least 10^6 samples per class.
- **Tier N (native precompiles).** The same test calls each constant-time
  precompile's Rust implementation directly, per op and shape, with secret
  operands in the two classes and the modulus or descriptor fixed. This is
  test (c) of the VM README's constant-time contract, which does not exist
  yet. The `_VT` ops are run as positive controls and must fail.

**Harness pitfalls, measured.** In the first version of the probe, the random
class generated each input just before timing it. Both controls (`*`, `^`)
then showed |t| ≈ 21. With precomputed inputs they stay below 2.4 in every run
of §1. Precomputing
inputs is therefore required, not an optimisation. The harness's own controls
run in every job: a constant-time op must pass and `key / m` must fail, so a
silently broken harness is noticed.

**Cost.** The first probe ran 4 functions × 2 × 10^5 samples × 8 runs (6.4 M
VM executions of about 300 ns each) in 3.6 s wall. The 7-function probe of §1
took 20 s at a load average of about 50. Expected Tier H/N cost per job, as
an estimate:

- field ops (about 0.1 µs): about 1 s each at 10^6 samples per class;
- `EC_SMUL` (53 µs Edwards, 94 µs Weierstrass, VM README §6): about 110 and
  190 s;
- all of `vm-isa-2`'s constant-time ops plus the signing entries: 15–20
  minutes.

That is too slow and too noisy on shared runners to gate PRs. Tier V costs
about as much as `lower ct` and gates.

**How it complements the static check.** The checker proves the VM-level
property for well-typed code, but only modulo the sink table and the `prim_*`
contracts. Tier V cross-checks the checker; a leak in a well-typed entry is a
checker bug. Tier H is meant to check the one assumption the types cannot reach, that
host time per opcode is operand-independent, and has not established it (VM README §5). That assumption is false for
`DIV`/`MOD`, shift amounts and `LT`/`GT` (§1), which is why those are sinks. Tier N checks the precompile contracts the checker trusts.

### 7. Diagnostics

The messages are rustc-style, using WS19's renderer and its error-code
registry in `milkybar-core`. This design reserves the block `L0400–L0419` for
secrecy; WS19's registry assigns the final numbers. Each error shows where the
secret came from as a secondary label, shows the call chain when the sink is
in a callee, and gives a concrete `help`:

```text
error[L0401]: branch on a secret value
   --> lib/lang/ecdsa_secp256k1.mb:122:8
    |
117 | fn ecdsa_sign(sk: secret bytes, msg: bytes) -> public EcdsaSig {
    |               -- `sk` is secret here
...
121 |     let d = be_at(sk, 0u64);
    |         - `d` depends on `sk`
122 |     if ecdsa_bad_key_mask(d) != 0u256 {
    |        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ this condition depends on `sk`
    |
    = note: the branch makes control flow and gas depend on `sk`
    = help: select with masks, or, if this one bit may be public:
            `if declassify(ecdsa_bad_key_mask(d) != 0u256, "invalid key is rejected") {`

error[L0402]: a secret argument reaches a branch in `mulmod_ref`
   --> lib/lang/ed25519.mb:208:22
    |
208 |     return mulmod(a, b, P);
    |                      ^ `b` is secret (from `emul_base(k: secret u256)`)
    |
    = note: mulmod(b) -> mulmod_ref(b) -> `if ((b >> i) & 1u256) == 1u256` at ed25519.mb:84
    = help: `mulmod_ref` requires a public `b`; call `mulmod_mont(a, b, P, P_N0, P_R2)` instead
```

| Code | Error |
|---|---|
| L0401 | branch, `match`, loop bound or `&&`/`\|\|` on a secret |
| L0402 | a secret argument reaches a sink in a callee (with the chain) |
| L0403 | secret array or `bytes` index, or slice bound |
| L0404 | secret operand of `/` or `%` (the note says which side and why) |
| L0405 | secret shift amount, or a secret operand of `<`, `<=`, `>`, `>=` (help: `borrow_mask`) |
| L0406 | `==` on secret `bytes` (help: `ct_eq`) |
| L0407 | secret operand of a `_VT` precompile, or a secret modulus or descriptor |
| L0408 | `assert` on a secret |
| L0409 | secret value returned from a `public` result, or written to a `public` field or binding |
| L0410 | `declassify` without a string-literal reason |
| L0411 | qualifier on a type that cannot carry one (`()`) or a conflicting double qualifier |
| L0412 | (warning) `declassify` of a value that is already public |

Like WS13.3's cascade suppression, the checker reports one error per sink
site. It does not repeat the error for each secret leaf that reaches the
site, or at each caller once a callee has been reported.

As built in M2: until WS19's registry exists, the codes are defined in
`codes.rs`, and the renderer is `Diagnostic::render` with `= note:` lines in
place of secondary labels. A site is a statement; when several sinks on one
statement are secret, the report names the one in that statement before one
in a callee, and a branch before an operand. A `secret` parameter is reported
at the library line; its callers see it as an ordinary polymorphic
parameter. The `prim_*` reference bodies are checked against their contract,
which reported `pc_sw_mul` and `pc_te_mul` until M4 (decision 7).

### 8. Milestones

Each milestone is one small PR with its own tests. The timing track (T1–T3)
is independent of the language track.

- **M0** (this PR): the design and `scripts/measure-secret-taint.sh`.
- **M1, syntax:** the lexer, parser, AST, typed IR and pretty-printer accept
  qualifiers and `declassify(e, "..")`. The checker parses but does not
  enforce them. A test checks that the bytecode of every `lib/lang` bundle is
  byte-identical with and without annotations.
- **M2, the checker, report-only:** summaries, the sink table and the L04xx
  diagnostics as warnings behind `milkybar lang check --secrecy`. The tests
  include a fixture per sink and the prototype's 30 sites as a golden list.
- **M3, `milkybar lang audit`:** list every `declassify`, plus a golden test
  per bundle.
- **M4, `lib/lang` cleanup,** 4 PRs, each with gas before and after: A+C
  (the dispatch and range checks), B (`ct_reduce`), D+E+F+G (the
  `declassify` sites with reasons), and the entry annotations together with
  a `lib/lang/README.md` note. Conformance unchanged.
- **M5, enforce (done):** secrecy errors become hard errors in `lang check`,
  `lower` and `compile`; `scripts/check-lang-libs.sh` runs `--secrecy`.
- **M6, cross-check (done):** `lower ct` takes its secret arguments from the
  qualifiers when `--secret-arg` is absent. `scripts/check-lower-libs.sh` runs
  it on every annotated entry at both ISAs, and a leak in a well-typed entry
  fails the script. Each annotated function runs through a wrapper in the script with the same
  `secret` parameters; the script fails if an annotated function has none.
  Since the guarantee covers only runs that agree on their declassified
  values, `lower ct` compares samples within classes: two samples whose
  traces first part at a branch on `declassify(..)` or `!declassify(..)` (an
  invalid key's rejection, say) are in different classes, unless a memory
  access already differed before that branch. A branch on a local that holds
  a declassified value is not recognised and reports a leak, which errs on
  the safe side. No `lib/lang` entry leaks at either ISA.
- **M7, entry ABI (done):** a struct-of-byte-arrays result in
  `milkybar-lower`, flattened, with identical bytes and gas (`milkybar-lower`
  README, "Entry ABI and manifest"). Every existing entry lowers to the same
  artifact and sidecar at isa 1 and 2. The entry default of §2 (an
  unannotated result leaf must be public) is not applied to entries; the
  generator writes `outbox: public [u8; O]` instead (M8).
- **M8, the generator emits qualifiers (done, but for the combined `verify`
  declassification)** from the shared labelling function (built in WS18 M4),
  with the qualifier-equals-manifest test (`milkybar-proto` README, "Entries").
  The outbox is qualified `public` explicitly rather than by the entry default
  of §2: the checker has no notion of an entry, the default would need one
  threaded through `lang check`, `lower` and the generator, and an explicit
  qualifier is what the default would mean, so the two agree if the default
  lands later. Each protocol check that reads a secret is declassified on its
  own (reason "the outcome of a protocol check is public"); combining a
  `verify` block's checks into one changes which `assert` rejects, which the
  host's `vm-run` report and the replay's draw rule rely on, so it is its own
  PR. The fuzzer's timing oracle already reads `AssertSite::secret` from the
  same labelling function (WS18 M4), so `secret_lines` needs no change. The
  generated programs still reach library functions that are not
  constant-time (`mulmod`'s reference arm for `MBG_Q`, secp256k1's point
  arithmetic); `milkybar-proto`'s `tests/secrecy.rs` pins that list.
- **T1, Tier V:** `milkybar lower timing --tier v`, in its own CLI file, with
  fixed and random classes from the qualifiers; gating in
  `check-lower-libs.sh`.
- **T2, Tier H:** wall-clock and Welch's t, with crops, controls and JSON
  output; on demand, plus a non-gating nightly job.
- **T3, Tier N:** per-precompile timing (VM README test (c)), non-gating
  nightly, with the `_VT` ops as positive controls.

### 9. Owner decisions

Each decision has a recommendation. All 13 recommendations below were
approved by the owner on 2026-12-19. That includes decision 13: a separate
`milkybar-vm` item makes the host's `divrem`, `impl Ord for U256` and the
shifts constant-time, with no ISA or gas change and Tier H as its acceptance
test.

1. **Inference or mandatory annotations.** Recommended: inference with
   secrecy-polymorphic summaries, and optional checked annotations. Mandatory
   annotations would mean 180 `secret` parameters, 124 results and 21
   duplicated functions in the seeded graph alone (§4). No explicit
   secrecy-generic syntax until a need appears.
2. **Default label of an unannotated entry parameter.** Recommended: `public`,
   the same as manifest 5. The alternative, `secret` by default, would reject
   most existing programs and the verifier entries.
3. **Division.** Recommended: reject secrets in both operands of `/` and `%`
   (8 library sites, group B). Rejecting only the divisor (the #174 branch)
   would leave the dividend leak of §1, at about 10 ns per operation.
4. **Shift amounts and ordering comparisons.** Recommended: both are sinks.
   The plan already lists shifts; §1 measures a host leak for both. The two
   shift sites (group F) go away once the signature is declassified, and
   every secret `<`/`>` is already inside a rejected `if`, so neither rule
   adds a library change.
5. **`assert` on a secret.** Recommended: a sink (L0408). The generator
   combines each `verify` block into one declassified condition (§5), which
   also closes the which-check-failed gas signal.
6. **`declassify` form.** Recommended: an expression with a mandatory
   string-literal reason, `milkybar lang audit`, and golden lists for
   `lib/lang`. No `reveal` alias in the language.
7. **The two `prim_*` multiplication references** that skip leading zero
   bits. Recommended: scan all 256 bits, and raise test fuel where needed. The
   alternative is a `declassify` with reason "reference only", which makes
   the isa-1 path of a user's direct `prim_*_smul` call silently variable-time.
8. **Library groups D–G.** Recommended: `declassify` with reasons (about 12
   sites). For G, a mask-based secp256k1 `encode` instead is a small extra PR
   if the owner prefers no declassification there.
9. **Struct-of-byte-arrays entry result** (M7). Recommended: yes. It keeps
   the ABI bytes and lets state and outbox carry different labels without
   per-index labels.
10. **Analysis-only artifacts** (#175 decision 1). Recommended: secrecy runs
    in report-only mode, the manifest records it, and `compile` still
    refuses.
11. **The timing harness in CI.** Recommended: Tier V gates PRs; Tiers H and
    N run nightly and on demand, non-gating, with 10^6 samples per class and
    |t| > 4.5. Each job runs its controls.
12. **`bool as u256`.** Recommended: yes, as a separate small language PR.
    It lowers to nothing, since a `bool` is already a 0/1 word. It lets a
    secret comparison become a mask directly, where today the libraries go
    through `ct_eq_mask`. The `lib/lang` README notes the gap.
    **Implemented:** the checker accepts a `bool` as the source of `as` to
    any `uN`, in a `const` too; the interpreter gives 1 for `true` and 0 for
    `false`; the lowering emits nothing, at isa 1 and isa 2 (a `bool` on the
    stack is always the word 0 or 1: `EQ`, `LT`, `GT`, `ISZERO`, the `&&`/`||`
    joins, a literal, and a prim's `ok` flag all produce one, and an entry's
    `bool` argument must be 0 or 1 by the ABI, as a `uN` argument must fit);
    and secrecy passes the label through. Its bound (§2.3 of the WS16 design)
    is 1. `tests/differential.rs` in `milkybar-lower` checks the values and
    that `b as u8` compiles to the bytes of `b`.
13. **The VM's host arithmetic** (a `milkybar-vm` change, but not an ISA or
    gas change, so it needs the owner). `divrem`, `impl Ord for U256` and the
    shifts are variable-time on the host (§1), and the WS6b session host runs
    roles with real secrets. Recommended: keep the language rules
    regardless, since they are also what a future native target needs, and
    open a separate VM item to make those four routines constant-time, with
    Tier H as its acceptance test. Until then, the guarantee of §3 is stated
    for VM traces and gas, and for host time only under the §3 assumption.

## Arithmetic (WS16 design)

The commands `milkybar lang`, `lower run` and `lower run-tests` in this design are
[retired](../../docs/single-language/10-release.md#retired-commands).

Status: M1 (the wrapping operators `+% -% *%`, with today's semantics of
`+ - *` and the same bytecode), M2 (§2.3's bounds, `src/bounds.rs`, as an
`ir::Bound` on every `Binary` and `Cast`), M3 (the `lib/lang` migration,
§5.1), M4 (checked by default, §5.3) and M5 (`checked_*` and `saturating_*`,
§5.4) are implemented; the others are design. The
owner approved all 14 decisions in §9 on 2026-12-19, with decision 8 changed to proven primality for
every modulus (a built-in list of standard primes, or a certificate).

M6 (field types in the front end, §4) is implemented: `field` declarations,
the type rules, the operators, the built-ins and conversions, `Checked<T>`,
the interpreter's native arithmetic (`src/field.rs`), L0423–L0426 in the
checker and L0427 in the secrecy checker. M7 (the `vm-isa-2` lowering onto
the `F_*` precompiles, and `select`) is implemented too; see
`crates/milkybar-lower/README.md`, "Field types (WS16 M7)". `vm-isa-1` was
removed (`crates/milkybar-vm/README.md`, R12), and `vm-isa-2` is the only VM
target.

M9 is adapted to that. Until isa 1 goes (vm-isa-2 rework M6c), `lib/lang` must
still lower at isa 1, and the lowering validates only what an entry reaches after
folding `if target_isa() == K`. So field types appear only in the isa-2 arms,
behind the same `u256` signatures, and §5.2's table moves in two steps: the
arms now, and the signatures, structs and deletions when the isa-1 arms are
removed. Its first PR, for scalars, is implemented: each curve library declares
`field Scalar`, `sadd` and `sinv` take their operands through `Scalar::from_u256`,
and the wide reductions are `Scalar::reduce*` (`lib/lang/README.md`). Loading
those files as modules (WS17) showed that an imported module qualified the free
built-ins (`select`, `try_inv`, `to_u256`) as its own items; they now keep their
names. Two module gaps remain, worked around in `lib/lang`: a path cannot name
another module's field type (`alias::F::member`), and a field whose modulus
names a constant can fail to check in a module that imports constants. That
closes #201's edge case for scalars: no `lib/lang` scalar path passes an
unreduced operand to `F_ADD`, `F_SUB` or `F_MUL` and relies on its 0 result, and
generated protocol code passes reduced scalars by construction until M10. The
other three PRs (the two base fields and Ristretto255) gain little as arms,
because every isa-2 field operation there is already one `prim_*` call, and a
`u256` boundary adds a canonical check per operand; they wait for M6c. A certificate is written after the
modulus, one `q^e: a` per prime factor of `F` (`^e` defaults to 1); a factor
above 2^64 that is not on the built-in list carries its own `by { .. }`:

```text
field R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001u256 by {
    2^32: 5, 3: 2, 11: 2, 19: 2, 10177: 2, 125527: 2, 859267: 2, 906349^2: 2,
};
```

The built-in list (`field::STANDARD_PRIMES`) holds the field primes and group
orders of Curve25519, secp256k1 and P-256, which SafeCurves proves prime. BN254
is not on it, for want of a published proof to cite. Its two primes are
declared with certificates instead, as `tests/fields.rs` shows.

This section fits three other designs:

- **#174 (merged):** traps division and modulo by zero (`TRAP` reason 5), and
  rejects constant out-of-bounds indices and over-wide constant shifts.
- **#178 (merged):** the "Secrets (WS14 design)" section above, cited here as
  #178 §n. It defines the `secret` qualifier and its sink table for `/`, `%`,
  shifts and ordering comparisons. Its decision 12 adds `bool as u256`.
- **#175 (merged):** the WS18 symbolic VM. Its decision 4 moves scalar
  arithmetic onto the `F_*` precompiles at isa 2 (symvm M6).

Like the Secrets section, this section lives in this crate because the rules
belong to the type checker. A script made every measurement in §1 and §5. It applied a throwaway
patch to a detached worktree, built it, and ran every test block of
`scripts/check-lower-libs.sh` at both ISAs. It is deleted, because it needs `lower run` and vm-isa-1.

### 1. The problem, measured

Audit finding H4: integer semantics fail silently. #174 removed
`x % 0 == 0`. Two silent behaviours remain on `main` today (`4cb674a7`):

```
$ cat wrap.mb
fn inc(a: u8) -> u8 { return a + 1u8; }
fn low(x: u256) -> u64 { return x as u64; }
test "wraps" { assert(inc(255u8) == 0u8); }
test "truncates" { assert(low(0x10000000000000001u256) == 1u64); }
$ milkybar lang run wrap.mb
ok: wraps (fuel 19, allocated 0 B)
ok: truncates (fuel 18, allocated 0 B)
$ milkybar lower run-tests wrap.mb --profile researcher --gas 1000000
ok: wraps (class RETURN; interpreter fuel 19, mem 0 B; compiled gas 174)
ok: truncates (class RETURN; interpreter fuel 18, mem 0 B; compiled gas 169)
```

The libraries depend on wrapping, and they depend on it everywhere. The
census below records, for each `+`, `-`, `*` and narrowing `as` site, how
often it ran and how often it overflowed. It covers all 134 test blocks of
`check-lower-libs.sh` at both ISAs. Sites are keyed by source line, so a line
that appears in both curve libraries counts once.

| | `+` | `-` | `*` | narrowing `as` | total |
|---|---:|---:|---:|---:|---:|
| sites executed | 196 | 157 | 97 | 30 | 480 |
| sites that overflowed at least once | 29 | 38 | 2 | 6 | **75** |
| executions (millions) | 108.9 | 25.9 | 65.8 | 15.2 | 215.8 |
| executions that overflowed (millions) | 4.0 | 17.2 | 0.1 | 5.9 | 27.2 |

The 75 sites fall into five groups. All of them wrap on purpose:

| Group | Keys | Where |
|---|---:|---|
| Hash compressions, mod 2^32 and 2^64 | 22 | `prim_sha256_block`, `prim_sha512_block`: `t1`, `t2`, `a`, `e`, the schedule `ww[i]`, the final `h[k] + a` |
| Masks from a bit or a flag (`0u256 - bit`, `x - 1u256`) | 20 | `borrow_mask`, `ct_eq_mask`, `pf_lt`, `pf_eq`, the table scans in `emul`/`pmul` (`hit`), `rist_abs`, `rist_encode`, `fsqrt`, `bip340_sign`, `pfrom_prim`, `prim_finv`, `prim_fsqrt`, `pf_mont_pow`, `pf_one`, `pc_*_mul`, `modmul256_ct.mb` |
| Modular arithmetic through the borrow | 19 | `addmod` (`m - b`, `a - gap + ...`), `submod`, `pf_add`, `pf_sub`, `pf_halve`, `prim_finv`, the final subtraction of `mont_mul` and `pf_mont`, `modmul256_ct.mb` |
| Montgomery limbs, mod 2^64 and 2^128 | 10 | `pf_mont` (`(a as u128) & mask`, five casts), `pf_n0` (Newton's iteration `x * (2 - m0 * x)` mod 2^64) |
| Other | 4 | `wnaf` (`d + (full - z)`, which detects its own carry with `s < d`); `ecdsa_put_int` (two masked offsets on out-of-range positions); one `assert` in a secp256k1 self-test |

Two observations shape the design:

- **Branch-free code computes on invalid inputs.** `prim_fadd` computes
  `pf_add(a, b, m)` and only then masks the result with `a < m & b < m`. With
  `b >= m`, `m - b` wraps (the census saw 2 such runs). This is the
  constant-time idiom, so the checked semantics cannot simply trap there. Code
  like this uses the wrapping operators, or field types that make the invalid
  input unrepresentable.
- **The census is a lower bound.** `let gap = m - b;` ran 4.0 million times
  and overflowed 4 times, all in the invalid-input tests of `prims.mb`.
  Without those tests the census would have missed the site. A site that
  never overflowed in a test can still overflow in production, so the
  migration (M3) goes by review rather than by census. Every addition in a
  hash compression is wrapping by specification, for example, and the 22
  hash keys are the compressions' complete set of additions.

**Gas.** The patch emits the success path of each check: the overflow test,
then a `JUMPI` whose target is the next instruction. Results are unchanged,
and the gas is exactly that of a check that does not fire. The 75 sites above
stay unchecked, as wrapping operators. "Elided" also skips every check that
the bit-length bounds of §2.3 prove cannot fire. Total gas over the 134 test
blocks:

| file or bundle | isa 1 gas | checked | elided | isa 2 gas | checked | elided |
|---|---:|---:|---:|---:|---:|---:|
| `keccak.mb` | 8,091,621 | +18.5% | +1.0% | 650,148 | +9.2% | +0.4% |
| `prims.mb` | 263,275,512 | +21.4% | +10.8% | 858,059 | +0.0% | +0.0% |
| `sha256.mb` | 6,498,775 | +5.2% | +4.8% | 1,317,721 | +6.3% | +3.9% |
| `sha512.mb` | 6,342,653 | +5.4% | +4.7% | 1,778,702 | +6.7% | +4.2% |
| `keccak_f.mb` | 2,417,607 | +5.9% | +0.8% | 2,417,607 | +5.9% | +0.8% |
| `keccak_flat.mb` | 2,237,032 | +19.0% | +0.9% | 2,237,032 | +19.0% | +0.9% |
| `modmul256.mb` | 818,245 | +11.2% | +11.2% | 818,245 | +11.2% | +11.2% |
| `modmul256_ct.mb` | 1,185,649 | +6.1% | +6.1% | 1,185,649 | +6.1% | +6.1% |
| Curve25519 | 507,124,718 | +85.5% | +0.3% | 39,019,175 | +6.9% | +0.0% |
| secp256k1 | 487,451,902 | +84.2% | +0.0% | 49,325,478 | +7.3% | +0.0% |
| ECDSA | 119,265,581 | +87.2% | +0.7% | 4,365,520 | +6.2% | +4.8% |
| ECDH | 100,981,227 | +97.4% | +0.0% | 600,594 | +2.7% | +2.4% |
| BIP-340 | 111,134,404 | +92.0% | +0.3% | 2,105,631 | +4.8% | +3.2% |
| Ed25519 | 122,765,308 | +95.4% | +0.2% | 2,331,651 | +6.3% | +4.8% |
| Ristretto255 | 7,353,750 | +105.0% | +0.0% | 180,720 | +3.1% | +0.1% |
| Protocol | 116,558 | +6.4% | +0.0% | 116,558 | +6.4% | +0.0% |
| Protocol-ristretto255 | 1,127,273 | +100.8% | +0.0% | 101,703 | +43.9% | +0.0% |
| Protocol-secp256k1 | 1,497,342 | +64.3% | +0.3% | 621,549 | +4.9% | +0.7% |
| **total** | 1,749,685,157 | **+76.3%** | **+1.9%** | 110,031,742 | **+7.2%** | **+0.7%** |

`check-lower-libs.sh --gas-report`:

| | isa 1 | checked | elided | isa 2 | checked | elided |
|---|---:|---:|---:|---:|---:|---:|
| `gas emul` | 3,665,123 | 6,809,187 | 3,665,123 | 34,198 | 34,198 | 34,198 |
| `gas sha256-64-bytes` | 522,204 | 550,218 | 547,642 | 90,424 | 96,934 | 94,358 |

Without elision, checked arithmetic nearly doubles the cost of isa-1 curve
code. Almost all of that comes from the limb products and column sums of
`mont_mul` (`a0 * bi` with both factors below 2^64). The bounds prove every
one of them safe. With elision, the constant-time scalar multiplications
`emul`, `emul_base`, `pmul` and `pmul_base` run no check at all (`gas emul` is
unchanged), and the ECDH and Ristretto255 bundles add +0.0% at isa 1. At isa 2
the multiplications are one `EC_SMUL`, so the few checks outside them weigh
more against a much smaller total (ECDH +2.4%). What remains is mostly
index arithmetic such as `ww[i - 16u64]`, which needs a lower bound on `i`
(§2.3); the two modmul examples, which are reference code; and the `prims.mb`
references (+10.8%: the `u128` column sums of `pf_mont` and the extended
Euclid of `prim_finv`), which only tests run, since the libraries call a prim
only at isa 2, where it is one `XOP`. The lowering
checks 232 of the 491 sites it emits, elides 184, and leaves 75 wrapping.

Cost of one check that does not fire, from single-operation entries:

| | isa 1 | isa 2 | sequence |
|---|---:|---:|---|
| `u256` `+` | +23 | +23 | `DUP2 ADD SWAP1 DUP2 LT JUMPI` |
| `u256` `-` | +20 | +20 | `DUP2 DUP2 GT JUMPI`, then `SWAP1 SUB` |
| `u256` `*` | +63 | +107 | low word `MUL`; overflow iff `MULMOD(a, b, 2^256-1)` differs from the low word mod `2^256-1` (exact, since the high word is below `2^256-1`). `MULMOD` costs 52 at isa 2 |
| `uN` `+ - *`, N < 256 | about +14 | about +14 | `DUP1 PUSH N SHR JUMPI`, replacing the result mask `PUSH AND` |
| narrowing `as` | about +14 | about +14 | the same high-bits test, replacing the mask |

### 2. Integer semantics

#### 2.1 Operators

| Operation | Today (`main`) | WS16 |
|---|---|---|
| `a + b`, `a - b`, `a * b` on `uN` | wraps mod 2^N | traps on overflow: sticky `ArithmeticOverflow` in the interpreter, lowered `TRAP 6` (next to #174's 5). Lowering classes it `UNKNOWN`, as it does every sticky trap |
| `a +% b`, `a -% b`, `a *% b` | n/a | wraps mod 2^N: today's `+ - *`, byte for byte the same bytecode |
| `checked_add(a, b)`, `checked_sub`, `checked_mul` | n/a | `Checked<uN> { ok, v }`. `v` is the wrapped result and `ok` is false on overflow, so these also serve as Rust's `overflowing_*`. Branch-free |
| `saturating_add(a, b)`, `saturating_sub`, `saturating_mul` | n/a | clamps to `0` or `2^N - 1`. Branch-free (a mask over the `checked_*` flag) |
| `x as uM`, M ≥ N | zero-extends | unchanged |
| `b as uM`, `b: bool` | 0 or 1 (WS14 decision 12); no bytecode | unchanged: never traps |
| `x as uM`, M < N | keeps the low bits | traps when `x >= 2^M`. The check is elided when the bounds prove that `x` fits. `(x & 0xFFFFFFFFu256) as u32` is the way to truncate, and it costs what today's `as` costs (one `AND`) |
| `<<`, `>>` | #174's rules | unchanged. A left shift drops high bits, as in Rust. It is a bit operation, not arithmetic |
| `/`, `%` | #174: trap on a zero divisor | unchanged |
| constant expressions | wrap, then the `const` type check catches only values that do not fit | an overflowing `+ - *` or narrowing `as` is a compile error (L0420, L0421). One `const` in `lib/lang` has arithmetic (`P - 1u256` in `ED_DESC`), and it does not overflow |
| `for` loop counter | internal increment | unchanged; the bound is the end value |

The wrapping operators are new tokens. `a + %b` does not parse today,
because `%` cannot start an expression, so `+%` breaks no existing program.
Their names follow Zig. Rust spells them `wrapping_add`, but the 22 hash keys
would then read `wrapping_add(wrapping_add(wrapping_add(hh, big1), ch), ..)`
(decision 2).

#### 2.2 Lowering

Each checked operation computes its overflow flag on the stack. A taken
`JUMPI` goes to one out-of-line `TRAP 6` block per function, recorded against
the operator's span in the source map, as #174 does for reason 5. The success
path therefore costs the sequence in §1 and nothing else. The interpreter
checks every operation dynamically; a check that the bounds elide can never
fire, so the interpreter and the bytecode trap at the same span. The test
drivers' differential maps `ArithmeticOverflow` to reason 6 in the same way
#174 maps reason 5.

#### 2.3 Bit-length bounds (normative)

The checker computes an upper bound `bits(e)` on the bit length of every
integer expression. A check is elided exactly when the bound proves the
operation cannot overflow:

| Expression | `bits` |
|---|---|
| literal, integer `const` | its bit length |
| `len(..)` | 64 |
| `a & b` | min |
| `a \| b`, `a ^ b` | max |
| `a >> k`, `a << k`, constant `k` | `bits(a) - k`, `bits(a) + k` |
| `a + b` (checked or `+%`) | `max + 1` |
| `a * b` | `bits(a) + bits(b)` |
| `a / b`, `a % b` | `bits(a)`, `min(bits(a), bits(b))` |
| `x as uM` | `bits(x)` |
| `declassify(x, ..)` | `bits(x)` (M4: it is the identity, so qualifiers leave the bytecode unchanged) |
| any `bool` expression | 1 |
| `iN` expression that may be negative | 256, or B for an `Int<B>` above 256 bits |
| local | the join over every `let`, every assignment and, for a loop variable, the end bound; iterated to a fixpoint per function |
| anything else (`-`, `~`, calls, fields, indices) | the type width |

Every result is capped at the type width. `a + b` needs no check when
`max(bits) < N`, `a * b` when `bits(a) + bits(b) <= N`, and `x as uM` when
`bits(x) <= M`. `-` is never elided by bit lengths. For signed types only a cast
is elided: `x as iM` when `bits(x) < M`, and `iN as iM` when `N <= M`. A bound of
256 on an `iN` means the sign is unknown, so `iN as u256` keeps its check.
`UInt<B>` and `Int<B>` follow the same rules with B for N. A local of such a type
whose bound still grows after 256 passes gets its type width. The analysis is
flow-insensitive per function. It is about 150 lines in the prototype, and it
is sound because every rule is an upper bound. The rules are normative (decision
5) because WS14 depends on them (§3): an operation the bounds prove is
not a branch, so its operands may be secret.

**A known gap, left for later:** `ww[i - 16u64]` in a loop `for i in 16..64`
needs lower bounds. An interval domain (`[lo, hi]` per local) would elide it,
and it is what remains of SHA's +4 to 5%. It is an extension that only removes
checks, so it can come after M4 without changing semantics.

### 3. Checks on secrets (WS14)

A check that is not elided branches on its operands. #178 already names the
consequence (§5 there): on a secret operand, a trap is a secret-dependent
exit. There are two ways to resolve it:

- **(a) Reject.** A checked `+ - *` or narrowing `as` that the bounds do not
  prove, with a secret operand, is a sink (L0422). The help points to `+%`, a
  field type, or a mask that makes the bound provable. Proven operations, the
  wrapping operators, `checked_*`, `saturating_*` and every field operation are
  not sinks.
- **(b) Flag and mask.** OR each overflow flag into a frame-local sticky word
  without branching, and trap once at function exit. This costs about as much
  as (a): a branch-free carry is about 6 operations, against 4 plus a
  `JUMPI`. It still leaks one bit at exit (whether any overflow happened), and
  the trap loses its span.

**Recommended: (a)** (decision 6). On the host, the checks use `LT`/`GT`, and
`u256` `*` uses `MULMOD`. Both are variable-time (#178 §1; VM README §5), so a
check on a secret also leaks on the host even if it never fires. Per §1, the
constant-time scalar multiplications run no unproven check, so (a) adds no
site there. The signing bundles still execute a few unproven checks (ECDSA
+0.7% at isa 1). M4 lists them, and #178's taint prototype decides which of
them see a secret before M4 merges. A row joins #178's sink table:

| Sink | Why it leaks in the VM | Lowering |
|---|---|---|
| operand of an unproven checked `+ - *` or narrowing `as` | the overflow `JUMPI`; host `LT`/`GT`/`MULMOD` | §2.2 |

### 4. Field types

#### 4.1 Declaration

```text
const P: u256 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;
field Fe = P;                 // GF(2^255 - 19)
field Scalar = 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EDu256;
```

A `field` declaration introduces a nominal type. Two declarations with the same
modulus are different types. The modulus is an integer constant expression
(literal or `const`). The checker requires:

- `m` odd and at least 3. Below 2^256 this is the precompile's descriptor rule (VM
  README §3). §4.6 covers a larger `m`.
- **`m` prime, and proven so** at compile time (decision 8). For `m < 2^64`
  the test is a proof: deterministic Miller-Rabin with Sinclair's 7 bases.
  Above 2^64, `m` must either be on a built-in list of standard primes, or
  carry a primality certificate in the declaration. The list holds the field
  primes and group orders of Curve25519/Ristretto255, secp256k1, P-256 and
  BN254, plus any WS20 adds; each entry cites its published primality proof
  (SafeCurves for the curve primes and orders). A certificate is Pocklington's:
  a factorisation `m - 1 = F * R` with `F > sqrt(m)`, the prime factors of
  `F`, and a witness `a` for each, checked by the checker in a few modular
  exponentiations. Each factor above 2^64 needs its own certificate, nested
  in the same clause (a Pratt tree). A probable-prime test is never accepted,
  so the precompiles' field guarantees, which hold for prime `m` only (VM
  README §4, "Composite moduli"), always apply.
- the least quadratic non-residue `z`, the operand `F_SQRT` needs, is found
  by Euler's criterion. A search over `2..2^16` finds it for every modulus
  in the repository; failing it is L0426.

For `m < 2^256` the checker also computes the Montgomery constants `n0 = -m^-1 mod 2^64`,
`R mod m` and `R^2 mod m` (R = 2^256). The libraries hold these today as
hand-written `P_N0`, `P_R2`, `L_N0` and the like, checked by self-tests. Those
constants and self-tests go away.

**Why per-field declarations, not a generic `Fp<M>`** (decision 7): the
language has no generics, no type aliases and no imports. A generic modulus
would still need a per-field place for `z` and the Montgomery constants. It
would also need generic functions before a single helper could be written
once. The libraries are written per field already: `fe_*` and `s*` in each
curve library, and the two curve libraries share function names. A nominal
type also gives the diagnostics a name (`Fe`, not `Fp<0x7FF..ED>`). If WS17
brings generics, `Fp<M>` can be added as sugar for a declaration.

#### 4.2 Values, operators and built-ins

A field value is always canonical (`0 <= v < m`), and one word for `m < 2^256`. That is a type
invariant, so no operation needs a range check, and #178's group C (`a >= L
|| b >= L` on secrets) disappears.

| Form | Meaning | isa 2 | isa 1 |
|---|---|---|---|
| `a + b`, `a - b`, `a * b` | mod `m` | `F_ADD`, `F_SUB`, `F_MUL` (`F_SQR` when both operands are the same local) | branch-free bytecode (§4.4) |
| `-a` | `m - a`, or 0 | `F_NEG` | branch-free |
| `a / b` | `a * b^-1`; **traps** if `b = 0` (`TRAP 5`, the reason #174 uses for division) | `F_INV`, then `F_MUL`; the trap jump reads `F_INV`'s status | constant-time inversion, then the status test |
| `inv(a)` | `a^-1`; traps if `a = 0` | `F_INV` | as above |
| `try_inv(a)` | `Checked<Fe>`, `{ false, 0 }` for 0 | `F_INV`, status as `ok` | constant time |
| `sqrt(a)` | `Checked<Fe>`: the even root, `{ false, 0 }` for a non-square (`F_SQRT`'s semantics) | `F_SQRT` with the declaration's `z` | constant-time Tonelli-Shanks, or the closed forms for `m = 3 mod 4` and `5 mod 8` |
| `pow(a, e)`, `e` of any unsigned type | `a^e`, `0^0 = 1` | `F_POW` for `e: u256` | a fixed 256-step ladder |
| `a == b`, `a != b` | equality of the values | `EQ` | `EQ` (on Montgomery words, §4.4) |
| `select(c: bool, a, b)` | `a` if `c`, else `b`, for `bool`, a field or an unsigned integer; branch-free, so `c` may be secret | `ct_select` over the 0/1 word | the same |
| `<`, `%`, `&`, shifts, `+%`, `~` | not defined (L0424) | | |
| unsuffixed literal where an `Fe` is expected, `const X: Fe = ...` | the value; L0425 if it is `>= m` | constant | constant (pre-converted) |

The `+ - *` and `-a` status of `F_*` is always 1 for canonical operands and a
valid declared modulus, so lowering pops it without a check. Field arithmetic
never overflows, so it never traps; only `/` and `inv` trap. Mixing a field
with an integer or with another field is a type error (L0423), with no
implicit conversion.

`Checked<T>` is a built-in struct `{ ok: bool, v: T }`, and it is the
language's only generic type (decision 12). It appears in `checked_*`,
`try_inv`, `sqrt` and the conversions below. Users can name it in
annotations. Today each library declares its own `FRes`, `PrimRes` and `ERes`
for this, and `FRes` becomes `Checked<Fe>`.

#### 4.3 Conversions

Each conversion is an associated built-in of the field type. The path syntax
`Fe::name(..)` is new, and it is shared with WS17's namespaces (decision 11).

| Built-in | Result | Notes |
|---|---|---|
| `Fe::from_u256(x)` | `Checked<Fe>`; `ok` iff `x < m` | canonical check, branch-free (`borrow_mask`) |
| `Fe::reduce(x)`, `x` of any unsigned type | `x mod m` | branch-free. When `2^256 / m` is small (every curve modulus here: at most 3 for `2^255 - 19`), that many masked subtractions. Otherwise a Barrett reduction with checker-computed constants. This holds at both ISAs, since no precompile reduces a non-canonical operand. It is #178's `ct_reduce` (group B) |
| `Fe::reduce_wide(lo: u256, hi: u256)` | `(hi * 2^256 + lo) mod m` | branch-free: `reduce(hi) * (2^256 mod m) + reduce(lo)`, which is one `F_MUL` and one `F_ADD` at isa 2. Replaces `mb_scalar_wide`, `ed25519_mod_l_64` and `mbg_scalar_from_wide` |
| `Fe::from_le_bytes(b: [u8; K])`, `Fe::from_be_bytes` | `Checked<Fe>`; `ok` iff the integer is `< m` | **the canonical check**: non-canonical encodings (`S >= L` in Ed25519, `r >= N` in ECDSA, `x >= P` in a point encoding) are rejected, never reduced. `K = ceil(bits(m) / 8)`, so 32 for every current field and 2 for `q = 3329` |
| `Fe::reduce_le_bytes(b: [u8; 2K])`, `Fe::reduce_be_bytes` | wide reduction from bytes | hash-to-scalar, RNG draws |
| `Fe::value(x)` | the canonical integer | a `u256` for `m < 2^256`, otherwise a wider type (§4.6) |
| `to_u256(x)` | the canonical integer | a free built-in resolved by the argument's type, like `len` (decision 11) |
| `to_le_bytes(x)`, `to_be_bytes(x)` | `[u8; K]` | canonical encoding |

There is no `as` between fields and integers. `as` keeps its meaning of
integer width conversion.

#### 4.4 Representation: Montgomery, hidden

The language never exposes the representation. Only the conversions of §4.3
observe a field value, so the lowering may choose the representation per ISA:

- **isa 2 and the interpreter: canonical.** This is the `F_*` operand format.
  The interpreter implements field arithmetic natively on `U256`, separately
  from any library code, so it stays an independent oracle (plan §3 rule 4).
- **isa 1: Montgomery** (`x R mod m`). Then `a * b` is one `mont_mul`: 3,031
  gas against 6,433 for today's `fe_mul`, which converts back after every
  product. The fixed addition chains (`fm_pow250`, `fm_pow223`) already work
  this way by hand. `+`, `-` and `==` work unchanged on Montgomery words.
  `from_*` and `to_*` each cost one `mont_mul`, and constants are converted at
  compile time. This is milestone M8b. M8a ships canonical form at isa 1 first.

The entry ABI stays canonical at both ISAs. The lowering converts a
field-typed entry parameter or result at the boundary, so a manifest, a
differential test or a host sees the same bytes at isa 1 and isa 2.

The isa-1 bodies are a **prelude**: `lib/lang`'s own branch-free routines
(`addmod`, `submod`, `mont_mul`, `mont_pow`, the Barrett reduction), held as
one language-source template in this crate (`include_str!`). It is
instantiated per declared field with the checker's constants, as hidden
functions (`$Fe.mul`). The prelude is constant-time by construction, because
it is the same code that `lower ct` already checks for `emul`. Its tests are
differential: prelude at isa 1, `F_*` at isa 2, and the native interpreter
agree on random, edge (0, 1, `m - 1`) and non-residue inputs. They run for
every field in `lib/lang`, plus 3329, 8380417 and the BLS12-381 scalar order.

#### 4.5 Secrets

Every field operation is constant-time: the `F_*` precompiles fall under the
VM's constant-time contract (VM README §5), and the prelude is branch-free.
None of them is a sink. The modulus is a compile-time constant, so #178's
rule "the modulus of a `prim_*` is public" holds by construction. Two forms
test for zero, and so are sinks for a secret operand:

- `/` and `inv` trap on zero, and the trap is a branch on `x == 0` (L0427).
  `try_inv` is the constant-time form.
- For a secret nonce or key, zero has negligible probability. #178's pattern
  applies: `let r = try_inv(k); if declassify(!r.ok, "k = 0 has probability 2^-252") { ... }`.

`from_*` computes its canonical flag branch-free. Branching on the flag of a
secret input is the ordinary `if` sink.

#### 4.6 Moduli above 256 bits

A modulus may have as many bits as an [integer type](#wide-integers) (M22 of the
unified language specification):

```text
field P384 = 19701170938771641135422761257197133105078663893908567237058111856321074566568481366767087401376662156823744947346407
    by { 2: 3, 3^228: 5, 7: 2, 231589: 2 };

fn canonical(x: P384) -> UInt<512> { return P384::value(x); }
```

- The rules of §4.1 hold at every size. The built-in list ends at 256 bits, so a
  larger modulus always needs a certificate. A modulus above `max_integer_bits`
  is L0214, which is reported before the certificate is checked.
- A value takes `word_bits(m) / 256` words of storage and `K = ceil(bits(m) / 8)`
  bytes in its encoding. The 384-bit field above has 2 words and 48 bytes.
- `F::value(x)` is a `UInt<word_bits(m)>`, which is `u256` for a modulus of at most
  256 bits.
- `F::reduce(x)`, `F::new(x)` and the exponent of `pow(a, e)` take any unsigned type, for a field
  of any size. An unsuffixed literal there is a `u256`.
- `to_u256`, `F::from_u256` and `F::reduce_wide` name `u256` and are L0424 for a
  larger modulus. Use `F::value`, `F::reduce` and the byte functions instead.

The other operators, functions and secrecy rules of this section do not change.

### 5. Migration of `lib/lang`

#### 5.1 Checked arithmetic (M3, before M4 switches the default)

- **22 hash keys** (§1): all 36 additions of `prim_sha256_block` and
  `prim_sha512_block` become `+%`.
- **20 mask sites** become `0u256 -% bit`. Where the bit is a comparison,
  they use #178's `bool as u256` (decision 12 there).
- **19 modular-borrow sites** become `-%`/`+%`. Most of them disappear later,
  in M9, when the curve code moves to field types.
- **10 Montgomery-limb sites** in `prims.mb`: the five casts become
  `(a & MASK64) as u128` (provable, so no check), and `pf_n0` uses `*%`/`-%`.
- **`wnaf`** uses `checked_add`: its `s < d` test is exactly the `ok` flag.
  `ecdsa_put_int` uses `-%`.

Counting each copy in the two curve libraries and `prims.mb`, that is about
110 operator edits, with no change in gas.

As landed, M3 is 113 operator edits in `lib/lang` and 5 in
`examples/lang/modmul256_ct.mb`. Every test block's lowered artifact is byte
for byte the same at both ISAs, and `lib/lang/test-gas-isa1.txt` and
`-isa2.txt` pin each test's gas (`check-lower-libs.sh`; `MILKYBAR_BLESS=1`
rewrites them). Two items wait for later milestones: the six narrowing casts
of `pf_mont` and `pf_n0` stay `as`, because `(a & MASK64) as u128` lowers to
fewer instructions (M4 rewrites them with checked `as`), and `wnaf` uses
`+%` with its `s < d` carry test until `checked_add` lands (M5, §5.4). Wrapping operators
lower to today's bytecode, and the narrowing casts cost the same `AND`. The M4
PR then changes only the compiler, and every test block passes with the gas
of the "elided" column in §1.

#### 5.2 Field types (M9, one PR per library)

| Library | Becomes field-typed | Goes away |
|---|---|---|
| `ed25519.mb` | `field Fe = P; field Scalar = L;`. `EPoint`'s coordinates are `Fe`, and `eadd`, `edbl`, `eneg`, `on_curve`, `encode`, `decode` and the niels tables use operators | `fe_add`, `fe_sub`, `fe_mul`, `fe_inv`, `fe_pow_p58`, `fm_*`, `fadd`, `fsub`, `fmul`, `fmul_ref`, `fmul_mont`, `fneg`, `finv`, `fsqrt`, the `s*` family, `P_N0`, `P_R2`, `L_N0`, `L_R2`, `P_Z`, `L_Z` and their self-tests; `FRes` becomes `Checked<Fe>` |
| `secp256k1.mb` | `field Fe = P; field Scalar = N;`, with `Point` and `PPoint` coordinates as `Fe` | the same family, plus `fe_pow_sqrt` and `fm_pow223` |
| `ristretto255.mb` | `rist_sqrt_ratio`, `rist_abs`, `rist_encode`, `rist_map` on `Fe` | the `ct_select(0u256 - bit, ..)` negations become `select(is_neg, -x, x)`, with the parity from `to_u256(x) & 1u256` |
| `ed25519_sig.mb`, `ecdsa_secp256k1.mb`, `bip340.mb`, `ecdh_secp256k1.mb` | scalar arithmetic on `Scalar`, with `from_*_bytes` for `S`, `r`, `s` and keys | the range checks `a >= L`, `>= N`, `ed25519_mod_l_64`/`_u256` (`Scalar::reduce_le_bytes`) |
| `mb_ristretto255.mb`, `mb_secp256k1.mb`, `mb_protocol.mb` | the adapters name the scalar type (§6) | `mb_scalar_wide`, the `v >= MBG_Q` decode check |
| `prims.mb` | nothing. It stays the precompile contract over `u256` | |
| `addmod`, `submod`, `mulmod`, `mulmod_ref`, `mulmod_mont`, `mont_mul`, `powmod`, `mont_pow`, `is_probable_prime`, `is_non_residue` | stay as `u256` helpers with explicit `+%`/`-%`, used by the self-tests on arbitrary moduli and, until it moves into the prelude, by nothing else | |

**Churn estimate.** Outside the tables and tests, 384 lines call one of the
helpers above: 155 in `ed25519.mb`, 156 in `secp256k1.mb`, 45 in
`ristretto255.mb`, 15 in `prims.mb`, and 13 in the signature libraries and
adapters. Adding struct and signature changes, about
450 changed lines, with roughly 250 lines deleted (the helpers, constants and
their self-tests). The rewrite is mechanical: `fe_mul(fe_add(a, b), c)`
becomes `(a + b) * c`. Conformance vectors do not change, because the
encodings are the same bytes.

**Gas per operation, before and after**, single-operation entries with the
117-gas entry overhead subtracted:

| | isa 1 today | isa 1 after | isa 2 today | isa 2 after |
|---|---:|---:|---:|---:|
| base field `+` (`fe_add`) | 404 | about 311 (one prelude call) | 164 (`fe_add` → XOP) | 71 (inline `F_ADD`) |
| base field `*` (`fe_mul`) | 6,433 | 3,031 (Montgomery, M8b) | 212 | 119 (`F_MUL`) |
| base field inverse (`fe_inv`) | 856,763 (fixed chain) | about the same (chain in the prelude) | 3,423 | 3,345 (`F_INV`) |
| scalar `+` (`addmod(a, b, L)`, generated code) | 311 | about 311 | 311 (bytecode) | 71 |
| scalar `-` (`submod`) | 284 | about 284 | 284 (bytecode) | 71 |
| scalar `*` (`mulmod(a, b, L)`) | 6,371 | 3,031 | 6,371 (bytecode) | 119 |
| scalar inverse (`powmod(a, L - 2, L)`) | 1,042,491 | about 1,042,000 | 3,505 | 3,345 |
| for scale: `addmod` written inline, no call | 111 | | 111 | |

At isa 2, `F_ADD` (71, including its memory operands) is cheaper than
`addmod` written out inline (111). Lowering every field operation to `F_*` at
isa 2 therefore costs nothing, and it is the hook symvm wants (§6).

**Whole protocols.** A throwaway prototype of the scalar half of M9, which
is also symvm M6, has 18 lines in which `addmod`, `submod` and `mulmod` call `prim_f*` at isa 2.
With it, `scripts/measure-vm-coverage.sh 8 2` reports, for the honest sessions of
all 135 protocols that generate, 391,157,531 gas before and 387,934,832 after
(**−0.82%**). Every run still agrees with `milkybar run`, and every VIOLATED
replays as before. Sessions spend their gas on hashing, codecs and `EC_*`, not
on scalar arithmetic. So field types are worth having for safety and for
symvm. Their gas benefit is large at isa 1 (multiplication halves) and small
at isa 2.

#### 5.3 Checked by default (M4, as landed)

`+ - *` and narrowing `as` trap as §2.1–2.2 describe; L0420, L0421 and L0428
are reported. A check the bounds prove is not emitted, and a proven narrowing
`as` emits no code at all (not even the mask), so `(a & MASK) as u128` costs
one `AND`. The trap jump goes to an out-of-line `TRAP 6` per site, after the
function's `RET`, so the success path has no `JUMPDEST`. `pf_mont` and `pf_n0`
take their limbs as `(a & PF_MASK64) as u128`: one `pf_mont` call costs 5,632
gas on M3, 5,440 with the rewritten casts alone, and 6,168 with the checks on
its `u128` column sums; `pf_n0`'s bytecode is unchanged (890 gas). Every test
block passes at both ISAs, and the gas of all 136 is pinned in
`lib/lang/test-gas-isa{1,2}.txt`:

| file or bundle | isa 1 | §1 elided | isa 2 | §1 elided |
|---|---:|---:|---:|---:|
| `keccak.mb` | +0.9% | +1.0% | −0.1% | +0.4% |
| `prims.mb` | +8.9% | +10.8% | +0.0% | +0.0% |
| `sha256.mb` | +4.4% | +4.8% | +3.3% | +3.9% |
| `sha512.mb` | +4.2% | +4.7% | +3.5% | +4.2% |
| `keccak_f.mb` | +0.7% | +0.8% | +0.7% | +0.8% |
| `keccak_flat.mb` | +0.8% | +0.9% | +0.8% | +0.9% |
| `modmul256.mb` | +10.7% | +11.2% | +10.7% | +11.2% |
| `modmul256_ct.mb` | +0.0% | +6.1% | +0.0% | +6.1% |
| Curve25519 | +0.2% | +0.3% | +0.0% | +0.0% |
| secp256k1 | +0.0% | +0.0% | +0.0% | +0.0% |
| ECDSA | +0.6% | +0.7% | +4.3% | +4.8% |
| ECDH | +0.0% | +0.0% | +2.1% | +2.4% |
| BIP-340 | +0.3% | +0.3% | +2.8% | +3.2% |
| Ed25519 | +0.2% | +0.2% | +4.3% | +4.8% |
| Ristretto255 | −0.0% | +0.0% | −0.1% | +0.1% |
| Protocol | −1.2% | +0.0% | −1.2% | +0.0% |
| Protocol-ristretto255 | +0.0% | +0.0% | +0.3% | +0.0% |
| Protocol-secp256k1 | +0.2% | +0.3% | +0.4% | +0.7% |

`gas emul` is unchanged at both ISAs (3,607,779 and 34,198), and `gas
sha256-64-bytes` goes from 522,204 to 545,585 at isa 1 and from 90,424 to
93,837 at isa 2. Every row is at or below §1's column except
Protocol-ristretto255 at isa 2 (+0.3%, 264 gas). It is lower than §1 because
the success path has no `JUMPDEST`, proven narrowing casts are free, and M3
made `modmul256_ct.mb`'s five sites wrapping. The bases moved since §1 (WS14
M4 changed `prims.mb` and the curve code), so the table compares percentages.

#### 5.4 `checked_*` and `saturating_*` (M5, as landed)

The six built-ins take two operands of one `uN` type; an unsuffixed literal
takes the other operand's type, as in `select`. Their names are reserved, like
the field built-ins'. `checked_*` returns the built-in `Checked<uN>` (M6's
`Checker::checked_type`, one struct per `T`), and `saturating_*` returns `uN`.
Neither traps, and neither is a secrecy sink: the result, `ok` included, has
the operands' label. Lowering computes `[v, ok]` without a branch, with the
flag of the M4 check for the same operator and width (§1), then stores the two
words into a `Checked` slot, or clamps: `v & (0 - ok)` for `saturating_sub`,
and `(v | (ok - 1))` masked for `saturating_add` and `saturating_mul`. The
bounds are not consulted. Gas for one call that keeps its result, against 117
for `a +% b` on `u256` (isa 1, `lower run`):

| | `checked_add` | `checked_sub` | `checked_mul` | `saturating_add` | `saturating_sub` | `saturating_mul` |
|---|---:|---:|---:|---:|---:|---:|
| `u256`, isa 1 | 183 | 186 | 222 | 144 | 143 | 183 |
| `u256`, isa 2 | 183 | 186 | 266 | 144 | 143 | 227 |
| `u64`, both | 192 | 195 | 194 | 159 | 152 | 161 |

`checked_*` includes the struct's two stores and the `.ok` load. `wnaf` in
`ed25519.mb` and `secp256k1.mb` now reads `let s = checked_add(d, full - z);`
and sets the carry on `!s.ok`. It costs 15 gas more per call and 39 more per
negative digit (68,102 to 68,156 for an all-ones scalar), so the five bundles
that run a NAF at isa 1 change by at most +0.004% (Ed25519, +4,782 over all
its tests), and the pins in `lib/lang/test-gas-isa1.txt` move only for the
vartime tests. At isa 2 the NAF is inside `EC_SMUL_VT`/`EC_MSM_VT`, and
`test-gas-isa2.txt` is unchanged; `gas emul` and `gas sha256-64-bytes` are
unchanged at both ISAs.

### 6. Protocol tier, symvm and WS20

**Protocol `Scalar`.** `milkybar-proto`'s generator turns `a + b` on scalars
into `addmod(a, b, MBG_Q)`, `-a` into `submod(0u256, a, MBG_Q)`, `inv(a)` into
`mbp_inv`, and a literal into `{n}u256`. `mbp_inv` traps on zero with an
out-of-bounds read (`guard[past]`), because the language has no trap
statement. With field types:

- the scalar type comes from the curve library (`field Scalar = L;` in
  `ed25519.mb`, `= N;` in `secp256k1.mb`), and `MBG_Q` stays the adapter's
  constant;
- the generator emits `Scalar` for scalar state fields and draws, and emits
  `a + b`, `-a` and `inv(a)` directly. Literals are unsuffixed, and L0425
  rejects one that is not below `q`;
- `mbp_inv` goes away, and the protocol tier's `inv(0)` error becomes `TRAP 5`
  at the generated line, which symvm M2's source map points back to the
  protocol span;
- `mb_scalar_decode` becomes `Scalar::from_le_bytes` (or `_be_`), and
  `mb_scalar_from_wide` becomes `Scalar::reduce_le_bytes`;
- under WS14 (#178 §5), a secret scalar's `inv` is emitted as `try_inv` plus
  one `declassify` of the zero test, with reason `inv(0) is a protocol runtime
  error`.

`Point` stays the curve library's struct; a group is not a field.

**symvm (#175).** At isa 2, every scalar operation of a generated program is
then an `F_*` op mod `q`. §4.3 there already lifts those to `Poly` add, sub,
neg, mul and `inv`. The intrinsic rows for `addmod`, `submod`, `mulmod`,
`powmod` and `mbp_inv` are not needed, which is decision 4 there reached
through types rather than hand-written dispatch. The manifest can carry
the field type of each slot (`Scalar`, canonical mod `q`), so the lifter's tag
for a word comes from the type rather than from pattern-matching bytecode.
The 18-line prototype of §5.2 is enough for symvm's M6 by itself: decision 13
recommends landing it now and letting WS16 M9 turn it into types later.

**WS20, small moduli.** The declaration takes any odd prime of at least 3, so
`field Zq = 3329;` (ML-KEM) and `field Zq = 8380417;` (ML-DSA) are fields,
and their arithmetic is constant-time and canonical with no new rule. What
fits and what does not:

- **Fits:** coefficients as `Zq` values, and polynomials as `[Zq; 256]` with
  library NTT code. The bytes conversions give the 12-bit and 23-bit packing
  only per coefficient (`K = 2` or `3` bytes). The bit-packed encodings of
  FIPS 203 and 204 stay library code over integers.
- **Costly:** at isa 2, `F_MUL` is priced for 256-bit operands (56 gas plus
  memory operands) whatever the modulus. For `m < 2^128`, a product fits one
  word, so a single-word Montgomery or Barrett sequence in bytecode is cheaper
  (`MUL`, two shifts, a masked subtraction). The lowering may pick it per
  field. That is an optimisation with no semantic change, and it waits until
  WS20 has a benchmark.
- **Does not fit:** polynomial rings as types, noise, approximate equality,
  decryption failure, and an NTT precompile. These are WS20's, and they need
  vm-isa-3 (decision W1). WS16 provides only the coefficient field.

### 7. Diagnostics

Messages follow WS19 (rustc style, the registry in `milkybar-core`). #178
reserved `L0400–L0419`, and this design reserves **`L0420–L0439`**. WS19's
registry assigns the final numbers. The programs below are illustrative.

```text
error[L0422]: overflow check on a secret value
  --> sig.mb:9:13
   |
 4 | fn sign(seed: secret bytes, msg: bytes) -> public [u8; 64] {
   |         ---- `seed` is secret here
...
 9 |     let s = r + h;
   |             ^^^^^ the overflow check branches on `r`, which depends on `seed`
   |
   = note: `r` may need all 256 bits; the bounds cannot prove that `r + h` fits `u256`
   = help: for arithmetic mod L, make `r` and `h` a `Scalar` (`field Scalar = L;`)
   = help: if wrapping is intended, write `r +% h`

error[L0423]: mismatched types: `Fe` and `u256`
  --> fe.mb:12:19
   |
12 |     let x = a.x * 2u256;
   |             ---   ^^^^^ `u256`
   |             |
   |             `Fe`
   |
   = help: write `2` (an `Fe` literal) or `Fe::reduce(2u256)`

error[L0425]: literal is not below the modulus of `Scalar`
  --> k.mb:3:21
   |
 3 |     let k: Scalar = 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EE;
   |                     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ this is `L + 1`
   |
   = note: field values are canonical; `Scalar::reduce(..)` reduces explicitly
```

| Code | Error |
|---|---|
| L0420 | `+ - *` overflows in a constant expression |
| L0421 | narrowing `as` of a constant that does not fit |
| L0422 | an overflow check that the bounds do not prove, on a secret operand (WS14) |
| L0423 | a field mixed with an integer or with another field |
| L0424 | an operator that fields do not have (`<`, `%`, bit operators, shifts, `+%`), or a function that needs a modulus of at most 256 bits (§4.6); the help names the conversion |
| L0425 | a field literal or constant not below the modulus |
| L0426 | an invalid `field` declaration: a non-constant modulus, even, below 3, composite (the note gives the witness), above 2^64 with neither a built-in entry nor a valid certificate (the note names the failing check), or no non-residue below 2^16 |
| L0427 | `/` or `inv` on a secret divisor (the zero test); the help suggests `try_inv` |
| L0428 | (warning) a wrapping operator that the bounds prove can never wrap; use the checked form |

Run-time overflow is not a diagnostic. It is `TRAP 6`, which `lower run`,
`run-tests` and the symvm M2 source map report as `trap_site` with the
operator's span, as for #174's reason 5.

### 8. Milestones

Each milestone is one small PR with its own tests. M1–M5 (integers) and
M6–M10 (fields) are independent tracks.

- **M0** (this PR): the design and the measurement script, which is deleted now.
- **M1, wrapping operators:** the `+% -% *%` tokens, AST, IR, pretty-printer,
  interpreter and lowering. They have today's semantics, and there is no other
  change.
- **M2, bounds:** §2.3 in the checker, as an IR annotation per operation, with
  a unit test per rule and a soundness property test (random programs, the
  interpreter's values never exceed the bound). Nothing consumes it yet.
- **M3, `lib/lang` migration:** the ~110 edits of §5.1. Gas is identical, and a
  test pins the gas of all 134 test blocks.
- **M4, checked by default:** the interpreter trap, the lowering checks with
  elision, `TRAP 6`, checked narrowing `as`, L0420/L0421/L0428, and a
  differential test that both sides trap at the same span. The gas report
  before and after must match §1's "elided" column. `lib/lang/README.md`'s
  integer table (from #174) is updated.
- **M5, `checked_*`, `saturating_*` and `Checked<T>`**.
- **M6, field types in the front end:** `field` declarations with the
  primality test, the type rules, the operators, the built-ins and
  conversions, and the interpreter's native arithmetic. L0423–L0427.
- **M7, isa 2 lowering:** inline `F_*`, with differential tests against the
  interpreter on every field in `lib/lang` and on the WS20 moduli.
- **M8a, isa 1 lowering, canonical form:** the prelude. **M8b, Montgomery
  form at isa 1.** Gas is reported before and after.
- **M9, `lib/lang` on field types:** one PR each for scalars (both curves and
  the signature libraries), the Ed25519 field, the secp256k1 field and
  Ristretto255. Each PR reports `check-lower-libs.sh --gas-report` and the
  per-bundle gas at both ISAs, with conformance unchanged.
- **M10, the generator emits `Scalar`** (`milkybar-proto`), and `mbp_inv` is
  removed. Every protocol session is byte-identical on the wire, the gas of
  the honest sessions is reported, and the VIOLATED replays are unchanged.
- **With WS14 M2:** L0422 and L0427 join #178's checker, and §3's sink row
  joins its table.

### 9. Owner decisions

Each decision has a recommendation.

1. **Checked by default.** Recommended: `+ - *` trap on overflow. Wrapping is
   explicit, as Rust does it in debug builds and as Swift and Zig always do.
   The measured cost after elision is +1.9% at isa 1 and +0.7% at isa 2
   (§1). The alternative, wrapping by default with opt-in checks, keeps H4's
   silent failure for user code.
2. **Wrapping syntax.** Recommended: the operators `+% -% *%` (Zig), and
   functions only for `checked_*` and `saturating_*`. The 22 hash keys would
   be unreadable as nested `wrapping_add` calls.
3. **Narrowing `as`.** Recommended: a checked conversion that traps, elided
   when proven. Truncation is spelled with a mask, `(x & MASK) as u32`, at no
   extra cost. The alternative, a compile error unless proven, would reject
   correct narrowing of values that the bounds cannot see, such as array
   elements.
4. **Constant expressions.** Recommended: overflow is a compile error. No
   constant in `lib/lang` changes.
5. **Bounds are normative.** Recommended: yes. The rules of §2.3 are part of
   the language, because WS14's L0422 depends on them, and a user must be able
   to predict which code is accepted. Interval bounds (the `i - 16` gap) can
   be added later; they only accept more programs.
6. **Checks on secrets.** Recommended: (a) reject unproven checked arithmetic
   on secrets (L0422), and no flag-and-mask mode (§3).
7. **Per-field declarations** `field Fe = P;` rather than a generic `Fp<M>`
   (§4.1). Recommended: declarations.
8. **Prime moduli only, and how they are checked.** **Approved with a
   change:** prime moduli only, and every modulus is proven. Below 2^64 by
   deterministic Miller-Rabin; above 2^64 by membership in a built-in list of
   standard primes, or by a Pocklington/Pratt certificate in the declaration
   (§4.1). The design's original recommendation, BPSW with probable-prime
   acceptance in the contract, was not taken. Composite rings (RSA, Paillier)
   do not fit 256 bits anyway (W1), and an explicit `ring` declaration can
   come later if one does.
9. **Zero in division.** Recommended: `/` and `inv` trap (`TRAP 5`, like
   integer division), and `try_inv` is the constant-time `Checked` form.
   The alternative, RFC 9380's `inv0` (0 maps to 0), would bring back the
   silent `x % 0 == 0` failure for fields.
10. **Representation.** Recommended: hidden, canonical at isa 2 and in the
    interpreter, Montgomery at isa 1 (M8b, which halves multiplication gas).
11. **Path syntax `Fe::from_le_bytes(..)`** for associated built-ins, agreed
    with WS17 so modules use the same `::`. Recommended: yes. The
    instance-like forms are free built-ins resolved by argument type
    (`to_u256(x)`, `to_le_bytes(x)`), as `len` is today. Method syntax waits
    for WS17.
12. **`Checked<T>`** as the only built-in generic type. Recommended: yes. On
    failure, `v` is the wrapped result for integers (the `overflowing_*`
    meaning) and 0 for fields (the `F_*` status meaning, as `FRes` and
    `PrimRes` already define it).
13. **symvm M6 now or via M9.** Recommended: land the 18-line dispatch now as
    symvm M6. It is measured in §5.2: −0.82% gas, and all 135 protocols
    agree. WS16 M9 replaces it with types later. Waiting would block symvm's
    lift work on this whole track.
14. **Small moduli (WS20).** Recommended: allowed by the same declaration.
    The single-word lowering waits for a WS20 benchmark. Polynomial rings,
    noise and an NTT precompile stay in WS20, with vm-isa-3.

## Modules (WS17 design)

The commands `milkybar lang`, `milkybar compile`, `vm-run`, `lower compile` and `lower run-tests` in this
design are [retired](../../docs/single-language/10-release.md#retired-commands).

Status: M1 (the manifest), M2 (syntax), M3 (the loader), M4 (the CLI), M5
(transitional bundles), M6 (dead-code guarantees), M7(a) (`pub` in `lib/lang`), M7(b) (the Curve25519 family imports), M7(c) (the secp256k1 family imports) and M7(d) (the protocol adapters and the generator) are implemented; the rest is design. The owner approved all 16 decisions in §10 on 2026-12-19,
with decision 14 changed: the restriction of precompile recognition to `std/`
lands now, before M3.

The first loader of this design is deleted, and so are the lexer and the parser
that only it used. `preview::check` does their work.

**As implemented (M3).** `preview::check(root, resolve)` loads the root and its
imports, resolves names and paths, and checks the flattened program; it returns
the program with its warnings and the `SourceMap`. The root's `test` blocks run.
Those of an imported module are checked and do not run. L0452 compares file
text: two paths whose files have identical text
warn. `module::check_entry` gives L0449, and `milkybar-lower` rejects an
imported entry with it. Precompile recognition matches a `prim_*` by the last
segment of its IR name and drops module prefixes from the contract renderings;
if several modules define a prim, every one must match. The split test
(`milkybar-lower/tests/modules.rs`) keeps the protocol adapters and
`mb_protocol.mb` in one module, because of the cycle §1 describes.

**As implemented (M4).** `milkybar lang check/run/ir` and `milkybar lower
compile/run/run-tests/ct` compile their file as a root: `std/` resolves to the
embedded `lib/lang`, any other import to a file on disk relative to its
importer. A root path under a local `std/` directory is read from disk. Loader
warnings (L0452) go to stderr. Diagnostics render against the module file
their span falls in, and every reported source line outside the root reads
`line N in PATH`; the root's lines print as before, so a single-file
program's output is byte-identical. The `lower compile` sidecar names one
file, the root, so a pc or `assert` tag in an imported module gets line 0
(unknown) until WS18 M2 adds a `files` table. `lang audit` still takes a list
of files.

**M5 is removed.** Until every library imported what it uses, a list of files
without imports could be loaded as one program, a transitional bundle. L0448
reported a name that two of them define, and is retired.
`milkybar-lower/tests/modules.rs` still checks that each library lowers to the
bytes and gas of its concatenated text.

**As implemented (M6).** No lowering change: `emit` already lowers only the
entries' call graph (§5). Flattening records what each item, and each `test`
block of every module, names. L0450 warns about an import whose alias no path
of its module uses; an imported module's tests count, though they are neither
kept nor checked. L0451 warns about a private struct, constant or function of
an imported module that no `pub` item, `test` block or root item reaches,
transitively, so a private item that only dead code uses warns too. A root
module never warns. `target_isa` and `declassify`
count as reached. Both warnings are computed only when resolution succeeds.
Before M7(a) marked items `pub`, importing a `lib/lang` file directly warned
for the helpers its own tests do not reach: two each in `sha256.mb`,
`ed25519.mb` and `secp256k1.mb`. The import-invariance test
(`milkybar-lower/tests/modules.rs`) lowers every root function of each
`examples/lang` program and each bundle as modules, and every test driver,
with and without an import of every standalone `lib/lang` file the case does
not already load (`keccak.mb`, `prims.mb`, `sha256.mb`, `sha512.mb`), half
before the root's own imports and half after: bytes and gas are identical at
both ISAs. A failed entry is compared by its error count, since its spans and
struct indices move.

**Field types across modules (after WS16 M9).** `pub field F = M;` exports a
field type: `alias::F` names it, and `alias::F::member(..)` calls its
associated built-ins (L0445 if `F` is private, L0203 for a member of anything
else). A `pub` signature that names a private field type, also inside
`Checked<..>`, is L0446. A field's modulus is checked after the constants that
it needs, in any module.

**As implemented (M7(a)).** 214 of the 443 items in `lib/lang` are `pub`:
every struct, constant, table and function whose name another file uses. The
users are another `lib/lang` file that shares a manifest line with it, tests
included, unless that file defines the name itself; the protocol generator's
emitted code and its `Backend` strings; the suites of `gen-lang-vectors.py`
and `check-lang-signatures.py`; and the `--gas-report` roots. The adapters'
documented `MBG_POINT_LEN` and `MBG_WIDE_LEN` are `pub` too, and so is every
struct that a `pub` signature names (L0446). The rest stay private: helpers,
tables and self-test support used only inside their file. A script made the
rewrite, recorded in the PR, and re-running it is a no-op. `pub` changes
nothing in a transitional bundle or a single-file program, so every protocol
artifact and manifest of `examples/` is byte-identical at both ISAs, and so is
every bundle's gas. Importing `std/sha256.mb`, `std/ed25519.mb` or
`std/secp256k1.mb` no longer warns L0451. The curve libraries are still legacy
files that do not import `prims.mb`, so a root can import a hash library but
not yet a curve library. That is why the vector and signature scripts wait
for M7(b) and M7(c).

**As implemented (M7(b)).** `ed25519.mb` imports `prims.mb` as `prims`,
`ristretto255.mb` imports `ed25519.mb` as `ed`, and `ed25519_sig.mb` imports
`ed25519.mb` as `ed` and `sha512.mb` as `sha512`; every reference to another
file's item is qualified (238 of them). Each import comes in the file's old
bundle order, so the flattened IR order, and with it every artifact, is what
the concatenation gave. A script made the rewrite, recorded in the PR; it
puts the imports after the header comment, followed by a blank line. The
three bundles become one-file lines (`Curve25519: ed25519.mb`, `Ed25519:
ed25519_sig.mb`, `Ristretto255: ristretto255.mb`): each runs as its root and
loads its imports. The Protocol lines keep every file, since their adapters
are still legacy files; a migrated file in a line shares its instance with
the line's copy of what it imports. Until M7(d) and M8, the code that still
pastes files together uses three `stdlib` helpers: `legacy_text` drops
the import lines, the blank line after them and each `ALIAS::`, so the
protocol prelude is byte for byte what it was (generated `.mb` files differ
only in the three header comments this PR rewords); `unimported` blanks the
same text with spaces, so `lang audit`, the secrecy test and the measurement
scripts paste a migrated file with every span where it is; `import_closure`
expands a one-file line back to the files it imports for the tests that
compare against the concatenation. `gen-lang-vectors.py` writes the
`ed25519_arith`, `ristretto255`, `rfc9496` and tier A Ed25519 suites as roots
that import `std/ed25519.mb` (and `std/ristretto255.mb`) and call
`ed::decode(..)`: the generated test bodies are qualified by a helper that
looks up each library's `pub` items. `check-lang-signatures.py` imports
`std/ed25519_sig.mb` as `edsig`, and its Ed25519 self-test program is
`ed25519_sig.mb` itself. Suite, vector and assert counts are unchanged; the
library self-tests no longer run inside those suite files, since only a
root's tests run. The `--gas-report` Ed25519 root imports `std/ed25519.mb`.

**As implemented (M7(c)).** `secp256k1.mb` imports `prims.mb` as `prims`,
`ecdsa_secp256k1.mb` and `bip340.mb` import `secp256k1.mb` as `secp` and
`sha256.mb` as `sha256`, and `ecdh_secp256k1.mb` imports `secp256k1.mb` as
`secp`; 166 references are qualified, by M7(b)'s script with M7(c)'s file
list, recorded in the PR. The import closure of each file is its old bundle,
in order, so IR order and every artifact and test gas are unchanged at both
ISAs. Its four bundles become one-file lines (`secp256k1`, `ECDSA`, `ECDH`,
`BIP-340`), and every `lib/lang` bundle that is not a protocol line now runs
as one root. `secp256k1.mb` keeps its header comment, so `legacy_text` gives
the Protocol-secp256k1 preludes back byte for byte and every generated `.mb`,
artifact and manifest is unchanged; the three signature files reword theirs.
`lang audit` positions in the four files move by the import lines (the golden
lists of `milkybar-lang/tests/audit` follow), with the same declassifications.
`gen-lang-vectors.py` writes the `secp256k1_arith` and tier A secp256k1
suites as roots that import `std/secp256k1.mb` as `secp`;
`check-lang-signatures.py` imports `std/ecdsa_secp256k1.mb` as `ecdsa`,
`std/ecdh_secp256k1.mb` as `ecdh` and `std/bip340.mb` as `bip340` (and
`std/secp256k1.mb` as `secp` for `enc_eq` in the generated subset), and runs
each signature library's self-tests with the library as the root. Suite,
vector and assert counts are unchanged. The `--gas-report` SHA-256 root
imports `std/sha256.mb` instead of following the `ECDSA` bundle.

**As implemented (M7(d)).** `mb_protocol.mb` is gone, as §6 has it.
`mb_wire.mb` holds its group-independent framing (`mb_le`, `mb_bytes32`,
`mb_item`, `mb_id`, `mb_item_bytes`), with a self-test of its own, and
imports nothing; its six group-dependent functions, and its two tests, moved
into each adapter.
`mb_ristretto255.mb` imports `ed25519.mb` as `ed`, `sha256.mb`, `sha512.mb`,
`ristretto255.mb` as `rist` and `mb_wire.mb` as `wire`; `mb_secp256k1.mb`
imports `secp256k1.mb` as `secp`, `sha256.mb` and `mb_wire.mb`; 122
references are qualified, by M7(b)'s script with M7(d)'s file list and the
split, recorded in the PR. The four Protocol lines become two one-file lines,
`Protocol-ristretto255` and `Protocol-secp256k1`, so every manifest line is
now one root. `milkybar-proto` no longer pastes a prelude:
`Generated::program` is `Generated::imports`, then the generated code, a root
that imports the adapter as `g`, the curve library as `ed` or `secp`, and
`mb_wire.mb` as `wire` when the code frames bytes itself (a received scalar
or a hashed `Bytes`), so no import is unused. The adapter comes first, so the
flattened order is the same either way. `Backend`'s point, base, identity,
word, curve and affine strings are paths (`ed::EPoint`, `secp::G`); the
reference interpreter calls the adapter through small root wrappers; and
`unique_names` checks the generated names only, so a role may reuse a library
name. Lines of the program move by the import lines instead of the prelude
(`Generated::program_line`, which `milkybar-fuzz` and the manifest's
`source_map` use), and a span in an imported module has no line:
`milkybar_proto::program_line` gives 0, the sidecars of `milkybar compile`
give 0 (it now keeps the loader's `SourceMap`), and `milkybar-host` reports
no line for a trap there. `stdlib::legacy_text` had no user left and is
deleted. Moving functions between modules reorders the reachable functions,
so 366 of the 442 artifacts that `milkybar compile` writes over `examples/`
at isa 1 and 2 change bytes (the PR lists the hashes); sizes, every
function's length, entries, rejection tags and the protocol manifests other
than artifact hashes and program lines are unchanged, and so are the
generated code (up to the qualifiers), the wire bytes and every entry's gas of
an honest `vm-run` of each example at both ISAs. The conformance vectors are
unchanged: `gen-lang-vectors.py` writes the `mb_protocol` suites as roots
that import `std/mb_wire.mb` and the adapter as `g` (and `std/secp256k1.mb`
for secp256k1 point decoding). `lang audit` lists `mb_wire.mb` in place of
`mb_protocol.mb`, with the same declassifications.

### 1. Today, measured

Everything below was measured at `a189ae9b`.

**One namespace, by concatenation.** A program is one source string. The
checker has one top-level namespace for structs, consts, tables and
functions. Libraries are combined by pasting files together, so the two curve
libraries cannot be in one program: `ed25519.mb` and `secp256k1.mb` define 49
of the same names. Of the 13 generic helpers among them, 11 have
byte-identical bodies (`borrow_mask`, `ct_select`, `ct_eq_mask`, `addmod`,
`submod`, `mont_mul`, `mont_pow`, `mulmod_mont`, `mulmod_ref`,
`is_probable_prime`, `wnaf`). The bundle lists
exist in several places, each with its own copy of the concatenation logic:

| Consumer | How it builds a program |
|---|---|
| `milkybar-proto` `RISTRETTO255`, `SECP256K1` | `libs!(...)` lists of `include_str!`; `Backend::prelude` strips `test` blocks by column-0 text matching |
| `milkybar-proto` `unique_names`, `milkybar-fuzz` `program_line` | count prelude lines and scan its text for `fn`/`struct`/`const` |
| `scripts/check-lower-libs.sh` | parses the text block of `lib/lang/README.md`; `strip_tests` in awk; the last file keeps its tests |
| `crates/milkybar-proto/tests/isa_stability.rs` | parses the same README block |
| `scripts/check-lang-libs.sh`, `gen-lang-vectors.py`, `check-lang-signatures.py` | each hard-codes "a curve library goes after `prims.mb` without its tests" |
| `crates/milkybar-lower/tests/constant_time.rs`, `prims.rs` | their own file lists |
| `scripts/measure-secret-taint.sh` | its own bundle table |

**Lowering already drops dead functions.** `validate::reachable_functions`
walks the call graph from the entries, and `emit::lower` emits only that set,
ordered by IR index. Constants are materialised at each use site, so an
unused `const` or `table` costs nothing. A SHA-256 entry lowered from
`sha256.mb` alone (267 lines), and with `prims.mb`, `ed25519.mb` and
`sha512.mb` pasted in front (3,432 lines), gives the same 12,322-byte
artifact, byte for byte. What does change an artifact is the **order** of the
reachable functions, because a `CALL` immediate is a function-table index.
`CALL`, `JUMP` and `JUMPI` all have fixed-width immediates, so a reordering
changes bytes but never the size or the gas.

**The protocol bundle has a cycle.** `mb_protocol.mb` calls the adapter's
`mbg_*` and `MBG_*` names. The adapters, `mb_ristretto255.mb` and
`mb_secp256k1.mb`, call `mb_protocol.mb`'s framing helpers (`mb_item`,
`mb_bytes32`, `mb_le`, `mb_id`). As separate modules they would import each
other.

**Churn if every cross-file reference is qualified.** Outside `test` blocks
there are about 490 references from one library file to another's names (126
of them in `ristretto255.mb`, which uses the Ed25519 field throughout). A
script can make that rewrite.

### 2. Syntax

```text
import "std/ed25519.mb" as ed;        // the standard library (lib/lang)
import "util/encode.mb" as enc;       // relative to this file

pub struct Key { d: u256, pk: ed::EPoint }
pub const ORDER: u256 = ed::L;
pub fn public_key(d: u256) -> ed::EPoint { return ed::emul_base(d); }
fn helper(b: bytes) -> bytes { return enc::pad(b); }   // private
```

- `import "PATH" as NAME;` is a top-level item, and every import comes before
  the first other item. The alias is mandatory.
- `pub` may come before `fn`, `struct`, `const`, `table` and `field`. There is no `pub import` (no re-exports), no `use`, no glob import,
  no named import list and no method syntax.
- A path is `NAME (:: NAME)+`. It appears wherever a name does: calls,
  constants, struct literals (`ed::EPoint { .. }`, under today's rule that
  bars struct literals in `if` and `for` heads) and types (`p: ed::EPoint`,
  `Checked<ed::Fe>`). `::` is one new token, the same one WS16 adds for
  `Fe::from_le_bytes`; whichever lands first adds it.
- `import` and `pub` are **contextual**: they are keywords only at the start
  of a top-level item. `ecdh_secp256k1.mb` names a local `pub` six times, and
  generated protocol code may use any identifier, so neither becomes reserved.

### 3. Resolution

**Module identity.** A module is identified by its canonical path. A path
that starts with `std/` names a file of the embedded standard library, which
is `lib/lang` (decision 3). Any other path is relative to the importing file's
directory. `..` is allowed. Absolute paths are rejected, because a program
must build the same way on every machine. The path must end in `.mb`. Inside
the standard library, a relative import stays inside it: `std/ristretto255.mb`
importing `"ed25519.mb"` gets `std/ed25519.mb`. A local directory named `std`
is still reachable as `"./std/x.mb"`. The files of `lib/lang` import each other by
relative path, so a library run as a root from disk loads its neighbours from
disk too.

**Diamonds.** Each canonical path is loaded and checked once. Two importers of
`std/ed25519.mb` share one instance, so `ed::EPoint` is one type however many
paths lead to it. A type's identity is (module, name). `std/ed25519.mb` and
`std/secp256k1.mb` can therefore both define `Fe` (WS16), `FRes` or `decode`
in one program. The same file reached through two canonical paths (`std/` and
a relative path into `lib/lang`) is two modules with distinct types. That is
the price of keeping identity by path, and the loader warns about it (L0452).

**Cycles** are rejected (L0441, with the chain). The checker folds constants
in order and computes WS14's summaries bottom-up; recursion is already
rejected. A module DAG keeps both of these simple (decision 4).

**Names in a module.** Items and import aliases share one namespace per
module, and a duplicate is an error, as today. An unqualified name resolves to
a local, then a top-level item of the current module, then a built-in (`len`,
`target_isa`, `declassify`, `Checked`). Imported items are never reachable
unqualified. A path's first segment is an alias or, for WS16, a type of the
current module. Each later segment resolves inside the module or type before
it: `ed::fe_mul` is a function, and `ed::Fe::from_le_bytes` is a WS16
associated built-in of `ed::Fe`. Locals never take part in a path, so a local
named like an alias is harmless.

**Visibility.** Items are private by default.

- `x::f` must be `pub` in `x` (L0445).
- A `pub struct` exposes all its fields, for reading and for literals. Field
  visibility adds nothing here: the canonical-form invariants WS16 needs live
  in field types, not in struct fields.
- A `pub` item's signature may not mention a private type (L0446): a public
  function returning a private struct cannot be called usefully.
- `test` blocks are private to their module and may call its private items.
- `pub` changes nothing in a module that nothing imports. A single-file
  program means exactly what it means today.

**Entries.** `--entry NAME` (and the protocol generator's entries) name a
function of the **root** module, `pub` or not, exactly as today. An imported
function cannot be an entry (L0449). To use one, write a one-line wrapper in
the root. That keeps manifest entry names bare, and keeps WS14's rule that an
unannotated entry parameter is `public` tied to one module (decision 6).

**Tests.** `milkybar lang run ROOT` and `milkybar lower run-tests ROOT` run
the root's `test` blocks only. A library's self-tests run when that file is
the root. This replaces every `strip_tests` in §1.

### 4. Compilation model

- **Loader.** `preview::check(path, resolve)` takes a `resolve` that maps a
  canonical path to its source text. The CLI resolves `std/` from the embedded
  copy and other paths from disk.
- **One IR program.** The checker resolves every path and produces one
  `ir::Program`, as today. Root items keep their names. An imported item's IR
  name is `<canonical path>::<item>`, for example `std/ed25519.mb::fe_mul`.
  An identifier cannot contain `::`, so these names never clash with root
  names. The interpreter, `fold`, `validate` and `emit` look functions up by
  IR name and need no change.
- **Order.** Modules are flattened in depth-first post-order over the import
  statements, in source order. Each module's items stay in source order, and
  the root comes last. If a library imports its dependencies in its old
  bundle order, its functions get the IR order they have today, so the lowered
  bytes are identical (decision 9). Constants of an imported module are folded
  before the importer's, so `pub const ORDER: u256 = ed::L - 1u256` works.
- **Spans.** Every loaded file is given its own range of a global byte-offset
  space, as rustc's `SourceMap` does. `Span` keeps its two fields, and a
  `SourceMap` maps an offset to (file, line, column). The root file starts at
  offset 0, so every span of a single-file program is unchanged. Diagnostics
  print the file path of the module, and `milkybar-fuzz`'s `program_line`
  offset becomes a source-map lookup.
- **Precompiles.** `PRIMS` keeps matching on the item name, here the last
  segment of the IR name. That is today's behaviour, and a user-defined
  `prim_fadd` is lowered to `XOP` at isa 2 just as it is now. Restricting the
  match to `std/` modules is a separate fail-closed hardening (decision 14).

### 5. Dead functions

Lowering already emits only the transitive call graph of the entries (§1). So
"dead-function elimination" comes down to three guarantees, not to a new pass:

1. **No artifact cost for an import.** A test lowers every entry of
   `examples/lang` and the `lib/lang` bundles twice: once as today, and once
   with extra unrelated `std/` imports in the root. The two artifacts must be
   byte-identical, with the same gas.
2. **Order stability**, as in §4: an entry's bytes depend only on the IR order
   of its reachable functions.
3. **Source-level dead code is reported.** L0451 is a warning for a private
   item that no `pub` item, `test` block or root function reaches. Root
   modules never warn, since any root function can be an entry. L0450 warns
   about an unused import.

Artifacts do not get smaller than today, because they already contain only
reachable code. What modules remove is the checking and interpreting of
unrelated library text. Checking the 3,432-line program above takes under 10 ms,
so that is a convenience, not a goal.

### 6. Bundle manifest and migration

**The manifest.** `lib/lang/bundles.txt` replaces the README text block and
both `libs!` lists. It keeps the README's line format, so the shell scripts'
`awk` barely changes:

```text
# NAME: FILE...   Until a library imports its dependencies, a bundle lists them in order;
#                 the last file is the root and keeps its tests.
curve25519: prims.mb ed25519.mb
protocol-ristretto255: prims.mb ed25519.mb sha256.mb sha512.mb ristretto255.mb mb_ristretto255.mb mb_protocol.mb
...
```

`milkybar_lang::stdlib` embeds every `lib/lang/*.mb` and `bundles.txt` with
`include_str!`. A test checks that the table lists exactly the directory's
files (decision 11). `Backend` names a bundle (`bundle: "protocol-ristretto255"`)
instead of holding `libs!`. Every consumer in §1 reads the manifest.

**Transitional bundles.** Libraries cannot all move to imports in one PR, and
a concatenated program cannot hold a file that imports. So, during the
migration, the loader runs a manifest line as modules. Each file is its own
module, in line order. A file that has no `import` (a *legacy* file) sees
every item of the files before it in its line, unqualified, as it does today.
A file that does import sees only what it imports. Both kinds share one
instance per canonical path, so a migrated `ed25519.mb` and a legacy
`ristretto255.mb` after it agree on `EPoint`. Libraries then migrate one at a
time, bottom-up, and each PR edits its file and the manifest lines it
appears in. The legacy rule, and every multi-file line, are deleted when the
last library has migrated. By then a bundle is just a root module, and the
manifest is deleted with them (decision 12).

**The protocol adapters.** The cycle in §1 is broken without any new language
feature (decision 13):

- `mb_wire.mb` takes `mb_protocol.mb`'s group-independent framing: `mb_le`,
  `mb_bytes32`, `mb_item`, `mb_id` and `mb_item_bytes`;
- the six group-dependent functions (`mb_item_scalar`, `mb_digest`,
  `mb_hash_bytes`, `mb_hash_scalar`, `mb_scalar_from_wide`, `mb_scalar_decode`,
  about 35 lines) move into each adapter, which imports `mb_wire.mb`, its
  curve library and the hashes;
- `mb_protocol.mb` is removed, and its two tests move into the adapters;
- the generator emits `import "std/mb_ristretto255.mb" as g;` and an import of
  the curve library, and writes `g::mbg_mul(..)`. `Backend`'s `point`,
  `base`, `identity` and `word` strings become paths, and `unique_names`
  checks the generated names only. A role can then reuse a library name.

That PR moves functions between files, so protocol artifacts change bytes
once. Gas and size stay the same (§1), and the PR reports the old and new
artifact hashes. The conformance vectors (`mb_protocol`,
`mb_protocol_secp256k1`) and every wire byte stay the same.

**Scripts.**

- `check-lower-libs.sh` runs every `lib/lang/*.mb` and `examples/lang/*.mb` as
  a root, and, until the manifest is gone, every multi-file manifest line
  through the loader. `strip_tests` and the "bundle tail" logic go. The
  `--gas-report` programs become three-line roots: `import "std/ed25519.mb" as
  ed;` plus the wrapper. Their gas is unchanged, by §4's order rule.
- `check-lang-libs.sh` drops its self-test concatenation. `gen-lang-vectors.py`
  and `check-lang-signatures.py` emit a root that imports the library under
  test and calls `c::decode(..)`, in place of `read_library`/`library`. The
  suite counts, the assert counts and the `vectors: SUITE` marker stay the
  same.
- `isa_stability.rs`, `constant_time.rs` and `prims.rs` read the manifest
  first, then use roots.

### 7. Effects on other workstreams

- **WS14.** The summaries are computed bottom-up over the flattened call
  graph. That graph crosses modules, so inference works across them with no
  new rule, and an unannotated `pub fn` stays secrecy-polymorphic. Requiring
  annotations on `pub` items would bring back the 180 `secret` parameters and
  21 duplicated functions of the WS14 design's §4. The entry default (unannotated means
  `public`) applies to root functions only. L0402's call chain prints
  IR names (`std/ed25519.mb::mulmod ->
  std/ed25519.mb::mulmod_ref at std/ed25519.mb:84`). `milkybar lang audit` lists
  `declassify` per module file. Its golden lists are per library file, as
  they are now.
- **WS16.** `pub field Fe = P;` is an item. `ed::Fe` and `k1::Fe` are
  distinct nominal types (§3). Associated built-ins are written
  `ed::Fe::from_le_bytes(b)`, with the same `::` as WS16's decision 11.
  `Checked<T>` stays the only generic. No other generics and no method syntax
  come with WS17.
- **WS18.** The manifest-5 `source_map` (WS18 M2) records a file for each
  span. This uses §4's `SourceMap`, and the manifest gains a `files` table.
  Coordinate with WS18 M2 and M4. Labels and entries are unchanged, since
  entries live in the root.
- **WS19.** The renderer takes a `SourceMap` instead of one source string,
  and its snippets print the module's path. This design reserves the block
  **`L0440–L0459`**. WS14 holds `L0400–L0419` and WS16 holds `L0420–L0439`.
  WS19's registry assigns the final numbers.
- **WS20.** New primitives (`Bytes<N>`, KEM and signature libraries, the
  hash-based signatures) are written as `std/` modules from the start. A new
  group backend is one adapter module.

### 8. Diagnostics

```text
error[L0445]: function `mulmod_ref` is private
   --> examples/lang/user.mb:6:16
    |
  6 |     return ed::mulmod_ref(a, b, ed::P);
    |                ^^^^^^^^^^ private in `std/ed25519.mb`
    |
    = help: call `ed::mulmod_mont(..)`, or mark `mulmod_ref` `pub` in std/ed25519.mb

error[L0441]: import cycle
   --> a.mb:1:1
    |
  1 | import "b.mb" as b;
    | ^^^^^^^^^^^^^^^^^^^
    |
    = note: a.mb -> b.mb -> c.mb -> a.mb
    = help: move the shared items into a module that both import
```

| Code | Error |
|---|---|
| L0440 | import not found: no such file, an unknown `std/` file, or a relative import where only `std/` resolves |
| L0441 | import cycle (the note gives the chain) |
| L0442 | invalid import path: absolute, not ending in `.mb`, or empty |
| L0443 | an alias is the one of another import |
| L0444 | retired: an unresolved path is L0203 |
| L0445 | private item used from another module |
| L0446 | a private type in a `pub` signature |
| L0447 | `pub` on a `test` block, a local or an `import` |
| L0448 | retired: a name from two files of a transitional bundle (§6) |
| L0449 | `--entry` or a generated entry names an imported function |
| L0450 | (warning) unused import |
| L0451 | (warning) private item never used (§5) |
| L0452 | (warning) one file loaded as two modules through different paths |

### 9. Milestones

Each milestone is one small PR with its own tests. M1 needs nothing else and
can land first.

- **M0** (this PR): the design.
- **M1, manifest:** `lib/lang/bundles.txt` and `milkybar_lang::stdlib`, with
  the completeness test. `Backend.bundle` replaces `libs!`. Every consumer in
  §1 reads the manifest, and the README block becomes a pointer to it.
  Acceptance: every `examples/` protocol compiles to byte-identical artifacts
  and manifests, and every script's output is unchanged.
- **M2, syntax:** the `::` token, contextual `import` and `pub`, the AST, the
  pretty-printer. `pub` is accepted and does nothing. `import` is L0440 until
  M3. Acceptance: every file in `lib/lang`, `examples/lang` and the generated
  protocol programs parses to the same AST as before; parser tests cover each
  new form and the contextual `pub` local.
- **M3, loader and resolution:** the loader, canonical paths, `std/`,
  cycles, diamonds, `SourceMap`, path resolution, visibility,
  private-in-public, IR naming and order. L0440–L0447, L0449 and L0452. Acceptance:
  one fixture per code; a diamond test (one type through two paths); and a
  split test: each `lib/lang` bundle, rewritten into modules by a script in
  the test, lowers to the same bytes and gas as its concatenation, at both
  ISAs.
- **M4, CLI:** `lang check/run/ir` and the `lower` commands take a root path
  and resolve imports. Only the root's tests run, and diagnostics print module
  paths. Acceptance: CLI tests; the output for every existing example is
  byte-identical.
- **M5, transitional bundles:** the loader runs manifest lines as modules
  (§6), and L0448. `milkybar-proto`, `milkybar-fuzz` and the scripts stop
  concatenating text. Acceptance: artifacts, gas, conformance and test counts
  identical.
- **M6, dead-code guarantees:** the import-invariance test of §5, plus L0450
  and L0451.
- **M7, `lib/lang` migration**, one PR each, every reference rewrite done by a
  throwaway script recorded in the PR so that a rebase only re-runs it:
  (a) `pub` on every item used across files; (b) the Curve25519 family
  (`ed25519`, `ristretto255`, `ed25519_sig`); (c) the secp256k1 family
  (`secp256k1`, `ecdsa_secp256k1`, `bip340`, `ecdh_secp256k1`); (d) the
  protocol adapters and the generator (§6). The hashes and `prims.mb` have no
  imports and need only (a). Acceptance for (a)–(c): every bundle artifact
  and every test's gas byte-identical at both ISAs, and conformance
  unchanged. For (d): gas and sizes identical, the artifact hash change
  reported, wire bytes and VIOLATED replays unchanged.
- **M8, cleanup:** delete the legacy rule, the multi-file manifest lines and
  then the manifest. `lib/lang/README.md` shows imports instead of bundles.
  The vector generators emit imports. Acceptance: `rg 'strip_tests|libs!|prelude\('`
  finds nothing outside history; all gates pass.

### 10. Owner decisions

Each decision has a recommendation.

1. **Import form.** Recommended: `import "PATH" as NAME;` only, with a
   mandatory alias and qualified use (`ed::fe_mul`). A reader always sees where
   a name comes from, and the resolver has one rule. The alternative adds
   named imports, `import "ed25519.mb" { fe_mul, EPoint };`. That would avoid
   most of the ~490 qualified references of §1, at the cost of a second
   lookup rule. It can be added later without breaking anything.
2. **Paths and namespaces.** Recommended: `::` shared with WS16; one
   namespace per module for items and aliases; imported names are reachable
   only through their alias; no re-exports, no `use`, no globs, no method
   syntax.
3. **Path strings and the standard library.** Recommended: `std/` names
   `lib/lang`, embedded in the binary; other paths are relative to the
   importing file; absolute paths are rejected. The alternative, a search
   path (`--lib-dir`, an environment variable), lets the same source mean
   different programs on different machines.
4. **Cycles.** Recommended: reject. Allowing them would need cross-module
   constant ordering and a fixed point for WS14's summaries, and the only
   cycle in the repository (§1) is better split anyway.
5. **Visibility.** Recommended: private by default; `pub` on items; struct
   fields public with their struct; L0446 for private types in `pub`
   signatures; contextual keywords.
6. **Entries.** Recommended: root-module functions only, `pub` or not, as
   today. An imported function is wrapped in the root.
7. **Tests.** Recommended: the root's `test` blocks only. A flag to run every
   module's tests can come later if it is needed.
8. **Bytes during migration.** Recommended: keep `emit`'s order (IR order) and
   define the IR order as the import post-order of §4. Single-file programs
   and the migrated bundles (a)–(c) stay byte-identical, and the protocol
   artifacts change once, in M7(d). The alternative orders functions by
   discovery from the entries. Bytes would then never depend on file layout
   again, but every artifact with more than one function changes once, in one
   PR. In both cases gas and sizes stay the same.
9. **Dead functions.** Recommended: no new pass. Lowering already emits only
   reachable code (§1). WS17 pins that with the import-invariance test and
   adds the L0450 and L0451 warnings.
10. **Spans.** Recommended: a global offset space with a `SourceMap`, so that
    `Span` and every single-file span are unchanged. The alternative, a file
    id in `Span`, touches every constructor in four crates.
11. **Stdlib embedding.** Recommended: a hand-written `include_str!` table in
    `milkybar_lang::stdlib`, with a test that it lists exactly `lib/lang/*.mb`.
    A `build.rs` glob would avoid the list, but it adds a build script to a
    crate that has none.
    Since replaced by a manifest and a build script; see "Standard library
    table".
12. **The manifest's lifetime.** Recommended: `lib/lang/bundles.txt` drives
    the migration and is deleted in M8, once every bundle is one root, so
    that no second list can drift from the imports. The alternative keeps it
    as a list of named roots for scripts and backends.
13. **Protocol adapters.** Recommended: split out `mb_wire.mb` and fold
    `mb_protocol.mb`'s six group-dependent functions (about 35 lines) into
    each adapter. The alternative is bundle-bound import slots
    (`import "@group" as g;`, filled by the manifest). That is a parameterised
    module, and it would leave `mb_protocol.mb` impossible to check on its
    own. Revisit it if WS20 adds more adapters.
14. **Precompile recognition.** **Approved with a change:** WS17 itself still
    matches the item name, so it changes no lowering, but the fail-closed
    restriction lands first, as its own PR before M3: only `lib/lang` (later
    `std/` modules) may define a `prim_*` that lowers to a precompile. A
    user's own `prim_fadd` is an ordinary function whose body runs. Today
    such a function is silently replaced by the precompile at isa 2.
15. **Diagnostic codes.** Recommended: the block `L0440–L0459`, after
    WS14's `L0400–L0419` and WS16's `L0420–L0439`.
16. **Scheduling against WS14 and WS16.** Recommended: M1–M6 now; M7 after
    WS14 M4 (the `lib/lang` secrecy cleanup) and before WS16 M9, so that the
    field types are declared once per module as `pub field`. M7's rewrites
    are scripted, so any rebase only re-runs the script.

## Hash-based signatures (WS20 design, part c)

Status: design signed off by the owner on 2026-12-19, all 9 decisions as recommended. Nothing below is implemented yet. It covers WOTS+, XMSS and
SLH-DSA written in `lib/lang` on the existing hash precompiles
(`SHA256_BLOCK`, `SHA512_BLOCK`, `KECCAK_F1600`), and how the protocol tier
uses them through part a's `sig` declarations (#212) and part b's
`Bytes<N>` and `state` (#213). It proposes no VM, ISA or gas change. §9
lists the decisions for the owner.

Every reference below is `origin/main` at `9c9434f1`.

### 1. Today, measured

- **The hashes exist, with their compressions as precompiles.**
  `sha256.mb` exposes an incremental `Sha256State { h, buf, n, total }`
  (`sha256_init`, `sha256_update_bytes`, `sha256_final`), so a midstate is a
  struct copy. `sha512.mb` has the same shape. `keccak.mb` has `sha3_256`,
  `keccak_256` and `shake256(msg, out_len)` with `out_len <= 512`. At isa 2
  each compression or permutation is one `XOP` (96, 216 and 112 gas); the
  padding and byte packing around it stay bytecode.
- **What a block costs.** At isa 1 one SHA-256 block is 215,712 gas
  (`crates/milkybar-vm/README.md`, section 1). At isa 2 the compression is
  96 gas, so the cost of a short hash call is the bytecode that packs bytes
  into words and back; M1 measures it. Every estimate below is in hash
  calls, which M1 turns into gas.
- **The language has what the schemes need:** `[u8; N]`, `bytes` with
  public lengths, `u32`/`u64` with shifts, loops, structs, `secret` (WS14),
  modules (WS17). It has no generics and no function values, so a choice of
  hash family is a branch on a public constant, as the curve libraries
  branch on `target_isa()`.

### 2. Scope

| Scheme | Standard | Kind | Sizes (pk / sig) | Hashes |
|---|---|---|---|---|
| WOTS+ | FIPS 205 §5 (SLH-DSA's variant) | internal component only | — | as its parent |
| SLH-DSA-SHA2-128s / 128f | FIPS 205 | stateless | 32 / 7,856 and 17,088 | SHA-256 |
| SLH-DSA-SHAKE-128s / 128f | FIPS 205 | stateless | 32 / 7,856 and 17,088 | SHAKE256 |
| XMSS-SHA2_10_256 | RFC 8391 | stateful, 2^10 signatures | 68 (with the OID) / 2,500 | SHA-256 |

The 192 and 256 sets (SHA-512 for `H`, `T` and `H_msg` at those levels) use
the same code with other parameters; they follow once the 128 sets pass
(decision 1).

### 3. Cost in hash calls

Counted from the FIPS 205 and RFC 8391 algorithms (`F`, `H`, `T`, `PRF`
calls; an SLH-DSA-SHA2 `F` at `n = 16` is one compression after a cached
`PK.seed` midstate):

| Operation | SLH-DSA-128s | SLH-DSA-128f | XMSS-SHA2_10_256 |
|---|---:|---:|---:|
| verify | about 2,100 (at most 3,950) | about 6,100 (at most 11,900) | about 1,800 (at most 3,400), 2 blocks each |
| sign | about 2.2 million | about 105,000 | about 1,600 with the tree cached in state (§5a) |
| keygen | about 290,000 (the top XMSS tree) | about 4,500 | about 3.4 million |

Verification is practical on the VM at every set. Signing at 128s is about
20 times the hash work of 128f, and with the per-call bytecode overhead it
may not fit the default profile's gas limit; decision 3 covers it.

### 4. Library structure

```text
std/hbs/adrs.mb        the 32-byte ADRS (and the 22-byte compressed form for SHA2)
std/hbs/thash.mb       F, H, T_l, PRF, PRF_msg, H_msg for the SHA2 and SHAKE families
std/hbs/wots.mb        chain, pk_gen, sign, pk_from_sig
std/hbs/merkle.mb      tree hash and root from an authentication path
std/hbs/fors.mb        FORS sign and pk_from_sig
std/hbs/slh_dsa.mb     keygen, sign, verify over a public SlhParams
std/slh_dsa_sha2_128s.mb, _128f.mb, std/slh_dsa_shake_128s.mb, _128f.mb
                       thin wrappers with fixed-size arrays
std/hbs/xmss.mb        RFC 8391 XMSS: keygen, sign(sk, idx, msg), verify
```

- **One generic body, thin wrappers** (decision 2). The language has no
  const generics, so the shared code works on `bytes` with public lengths
  and a `SlhParams { n, h, d, hp, a, k, lg_w, m, family }` value; each
  wrapper fixes the parameters and converts to `[u8; N]` at the boundary, the
  types the protocol tier and the entry ABI need.
- **Midstates.** `thash.mb` computes `sha256(PK.seed || 0^(64-n))` once per
  key and copies the state for each call, as FIPS 205 §11.2 intends. That
  uses `sha256.mb`'s existing struct; under WS17 it needs those names to be
  `pub`, which is WS17 M7(a)'s job, not a new API.
- **Signing randomness.** SLH-DSA signs hedged: `opt_rand` is an argument the
  caller draws (the protocol tier passes a `rand` slot), and the deterministic
  variant (`opt_rand = PK.seed`) is the same function with that argument, used
  by the known-answer tests (decision 4). Pure SLH-DSA with an empty context
  string; no HashSLH-DSA (decision 5).
- **XMSS is pure, with an explicit index.** `xmss_sign(sk, idx, msg)` takes
  the leaf index as an argument and returns the signature; the library keeps
  no state. The index lives in the protocol tier as a `state Counter`, where
  part b's static rule, `rollback` threat and `once` goal apply (decision 7).

### 5. Constant time (WS14)

Secret inputs are `SK.seed`, `SK.prf` and, for XMSS, the WOTS seeds.
Everything that decides control flow or an address is public:

- **Chain lengths** are the base-`w` digits of the message digest and its
  checksum, which a verifier recomputes: public.
- **FORS and hypertree indices** come from `H_msg(R, PK.seed, PK.root, M)`.
  `R = PRF_msg(SK.prf, opt_rand, M)` is secret until it is written into the
  signature, so it is `declassify`d there, with the reason "`R` is the first
  field of the signature".
- **Revealed secrets.** FORS signatures contain secret leaves, and WOTS
  signatures contain intermediate chain values. Each is declassified where it
  is copied into the signature, with the reason "published in the signature
  by design". Nothing else derived from a secret seed leaves.
- **Tree hashing** runs over all leaves in a fixed order; the
  authentication path is selected by a public index.

So a signer has three or four `declassify` sites, each listed by `milkybar
lang audit`, and `milkybar lower ct` with `--secret-arg` on the seeds must
show traces independent of them (M2's acceptance).

### 5a. XMSS state size

RFC 8391 signing needs the authentication path of leaf `idx`. Recomputing
the tree per signature costs keygen's 3.4 million calls each time. Caching
every node of the height-10 tree is 2,047 x 32 = 65,504 bytes, which fits
part b's `Bytes<65536>` bound; signing then costs one WOTS signature.
BDS traversal needs a few kilobytes but much more code (decision 6).

### 6. Protocol tier

```text
sig S = slh_dsa_sha2_128f;                       // stateless
sig X = xmss_sha2_10_256;                        // stateful
role A { secret sk = random(X.Sk); public vk = X.pk(sk); state public i: Counter = 0; }
step s { A { let t = X.sign(sk, i, m); set i = i + 1; } A -> B: t; }
goal once A.i;
```

- **Theory.** `verify(pk(sk), m, sign(sk, m)) = true` for SLH-DSA (hedging
  coins invisible), and `verify(pk(sk), m, sign(sk, i, m)) = true` for XMSS.
  Completeness is claimed only after the M15.9 review records a strong-
  unforgeability reference for the scheme; until then it is `BestEffort`
  (WS15 decision 6).
- **Index reuse.** XMSS's theory is `Complete` only on runs in which no index
  repeats. A run with a repeated index (possible only through `rollback` or a
  lost update under `interleave`) is a VIOLATED on `goal once`, replayed on
  the VM, and makes every other goal that depends on that key `UNKNOWN`, not
  HOLDS: after reuse, forgeries are possible for some messages and the theory
  does not say which, so neither a HOLDS nor a forgery VIOLATED can be claimed.
- **symvm (WS18).** `sig.slh-dsa-sha2-128f.verify/1` and `.sign/1`, and the
  XMSS rows, are intrinsics with pinned code hashes. Their bodies run
  concretely (thousands of hash calls each), and the dynamic check compares
  `verify`'s Bool with the normal form.

### 7. Milestones

Each is one small PR with tests, on `vm-isa-2`.

- **M0** (this PR): the design.
- **M1, `adrs`, `thash`, `wots`:** SHA2 and SHAKE families at `n = 16`.
  Acceptance: WOTS+ chains and public keys equal those of the FIPS 205
  reference on pinned vectors; the gas of `F` measured at isa 2 and the §3
  table restated in gas.
- **M2, `merkle`, `fors`, `slh_dsa` verify, then sign, at 128f:** ACVP
  known-answer vectors for keygen, sign (deterministic) and verify, plus
  invalid signatures; constant-time traces in the seeds; the `declassify`
  sites in the audit golden list.
- **M3, 128s:** verify on ACVP vectors in CI; sign per decision 3.
- **M4, SHAKE variants** on `keccak.mb`.
- **M5, XMSS-SHA2_10_256** with the cached tree, against vectors from the
  RFC 8391 reference implementation.
- **M6, protocol tier:** the `sig` schemes in part a's adapter, the XMSS
  `once` example with a `rollback` VIOLATED (part b M5), an SLH-DSA-signed
  key exchange example, symvm rows.

### 8. Soundness

| # | Risk | What closes it |
|---|---|---|
| 1 | The library computes a different function from the standard | ACVP and reference vectors, valid and invalid, in `conformance/`; differential runs at both ISAs |
| 2 | The library verifies a signature the standard rejects, making the theory's `No` wrong | invalid-signature vectors (flipped bits in each field, wrong lengths); symvm's dynamic check on each lifted `verify` |
| 3 | Index reuse hidden from the engine | the static rule of part b, `once`, and `UNKNOWN` for dependent goals after reuse (§6) |
| 4 | A secret leaks through timing | §5: `lower ct` traces, `audit` lists the declassify sites |
| 5 | Strong unforgeability assumed without a reference | `BestEffort` until M15.9's review (§6) |

### 9. Decisions for the owner

Each decision has a recommendation.

1. **Parameter sets.** Recommended: SLH-DSA-SHA2-128s/128f,
   SLH-DSA-SHAKE-128s/128f and XMSS-SHA2_10_256 first; 192 and 256 sets
   after, with no new code. WOTS+ is not exposed as a protocol `sig` (a
   one-time scheme with `once` would be a teaching example, not a target).
2. **Code shape.** Recommended: one generic body over `bytes` with public
   parameters, plus fixed-array wrappers per set. Alternative: one module per
   set generated from a template by a script, which is faster per call but
   multiplies the code to review.
3. **Signing at 128s on the VM.** About 2.2 million hash calls per
   signature. Recommended: CI verifies 128s on ACVP vectors and signs at 128f
   only; 128s signing runs nightly, under the researcher profile's gas
   limit. Alternative: require 128s signing in every CI run, which may need a
   higher default gas limit (an owner call on profiles, not a VM change).
4. **Hedged signing.** Recommended: `opt_rand` drawn by the caller, with the
   deterministic form used only by known-answer tests.
5. **Pure SLH-DSA, empty context.** Recommended. HashSLH-DSA and context
   strings can come later as arguments.
6. **XMSS state.** Recommended: cache the whole height-10 tree (65,504 bytes
   of state). Alternative: BDS traversal, about 4 KB of state and much more
   code.
7. **XMSS index in the protocol tier.** Recommended: the library takes an
   explicit index; the protocol keeps it as a `state Counter` (part b).
8. **No VM change.** Recommended: none. A hash-chain or `thash` precompile
   would cut the byte-packing overhead, but it is a VM, ISA and gas change;
   bring it only if M1's measurement makes 128f signing impractical.
9. **Reference implementations for conformance.** Recommended: pin NIST ACVP
   vectors as data in `conformance/vectors/`, and generate XMSS vectors with
   the RFC 8391 reference code once, by a recorded script. No dependency is
   added to `milkybar-lang` or `milkybar-vm`; if a Rust reference crate is
   wanted in `conformance/`, that is a separate owner call.

## Formatter (unified language D7)

`preview::format` lays out one module, from text to text, under the rules of
[the formatter page](../../docs/single-language/11b-formatter.md#layout). It does not print the
syntax tree, which has lost parentheses, literal spellings and comments. It moves the tokens and
comments of the scanner and then scans its own output. If the two sequences differ, the result is
`Unformatted::Altered` and no text, so an error in a layout rule cannot change a program.

The parser decides what a token alone does not say. While it parses, `preview/parse/role.rs` records
a `TokenRole` for each such token: `<` around arguments, `{` of a literal, `-` with one operand, a
word that is a keyword in its place. `preview::token_roles` returns them for one module without
reading its imports. A token without a role gets the common reading: a comparison, a block, a binary
operator, a name. A new construct therefore needs a role only where that is wrong, together with its
line in the layout table and a case in `tests/preview_format.rs`. The parser skips the body of a
property that has an effect, so the layout in such a body can be poor until the effect is gone.

`preview/layout.rs` walks over tokens and comments once, with a stack of open brackets. A bracket is a
`Block`, the `Fields` of a structure declaration, a `List` if it ends its line, and otherwise
`Flowing`, which means that its lines continue the statement around it. A block that was written on
one line is measured before it is kept, up to the next `{` if an `else` follows. Every decision
depends only on the tokens and on line breaks that the output keeps, which is why a second run
changes nothing. `> >` keeps a space between two closing brackets, because `>>` is another token.

## Preview checker (unified language P5 to P7)

`preview::check` loads a mixed module and its imports, parses the SPEC G1 grammar
with the types listed below and type-checks it. It has no type checker of its own:
functions, tests and role statements become `ast` nodes and go through
`check.rs`, so the Preview and legacy paths share scoping, typing, arity and
recursion rules. `Loaded::checked` is `Err` if any diagnostic was produced.
`Loaded::stage` names the unified stage of a diagnostic: `parse` for anything in a
file that did not parse, otherwise `resolve` for names and imports, `secrecy` for a
leak in a generic definition and `type` for the rest. Only a property can fail
`effects`.

Names. Calls are resolved to a `FunctionId` before checking. `Checked::declaration`
gives the function that an entry of `program.funcs` comes from, which for an instance
is its generic declaration. Imported functions are named `path.mb::name` in the
IR, with the path relative to the root's directory (`module::relative`), so the
IR is the same in every checkout. Every module's tests are checked, but
`program.tests` keeps the root's.
Parameters form the scope outside the function body, so a body `let` may
shadow one. The linker follows every block, branch and loop with the names bound so
far, because an IR name is all the checker sees: a local shadows a constant of its module
(N3), and an unbound name of an imported module gets that module's prefix, so it cannot
reach a constant of the root.

Constants. `const` and `table` are visible throughout their module (N2) and, with `pub`,
as `alias::NAME`. The checker therefore evaluates the constants of a mixed module in
dependency order, where a legacy module may only use earlier ones, and a cycle is
`L0210`.

Statements. Functions, tests, properties and role blocks share `preview/parse/stmt.rs`:
`let mut`, assignment to a variable, element or field, `if`, `for`, blocks and calls.
`return` belongs to functions, where it may end any path; a function without a result
returns `()`. Tests, properties and role blocks refuse it, since it would skip the
assertions after it. `if`, `for`, `match`, `while` and `set` are not reserved words
(L1), so `set = 1;` is an assignment. A name before `{` in a condition or a loop bound is
a value; parenthesize a struct literal there.

Role scopes. Each role has one session scope shared by its step blocks and
`verify` blocks. A send copies the sender's type into a new binding in the
receiver's scope; a second binding under the same name is an error.
`Checked::protocol` is the root's protocol with typed statements, in source
order; `milkybar_proto::plan` turns it into entries. Only a `let` directly in a role
block joins the session scope, and only its role can assign to it. Steps are optional and a
`verify` block may be empty (R9). `verify { .. }` without a role is checked after all others
in a scope of its own, which holds every session binding of every role as `Role.name` (R8).
The linker turns the member access into that one name, which no source can spell, so nothing
after it needs a second kind of variable. In a role, a local or a constant with the name of
a role is an ordinary value; otherwise `Role.name` there is `L0464`. `Checked::with_items` checks
those entries, given as `ast` nodes, together with the module's functions.

Role bodies. `Protocol::setup` holds the items of all role bodies in the order they run.
They are taken in declaration order. A `knows` whose owner has not yet bound the name
holds back the rest of its role until the next pass, as in the legacy language. A
pass without progress is a circular setup. `secret`, `public`, `nonce` and `knows` are
words only before a name in a role; elsewhere they are ordinary names. Before a name inside
an `if`, a `for` or a nested block, `secret`, `public` and `nonce` are `L0460` (K2).

Draws. `random(T)` is parsed as a draw where it is the complete initializer of a binding,
unless the module declares a function `random`. In a protocol it is `M0504` in a larger
initializer, in an assertion and in an
argument of a call to a declared function, at the site that K1 names. A `let` inside an `if`,
a `for` or a nested block of a step may draw too (E7). The typed program has no statement for
it: the value of that `let` is a call to a name that no source can spell, which
`draws::drawn` recognises. `draws::most` gives the largest number of draws that a statement can
make (H18): it adds along a path, takes the larger branch and multiplies by the iterations of a
loop. A loop with a draw therefore needs bounds made of literals, constants, lengths of arrays,
`+`, `-`, `*`, `/`, `%` and casts, and any other bound is `L0206`. A send inside a statement is
`L0464` (R5). A handler may send in a statement (H12). Its `send` is a call to a name that no
source can spell, which `events::sent` recognises, `set` becomes an assignment to the field, and
`now()` reads a binding `events::NOW`. `draws::most_of` bounds the sends as it does the draws. To type the rest of the
program, the linker binds each such draw to a name that no source can spell, and reports
`M0504` only if nothing else is wrong, because `secrecy` runs last (O5). The other codes of
that stage are reported once the draws are in place. Anywhere else a draw
is `L0464`. The other checks of K1 need the whole protocol and run on its
[plan](../milkybar-proto/README.md#secrecy-of-messages). For them this crate accepts a `nonce`
initialized without a draw, as `Declaration::Value`, and records `reveal A -> B: x;` in
`Send::reveal`. Only the protocol of the root module is planned. One in an imported module is
type-checked, but the messages it sends are judged only where it is the root.

Threats and goals. `preview/parse/goal.rs` reads the `threat` block and the goals, and `Protocol`
keeps them in source order (J1). Their words are contextual. A mistake in the grammar is one of
`M0101` and `M0104` to `M0106`. `check/goal.rs` resolves every name in the final scope
of its role (J3): `M0304`, `M0802` and, for a value of two types, `M0401`. The value of a `healing`
goal is looked up when its step has been checked, since a scope then holds only what is bound so far. The expression of `never`
is checked as an assertion of a global `verify`. No verdict is given here.

Groups. A `group` line (M21) loads `std/groups/ristretto255.mb` or `std/groups/secp256k1.mb`
(`preview::Curve`), and in the module of that protocol `Scalar` and `Point` name its two types and
the generators have their names, also in functions, tests and types. `Scalar` is a `field`, so its
operators and literals are those of any field. `check/group.rs` turns each operator on a
`Point` into a call of that module, so the typed program and everything after it has no new
expression. That holds for the curve of the `group` line of the module around it
(`ast::ModuleScope::group_line`), on which the literal in `inv(2)` depends too. Operators on points of
any other group, and those in a module without a `group` line, are calls of the interfaces that the
type implements. Operands are recognised by their types before they are checked, because the
literal in `2 * X` needs its type first. Two points are never compared as structures, and
a structure, an array or an `enum` that holds one has no `==`: many coordinates stand for one
point. The fields of a `Point` are private (`L0445`), since it is opaque, and no property samples
one. A module that imports `std/groups/` names the same two types. The first generator is a constant of the
module. Each further one is a constant `generator::NAME` that the interpreter computes from
its position among the lines with a name, as in the legacy language. A protocol and one that it
imports can use different curves.

Role families. A `role` item outside a protocol is a `preview::family::Template` (H5), linked with the
names of its own module. It knows other roles only as peers, by position. `check/family.rs` checks each
template once with its sizes left open, as a generic function, and again for every instance with
the sizes given. `compose` follows the order of H13 and reports a fault inside a template at
the instance, with a note at the place itself. The checked `Protocol` has the items and handlers of
each instance under its role, so nothing after the checker sees a template. A family stays one
role with a `size`. `Members` says which of its members an endpoint names, and `check/event.rs`
compares routes by it without listing pairs of instances.

Hashes. A `hash H = sha256;` line (Y1) stands among the `group` lines. An unknown scheme is
`M0202`, a second line `M0204`, a wrong tag or operand `M0404` and `hash_scalar` without a group
`M0201`, as in the legacy language. The names `hash`, `hash_scalar` and `be_bytes` are `L0202` for
anything that a protocol declares and for the functions of its module.
[The typed IR](#hashes-in-the-typed-ir) describes what a call becomes.

Primitives. A `sig` or `kem` line stands there too. Its codes are `M0202` for the scheme, `M0206` for
a type, `M0208` for an operation or its number of operands, `M0209` for an operand and `M0210` for a
call that has to be a complete initializer. `mac`, `kdf` and `aead` are `L0460`. A scheme that the
VM cannot run has no library module (`PrimitiveLine::module`), and only a build refuses it (`M1001`).

Warnings in the embedded library are dropped unless the root belongs to it, because a user can
neither see nor change that text.

Effects. `Function::rejects` is the first assertion that evaluating the
function can reach in source order, directly or through calls, whether or not
a branch of `&&` or `||` would skip it. Contract clauses do not count, since most runs do
not evaluate them. Integer operations can also trap, which
E1 allows in a pure function. Preview has no state, time or draw, so a function
cannot name one: `now()` is an unresolved function there.

Properties. `property name(x: T, ..) { .. }` takes the parameters of a function and the
body of a test, with at least one `assert`, and is checked as a function that returns
`()`. It shares the module's item names, but nothing can call it. The root's properties
are in `Checked::properties`, apart from `program.funcs`, so no other consumer meets
them; `Checked::with_properties` adds them back as functions for evaluation.
`Checked::audited` also adds the tests and properties of imported modules, which nothing
runs, for the secrecy check and the audit (E10, E11).

A `where` filter (F4) becomes part of that function, which then returns `bool`:
`if filter { body; return true; } return false;`. So `false` means excluded, the filter
is evaluated once before the body in the same call, a trap or false assertion in it stops
the case like one in the body, and a secret that decides it is `L0401`. `inspect --ir`
prints that form.

`property::Domain` orders the inputs of a property (F3) and `Domain::enumerate` runs a
callback on them, so the interpreter and the VM share the order, the counts and the case
limit. It steps through the tuples in place rather than indexing them, since a domain can
have more inputs than fit an integer. `End::Exhaustive` is reached only by completing the
last tuple; it is not derived from a count. A value of an array, a structure or an `enum` is a
list of choices, one for each scalar and one for the index of each variant, which comes before
its payload. The next value raises the last choice that can be raised and starts the later ones
again, so the payload of another variant is never a choice. It holds zeros, as it does in a value
that a program makes. `Domain::new` refuses an input type without an enumeration, with a part
that only its module may construct or of more than 65536 words. `Domain::size` counts the inputs
from the types. A named field runs through its canonical representatives from 0, so a property
over it checks the laws of an interface for that implementation alone (F5); nothing derives a
fact about the trait from the result. `Domain::bounds` gives the first and last value of each
input, which a report states because a complete run says nothing beyond them. `describe`
writes the inputs of a case and leaves out each value whose parameter or structure field is
labelled `secret` (O3).

`property::Sampler` makes the inputs of `uniform-v1` (F6-F8) from a byte stream that the
caller supplies, so this crate needs no generator. Each scalar reads the fewest whole bytes
that hold the last index of its domain, keeps the low bits and reads again if the index is
too large; a domain of one value reads nothing. A tuple is drawn whole before the filter
runs, and an excluded one is not replaced. Any change to the values drawn from a stream needs
a new sampler identifier. `Sampler::new` refuses `bytes`, `Checked<T>`, which no program can
construct, distinct types, for which F6 lists no choices, and types of more than 65536 words,
which would be allocated before any engine limit applies.

`Sampler::shrink` makes a failing input smaller. The caller decides whether an input fails in the
same way, so this crate knows nothing about sites. Subtracting each power of two in turn reaches
the least number that fails if every larger one fails as well. A change to one number can let an
earlier one shrink, so the rounds go on until none changes. `SHRINK_RUNS` bounds the inputs that
are tried, including those that the filter excludes, and the caller bounds the gas or fuel that they
use. The caller also starts no search if `takes_secret` holds. The least public number that fails
next to a secret can equal it, and `describe` hides only the secret.

Contracts. The `requires` and `ensures` clauses of a function (F2) are checked as `bool`
expressions in the scope of its parameters, before the body and whether or not anything
evaluates them. Calls in a clause count for recursion. The linker gives `ensures` a local
`result` and refuses that name in `requires`, in a function without a result, and for a
parameter beside an `ensures`. `ir::FuncDef::contract` holds the clauses, and every consumer
ignores them except the secrecy check, which treats a clause as a condition of `assert`
(L0408) on the arguments and on the result as a caller sees it. So a program never fails its
checks only because contracts are evaluated.

`contract::enforce` turns the clauses of a checked program into assertions, so the
interpreter and the VM evaluate the same ones and need no contract mode of their own:

- `return e;` becomes a block that binds `e`, asserts each postcondition and returns the
  value. A function that ends without `return` asserts them at its closing brace. An
  argument that a local of the body hides is copied at the start.
- A function `f` with preconditions becomes `f@body`. Each call site gets its own function,
  `f@0`, `f@1` and so on, which asserts the preconditions and calls `f@body`. Only a function
  can do this in the middle of an expression without changing what is evaluated and in what
  order, and one per site lets a rejection tag name the call. `f` itself does the same for a
  call by the host. The names cannot clash, since `@` is in no identifier.

`ir::Blame` in such an assertion is the call or the return at fault. `Outcome::Reject` and
the rejection tags of `milkybar-lower` carry it.

A property body is scanned for effects (E4) before it is parsed, because `set x = 1;`
and `A -> B: x;` are not statements of a pure body and `random(u8)` is not an ordinary
call. Each one is `L0464` at its own token, in stage `effects`. `random` and `now` are
ordinary names if the module declares a function with that name. The filter is scanned
with the body. A property has no contract, so `requires` and `ensures` are `L0101` there. The
clause `effects` is `L0460` everywhere.

The shared scanner accepts legacy spellings that G1, L1 and L3 do not: block
comments, a trailing comma in a call, and string escapes other than `\"` and
`\\`. The Preview parser rejects them. A module that fails to parse is reported
once, and calls through an import that failed add no further diagnostics.

Types and literals. `bool`, the integers `u8` to `u256` and `i8` to `i256`,
[`UInt<B>` and `Int<B>`](#wide-integers), arrays `[T; N]`, `struct` and
`field` items are supported, with every operator, cast and bound that `check.rs`
gives them. `N` is a constant expression. A
struct belongs to its module like a function does: `alias::Name` needs `pub`, and an
imported module may not expose a private struct in a `pub` item. Expressions come from
the shared parser of `milkybar-source`, types are read by `preview/parse/types.rs` and
number literals by `literal.rs`. A hexadecimal literal needs a type
suffix (L3): `0x41` alone could also mean a byte. No suffix exists above 256 bits, so the
help for such a literal asks for decimal.

Type names. `type A = T;` is another name for `T` (T2). The checker resolves it once, in the
scope of its declaration, so a local or a constant parameter where `A` is used cannot capture
a constant in `T`. `A` works wherever `T` does: `A { .. }` builds a structure, also an instance
such as `Poly<3>`, and `A::reduce` is the function of a field. Whether a `pub` signature exposes
a private type is decided by what the alias stands for. `type A = distinct T;` declares a
new type. It is a structure with the one field `value`, so equality, labels, copies and the VM
layout need no rules of their own, but it is built by `A(x)` and never by a literal. A type
that contains itself through a `type` is `L0210`. A label in a `type` is `L0411` (E9), and
constant parameters on one are `L0460`.

Fields. `field F = M;` takes the forms of [§4.1](#41-declaration), certificates included,
and then an optional `encoding big_endian` or `encoding little_endian` (M22), which only
sets the byte order of a value in a message. A field is a type of its module, like a
struct, so two fields with one modulus stay distinct, also across modules. The operators
and functions of §4.2 and §4.3 apply, and [§4.6](#46-moduli-above-256-bits) for a wide
modulus. `F::reduce` is resolved through the field, as is `alias::F::reduce`. `F::new(x)`
of M22 takes any unsigned type and gives `Option::Some` of the value if `x < m`, otherwise
`Option::None`. It compares without a branch, so `x` may be secret, but a `match` on the result
then is L0401. The loader adds the library's `Option` to a program that calls `F::new`. A
legacy module has no `Option` and no `F::new`.

Built-ins. The free functions of a field, `select`, `len`, `target_isa`, `declassify` and the
`checked_*` and `saturating_*` functions are items of every module (X8), as are the types
`Checked<T>`, `UInt<B>` and `Int<B>`. A call by such a name is always the built-in. `preview/parse/builtin.rs`
refuses (L0202) a function, constant, table, type, property, import alias or role helper
with one of these names, in imported modules too, where the legacy language keeps an
imported `len` or `inv`. Locals, parameters and structure fields may have the names.
`random` and `reduce` are ordinary names. `len` is the only built-in allowed in a constant.

Names for an editor. The linker and the checker record each name that they resolve with its
declaration, in the `Table` of `preview/uses.rs`. A `Site` is the span of a construct and which
word of it is the name, because the parser keeps no span for most names. `Loaded::names` finds
the words in the text, so `check` pays only for the records. A record counts only if the text
there is the name, which drops the names that `preview::expand` and the helpers of a role make
up. No file has the text of an embedded module, so the table keeps only its items that others
can name. A helper starts with a copy of each field that it changes, and the copy keeps the
declaration of the field. A message is declared where the role that sends it first declares the
value. `Table::visible` is where code can read a name alone. `Table::shared` holds the names of
a role once with every place of its code, so the table grows with the text and not with its
square. `Wanted` is what the linker looks for at a name. `ParsedFile::offered` gives the names
of that kind that are visible, and a local hides a constant or a generator of its name as in
N3. A value that a protocol declares is visible to the code of its role from the statement
after it.

Labels. `secret T`, `public T` and `declassify(e, "reason")` become the same `ast` nodes
as in [the legacy language](#secrets-ws14-design), so `check.rs` places the labels and
`secrecy.rs` follows them, over imports as inside one module. In a protocol a label in a type
and a `declassify` are `L0460`: role bindings have their own `secret` and `public`
declarations, and a role releases a value by calling a function. `secrecy::Unreleased`
tells the protocol planner which expressions of a role hold a secret that a called function
or a structure declares, and which ones a secret can steer. It ignores every `declassify`,
because a release inside a function does not permit a send (E12).

Buffers. `bytes`, `b".."`, `b[lo..hi]`, `len` and `+` are those of the legacy language, with
three differences. A byte literal takes its type from its context (L4): `bytes`, or `[u8; N]`
of its exact length. The other operand of `==` is such a context, and a literal operand of `+`
is a `bytes`. Without a context it is a [`Bytes<N>`](#fixed-bytes-in-the-typed-ir), so write
`let b: bytes = b"..";` for a buffer. An empty literal without a context is `L0213`. A literal holds
printable ASCII and the escapes `\"`, `\\`, `\n`, `\t` and `\xNN` (L3), not `\r` or `\0`. A
value that contains a `bytes` cannot be sent or drawn (`L0204`, R6 and X10).

Any other type reports `L0460` at its own site and is still checked, so callers
of a `[(); 1]` parameter also see their mismatches. Other constructs outside the
subset stop at the first one. The legacy `Bool` spelling is an unknown type here.
