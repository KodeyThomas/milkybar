# Milkybar as a general-purpose algebraic and protocol language

I think Milkybar has the foundations of something considerably more ambitious than its current implementation suggests.

However, I would change the direction of the language development quite substantially.

I would make Milkybar a single, statically typed mathematical programming language with first-class support for protocols, deterministic execution and verification.

Algebra should be part of the language's foundation. Protocols should be a first-class way of composing computations between participants.

## 1. Where Milkybar stands today

Having examined both milkybar-core and milkybar-lang, these are my assessments of its current maturity relative to that ambition.

| Capability | Assessment | Principal limitation |
|---|---|---|
| Concrete integer arithmetic | Strong | Maximum native width of 256 bits |
| Prime-field arithmetic | Strong foundation | Restricted field representation |
| General-purpose algebra | Early | No general algebraic abstraction system |
| Mathematical abstraction | Weak | No generics or interfaces |
| Type safety | Good | Different type systems across languages |
| Protocol specification | Moderate | Predetermined execution structure |
| Protocol composition | Weak | No reusable protocol modules |
| Stateful computation | Moderate | Limited protocol-level control flow |
| Deterministic execution | Strong | Good VM foundation |
| Implementation testing | Strong | Test compilation scalability |
| Extensibility | Weak | Significant Rust changes required for new capabilities |
| Language consistency | Weak | Two separate languages sharing an extension |

The fundamental problem is that Milkybar currently has two incomplete views of the same computation.

The protocol language understands participants and communication.

The implementation language understands computation and data structures.

Neither language independently expresses the entire system.

———

# 2. How good is it as an algebraic language?

The implementation language is actually in a better position than the protocol language here.

It already has:

- Nominal prime-field types.
- Compile-time primality validation.
- Checked and wrapping arithmetic.
- Fixed-width integers.
- Arrays and structures.
- Functions and modules.
- Static bounds analysis.
- Secret and public value qualifiers.
- A deterministic execution environment.

Those are substantial foundations.

For example, Milkybar already supports declarations resembling:

field F = 97u256;
field G = 101u256;

These introduce distinct nominal types. That is a very good design decision. Mathematical values belonging to different domains should remain distinguishable throughout compilation.

However, Milkybar currently understands a predefined collection of mathematical types. A general-purpose algebraic language needs to allow users to define mathematical structures themselves.

## 2.1 Missing mathematical abstractions

| Mathematical capability | Current support | Desired support |
|---|---|---|
| Natural numbers | Fixed-width unsigned integers | Bounded and arbitrary precision |
| Signed integers | Missing | Native |
| Rational numbers | Missing | Library or native |
| Prime fields | Native | Retain |
| General modular arithmetic | Low-level operations | Named modular types |
| Rings | No general abstraction | User-definable |
| Vectors | Fixed arrays | Typed mathematical vectors |
| Matrices | Nested arrays | Dimension-aware matrices |
| Polynomials | Manual implementation | Reusable library types |
| Generic algebraic functions | Missing | Constrained generics |
| Mathematical properties | Limited assertions | First-class specifications |

I would avoid putting every possible mathematical structure into the compiler.

Instead, give the language enough expressive power for users to implement mathematical structures in Milkybar itself.

### Example of the direction

The following is proposed syntax, not existing functionality.

trait Additive {
    fn zero() -> Self;
    fn add(a: Self, b: Self) -> Self;
    fn neg(a: Self) -> Self;
}

A generic mathematical function could then be written once.

fn sum<T: Additive, const N: usize>(xs: [T; N]) -> T {
    let mut result = T::zero();

    for i in 0..N {
        result = T::add(result, xs[i]);
    }

    return result;
}

This is an important extensibility boundary.

Users should be able to introduce a mathematical domain without having to fork the Milkybar compiler.

## 2.2 The 256-bit assumption

The 256-bit VM is a useful implementation target. It should not permanently determine the expressiveness of the source language.

I would separate mathematical types from their physical representation.

| Source type | Possible representation |
|---|---|
| u32 | One VM word |
| u256 | One VM word |
| u512 | Multiple VM words |
| int<1024> | Multiple VM words |
| Vector<T, N> | Contiguous storage |
| Matrix<T, R, C> | Structured contiguous storage |
| Integer | Resource-bounded arbitrary precision |

This permits future representation changes while preserving source-level semantics.

Resource constraints should be communicated through compilation profiles, explicit bounds and diagnostics.

## 2.3 Mathematical correctness as a language feature

I would also make functional specifications first-class.

For example:

fn clamp(x: u64, lo: u64, hi: u64) -> u64
    requires lo <= hi
    ensures result >= lo
    ensures result <= hi
{
    if x < lo {
        return lo;
    }

    if x > hi {
        return hi;
    }

    return x;
}

Or reusable mathematical properties:

property addition_identity(x: F) {
    assert x + F::zero() == x;
}

The language should clearly distinguish:

- Declared properties.
- Properties checked against individual examples.
- Exhaustively checked finite properties.
- Proven properties.
- Unresolved properties.

That distinction aligns naturally with Milkybar's existing conservative approach to verdicts.

———

# 3. I would absolutely move to a single language

This is probably the most important architectural decision for the project.

Currently, Milkybar effectively has:

              .mb files
                  │
       ┌──────────┴──────────┐
       │                     │
 Protocol language    Implementation language
       │                     │
   Own lexer             Own lexer
   Own parser            Own parser
   Own AST               Own AST
   Own types             Own types
   Own diagnostics       Own diagnostics
       │                     │
       └── Generated text ──►│
                             │
                         Typed IR
                             │
                             VM

This creates permanent duplication.

Every substantial language feature raises questions about which language supports it, how the representations correspond and whether their semantics agree.

I would move towards:

                    Milkybar
                        │
                 Unified grammar
                        │
                     Parser
                        │
                 Name resolution
                        │
                   Type system
                        │
                Typed program IR
                        │
           ┌────────────┼────────────┐
           │            │            │
      Computation    Protocol    Properties
           │            │            │
           └────────────┼────────────┘
                        │
                 Compiler passes
                        │
                 Execution targets

One grammar, one module system, one type system and one interpretation of expressions.

Different constructs can still have different execution semantics.

———

# 4. What the unified language could look like

I would retain the readability of the existing protocol syntax while making the implementation language the foundation.

A complete file could look something like this.

module example;

struct Request {
    id: u64,
    amount: u64,
}

struct Response {
    id: u64,
    accepted: bool,
}

fn validate(request: Request) -> bool {
    return request.amount > 0u64
        && request.amount <= 1000u64;
}

protocol Approval {
    role Client {
        state next_id: u64 = 0u64;
    }

    role Server {
        state processed: u64 = 0u64;
    }

    step submit {
        Client {
            let request = Request {
                id: next_id,
                amount: 100u64,
            };

            next_id = next_id + 1u64;
        }

        Client -> Server: request;
    }

    step process {
        Server {
            let accepted = validate(request);

            if accepted {
                processed = processed + 1u64;
            }

            let response = Response {
                id: request.id,
                accepted: accepted,
            };
        }

        Server -> Client: response;
    }

    verify Client {
        assert response.id == request.id;
    }
}

test "valid request" {
    let request = Request {
        id: 1u64,
        amount: 100u64,
    };

    assert validate(request);
}

Everything here belongs to the same language.

The function validate can be:

- Called from a protocol.
- Called from another function.
- Tested independently.
- Imported from another module.
- Compiled independently.
- Subjected to the same type and arithmetic checks everywhere.

There is no need for a separate protocol macro language.

———

# 5. The key design principle — effects

Having one language does not mean every operation should be available in every context.

I would introduce an effect system that describes what a computation is permitted to do.

| Effect | Meaning |
|---|---|
| Pure | Deterministic computation using supplied arguments |
| Random | Consumes explicit randomness |
| State | Reads or modifies participant state |
| Send | Emits a message |
| Receive | Consumes a message |
| Time | Observes a logical clock |
| Assert | Introduces a checked condition |

Ordinary mathematical functions would be pure by default.

fn square(x: u64) -> u64 {
    return x * x;
}

A stateful function could explicitly declare its requirements.

fn increment() -> u64 effects(state) {
    counter = counter + 1u64;
    return counter;
}

A protocol role would have access to the effects appropriate to its execution context.

This gives Milkybar a principled distinction between:

- Computation.
- Communication.
- State transitions.
- Specifications.

The compiler can enforce these distinctions without maintaining multiple languages.

———

# 6. Protocols should become composable state machines

I would preserve the existing step syntax because it is readable and elegant for sequential exchanges.

However, the underlying protocol representation should support more general state transitions.

For example, proposed syntax for a simple job-processing protocol:

protocol JobQueue {
    role Worker {
        state completed: u64 = 0u64;

        on receive(job: Job) from Coordinator {
            let result = process(job);

            completed = completed + 1u64;

            send result to Coordinator;
        }

        on timeout {
            send Status::Idle to Coordinator;
        }
    }
}

This would provide a natural representation for long-lived and event-driven systems.

Both sequential and event-driven syntax could lower into the same internal representation.

Sequential steps ──────┐
                       │
Event handlers ────────┼──► Typed state transitions
                       │
Reusable roles ────────┘

That would allow Milkybar to accommodate substantially more protocol families without increasingly specialised syntax.

———

# 7. How I would structure the type system

I would build the unified type system around five categories.

| Category | Examples |
|---|---|
| Primitive | bool, u64, i64, u256, bytes |
| Mathematical | Named fields, modular values, integers |
| Structural | Arrays, tuples, structures, enums |
| Generic | Vector<T, N>, Option<T>, Result<T, E> |
| Protocol | Roles, messages, channels, participant identities |

Qualifiers should be orthogonal to these types.

secret u256
public u256

secret [u8; 32]
public [u8; 32]

secret Account
public Account

Similarly, storage duration should be independent of type.

let temporary: u64;
state persistent: u64;
const LIMIT: u64 = 100u64;

This avoids a combinatorial explosion of specialised types.

## Type identity matters

Two values having the same physical representation does not imply that they have the same meaning.

type UserId = distinct u64;
type SessionId = distinct u64;

The compiler should reject accidental interchange between these types.

This extends the good nominal typing design already present in Milkybar's field declarations.

———

# 8. The standard library should carry most of the complexity

A major measure of success for Milkybar would be how much functionality can be added without modifying Rust.

I would aim for a small language core and an extensive standard library.

std/
├── math/
│   ├── integer.mb
│   ├── rational.mb
│   ├── vector.mb
│   ├── matrix.mb
│   └── polynomial.mb
├── collections/
│   ├── array.mb
│   ├── vector.mb
│   ├── map.mb
│   └── set.mb
├── encoding/
│   ├── bytes.mb
│   ├── integer.mb
│   └── framing.mb
├── protocol/
│   ├── message.mb
│   ├── participant.mb
│   ├── channel.mb
│   └── state.mb
└── testing/
    ├── assertions.mb
    ├── fixtures.mb
    └── properties.mb

The compiler should be responsible for language semantics, type checking, resource constraints and execution guarantees.

The library should be responsible for reusable domain functionality.

This distinction is essential for supporting future mathematical and protocol designs.