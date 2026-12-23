#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code {
    pub code: &'static str,
    pub title: &'static str,
    pub explanation: &'static str,
}

pub const PREFIXES: &[(char, &str)] = &[
    ('M', "protocol language"),
    ('L', "implementation language"),
    ('V', "VM"),
];

pub const RESERVED: &[(&str, &str, &str)] = &[
    ("M0201", "M0219", "WS20"),
    ("M0221", "M0299", "WS20"),
    ("L0400", "L0443", "WS14, WS16 and WS17"),
    ("L0445", "L0447", "WS14, WS16 and WS17"),
    ("L0449", "L0459", "WS14, WS16 and WS17"),
];

/// A code that no command reports any more. It stays registered, because saved output may name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retired {
    pub code: &'static str,
    /// The code for the same mistake today, if exactly one covers it.
    pub replacement: Option<&'static str>,
    pub note: Option<&'static str>,
}

pub const RETIRED: &[Retired] = &[
    Retired {
        code: UNRESOLVED_PATH,
        replacement: Some(LANG_UNKNOWN_NAME),
        note: None,
    },
    Retired {
        code: LEGACY_AMBIGUOUS,
        replacement: None,
        note: Some("No code replaces it, because there are no transitional bundles any more."),
    },
    Retired {
        code: INT_OVERFLOW,
        replacement: Some(LANG_OUT_OF_RANGE),
        note: Some(
            "A literal can have more than 64 bits now, if its type holds it. One of more than 65,536 bits is `L0003` whatever its type.",
        ),
    },
    Retired {
        code: UNTERMINATED_STRING,
        replacement: Some(LANG_UNTERMINATED),
        note: None,
    },
    Retired {
        code: UNKNOWN_ESCAPE,
        replacement: Some(LANG_BAD_ESCAPE),
        note: None,
    },
    Retired {
        code: UNEXPECTED_CHAR,
        replacement: Some(LANG_UNEXPECTED_CHAR),
        note: Some("A lone `!` is an operator now, so a misplaced one is a syntax error instead."),
    },
    Retired {
        code: TOO_DEEP,
        replacement: None,
        note: Some(
            "No single code replaces it: an expression that nests too deeply is still an error, but a long chain of calls is not.",
        ),
    },
    Retired {
        code: EXPANSION_TOO_LARGE,
        replacement: None,
        note: Some(
            "No code replaces it, because the size is no error now. If the calls expand too far for `scan`, it reports the goals as UNSUPPORTED.",
        ),
    },
    Retired {
        code: FN_RESULT,
        replacement: Some(LANG_MISSING_RETURN),
        note: Some("A function gives its result with `return` now."),
    },
    Retired {
        code: BAD_PRIM_DECL,
        replacement: None,
        note: Some(
            "No single code replaces it: a wrong scheme and a wrong `psk` are different mistakes now.",
        ),
    },
    Retired {
        code: DEFAULT_GROUP,
        replacement: None,
        note: Some(
            "No code replaces it, because there is no default group any more. A protocol that uses `Scalar`, `Point` or a generator needs a `group` line or an imported group.",
        ),
    },
    Retired {
        code: BAD_BYTE_LITERAL,
        replacement: None,
        note: Some(
            "No single code replaces it: a bad escape and a bad hex literal are different mistakes now.",
        ),
    },
    Retired {
        code: GROUP_ALIAS,
        replacement: None,
        note: Some("No code replaces it: both forms are accepted and mean the same."),
    },
];

pub const LANG_UNTERMINATED: &str = "L0001";
pub const LANG_UNEXPECTED_CHAR: &str = "L0002";
pub const LANG_BAD_INT_LITERAL: &str = "L0003";
pub const LANG_BAD_ESCAPE: &str = "L0004";
pub const LANG_SYNTAX: &str = "L0101";
pub const LANG_TOO_DEEP: &str = "L0102";
pub const LANG_DUPLICATE: &str = "L0201";
pub const LANG_BUILTIN_REDEFINED: &str = "L0202";
pub const LANG_UNKNOWN_NAME: &str = "L0203";
pub const LANG_TYPE_MISMATCH: &str = "L0204";
pub const LANG_OUT_OF_RANGE: &str = "L0205";
pub const LANG_NOT_CONSTANT: &str = "L0206";
pub const LANG_ARITY: &str = "L0207";
pub const LANG_MISSING_FIELDS: &str = "L0208";
pub const LANG_MISSING_RETURN: &str = "L0209";
pub const LANG_RECURSION: &str = "L0210";
pub const LANG_IMMUTABLE: &str = "L0211";
pub const LANG_NO_EFFECT: &str = "L0212";
pub const LANG_CANNOT_INFER: &str = "L0213";
pub const LANG_LIMIT: &str = "L0214";
pub const LANG_UNSATISFIED: &str = "L0215";
pub const LANG_NON_EXHAUSTIVE: &str = "L0216";
pub const LANG_MISSING_IMPL: &str = "L0217";
pub const LANG_IMPL_OVERLAP: &str = "L0218";
pub const LANG_IMPL_OWNER: &str = "L0219";
pub const LANG_IMPL_TYPE: &str = "L0220";
pub const LANG_IMPL_ITEMS: &str = "L0221";
pub const LANG_AMBIGUOUS_ITEM: &str = "L0222";
pub const SECRET_BRANCH: &str = "L0401";
pub const SECRET_IN_CALLEE: &str = "L0402";
pub const SECRET_INDEX: &str = "L0403";
pub const SECRET_DIVISION: &str = "L0404";
pub const SECRET_SHIFT_OR_ORDER: &str = "L0405";
pub const SECRET_BYTES_EQ: &str = "L0406";
pub const SECRET_PRECOMPILE: &str = "L0407";
pub const SECRET_ASSERT: &str = "L0408";
pub const SECRET_TO_PUBLIC: &str = "L0409";
pub const DECLASSIFY_REASON: &str = "L0410";
pub const QUALIFIER: &str = "L0411";
pub const DECLASSIFY_PUBLIC: &str = "L0412";
pub const CONST_OVERFLOW: &str = "L0420";
pub const CONST_CAST_OVERFLOW: &str = "L0421";
pub const SECRET_CHECKED: &str = "L0422";
pub const FIELD_MISMATCH: &str = "L0423";
pub const FIELD_OPERATOR: &str = "L0424";
pub const FIELD_LITERAL: &str = "L0425";
pub const FIELD_DECL: &str = "L0426";
pub const SECRET_FIELD_ZERO: &str = "L0427";
pub const NEEDLESS_WRAP: &str = "L0428";
pub const IMPORT_NOT_FOUND: &str = "L0440";
pub const IMPORT_CYCLE: &str = "L0441";
pub const IMPORT_PATH: &str = "L0442";
pub const IMPORT_ALIAS: &str = "L0443";
pub const UNRESOLVED_PATH: &str = "L0444";
pub const PRIVATE_ITEM: &str = "L0445";
pub const PRIVATE_IN_PUBLIC: &str = "L0446";
pub const PUB_MISPLACED: &str = "L0447";
pub const LEGACY_AMBIGUOUS: &str = "L0448";
pub const IMPORTED_ENTRY: &str = "L0449";
pub const UNUSED_IMPORT: &str = "L0450";
pub const UNUSED_ITEM: &str = "L0451";
pub const DUPLICATE_MODULE: &str = "L0452";
pub const LANG_UNSUPPORTED: &str = "L0460";
pub const NO_SELECTION: &str = "L0461";
pub const NOT_LOWERED: &str = "L0462";
pub const UNREADABLE_FILE: &str = "L0463";
pub const LANG_EFFECT: &str = "L0464";
pub const INT_OVERFLOW: &str = "M0001";
pub const UNTERMINATED_STRING: &str = "M0002";
pub const UNKNOWN_ESCAPE: &str = "M0003";
pub const UNEXPECTED_CHAR: &str = "M0004";
pub const SYNTAX: &str = "M0101";
pub const TOO_DEEP: &str = "M0102";
pub const EXPANSION_TOO_LARGE: &str = "M0103";
pub const DUPLICATE_BLOCK: &str = "M0104";
pub const BAD_THREAT: &str = "M0105";
pub const UNKNOWN_GOAL: &str = "M0106";
pub const NOT_ALLOWED_HERE: &str = "M0107";
pub const FN_RESULT: &str = "M0108";
pub const BAD_PRIM_DECL: &str = "M0109";
pub const RESERVED_NAME: &str = "M0301";
pub const DUPLICATE_NAME: &str = "M0302";
pub const NAME_CLASH: &str = "M0303";
pub const UNKNOWN_NAME: &str = "M0304";
pub const CYCLE: &str = "M0305";
pub const BAD_KNOWS: &str = "M0306";
pub const TYPE_MISMATCH: &str = "M0401";
pub const UNKNOWN_TYPE: &str = "M0402";
pub const ARITY: &str = "M0403";
pub const HASH_ARGS: &str = "M0404";
pub const INV_ZERO: &str = "M0405";
pub const SECRET_SENT: &str = "M0501";
pub const NONCE_REUSE: &str = "M0502";
pub const UNSAFE_REVEAL: &str = "M0503";
pub const RANDOM_PLACEMENT: &str = "M0504";
pub const UNCLASSIFIED_NONCE: &str = "M0505";
pub const LOW_ENTROPY_DLOG: &str = "M0506";
pub const UNBLINDED_HASH: &str = "M0507";
pub const WEAK_COMMITMENT: &str = "M0508";
pub const REDUNDANT_REVEAL: &str = "M0509";
pub const BAD_SEND: &str = "M0601";
pub const GROUP_ALIAS: &str = "M0701";
pub const GROUP_CONFLICT: &str = "M0702";
pub const GROUP_UNSUPPORTED: &str = "M0703";
pub const GROUP_DECL: &str = "M0704";
pub const SESSION_COUNTS: &str = "M0801";
pub const GOAL_UNCHECKABLE: &str = "M0802";
pub const SECRECY_OF_PUBLIC: &str = "M0803";
pub const SIMULATION: &str = "M0804";
pub const RUNTIME: &str = "M0901";
pub const UNAVAILABLE: &str = "M0902";
pub const UNENCODABLE: &str = "M0903";
pub const NOT_COMPILABLE: &str = "M1001";
pub const GENERATED_NAME_CLASH: &str = "M1002";
pub const VM_STOPPED: &str = "V0001";
pub const ENTRY_REJECTED: &str = "V0002";
pub const ROLE_BLOCKED: &str = "V0003";
pub const INVALID_ARTIFACT: &str = "V0004";
pub const NOT_PUBLISHED: &str = "V0005";
pub const PROPERTY_INCOMPLETE: &str = "V0006";
pub const PROPERTY_EMPTY: &str = "V0007";
pub const EVENT_UNMATCHED: &str = "V0008";
pub const RUN_INCOMPLETE: &str = "V0009";
pub const DEFAULT_GROUP: &str = "M0200";
pub const NO_GROUP_VALUE: &str = "M0201";
pub const UNKNOWN_SCHEME: &str = "M0202";
pub const DECL_NAME: &str = "M0203";
pub const ONE_HASH: &str = "M0204";
pub const PSK_DECL: &str = "M0205";
pub const PRIM_TYPE: &str = "M0206";
pub const PRIM_OP: &str = "M0208";
pub const PRIM_ARG: &str = "M0209";
pub const PRIM_ANNOTATION: &str = "M0210";
pub const BAD_BYTE_LITERAL: &str = "M0220";
pub const BYTES_WIDTH: &str = "M0221";
pub const BYTES_MISMATCH: &str = "M0222";
pub const BAD_SLICE: &str = "M0223";
pub const WIDE_DRAW: &str = "M0224";
pub const BAD_STATE: &str = "M0225";
pub const BAD_SET: &str = "M0226";
pub const COUNTER_OP: &str = "M0227";

pub const REGISTRY: &[Code] = &[
    Code {
        code: LANG_UNTERMINATED,
        title: "unterminated string or comment",
        explanation: "A string literal has no closing `\"` on its line, or a `/*` comment has no closing `*/`. Close the string. Write a comment with `//`, because a block comment is not supported even if it is closed.",
    },
    Code {
        code: LANG_UNEXPECTED_CHAR,
        title: "unexpected character",
        explanation: "The character starts no token of the language. Remove it. It can also be a carriage return without a line feed, which some editors show as a line break. End the line with a line feed or with both.",
    },
    Code {
        code: LANG_BAD_INT_LITERAL,
        title: "bad integer literal",
        explanation: "An integer literal needs more than 65,536 bits or has a digit outside its base, or its suffix names no integer type. Use a smaller literal or a valid suffix such as `u64`.",
    },
    Code {
        code: LANG_BAD_ESCAPE,
        title: "bad escape in a string",
        explanation: "A plain string has only the escapes `\\\"` and `\\\\`. A byte string `b\"..\"` also has `\\n`, `\\t` and `\\xNN` with two hex digits, and otherwise holds only printable ASCII. Write any other byte there as `\\xNN`.",
    },
    Code {
        code: LANG_SYNTAX,
        title: "syntax error",
        explanation: "The parser expected one token and found another; the message says what it expected. It stops at the first syntax error in a file, so a later one is only reported once this one is fixed.",
    },
    Code {
        code: LANG_TOO_DEEP,
        title: "nesting too deep",
        explanation: "An expression or block nests deeper than the parser allows. Split the code into smaller functions or `let` bindings.",
    },
    Code {
        code: LANG_DUPLICATE,
        title: "duplicate name",
        explanation: "A name is defined twice in one scope, struct, parameter list or struct literal. Rename or remove one.",
    },
    Code {
        code: LANG_BUILTIN_REDEFINED,
        title: "built-in redefined",
        explanation: "A definition takes the name of a built-in function or type. Pick another name.",
    },
    Code {
        code: LANG_UNKNOWN_NAME,
        title: "unknown name",
        explanation: "A variable, constant, function, type, struct or field is not defined where it is used. Define it or fix the spelling.",
    },
    Code {
        code: LANG_TYPE_MISMATCH,
        title: "type mismatch",
        explanation: "A value has the wrong type for its operator, call, index, cast, loop bound or context. The message gives the expected and found types.",
    },
    Code {
        code: LANG_OUT_OF_RANGE,
        title: "value out of range",
        explanation: "A literal or constant does not fit its type, an array length is negative or does not fit `u64`, the width of a `UInt` or `Int` is not 8, 16, 32, 64, 128 or a multiple of 256, or a constant index or shift amount is out of range.",
    },
    Code {
        code: LANG_NOT_CONSTANT,
        title: "not a constant expression",
        explanation: "A `const` or `table` initialiser uses something that cannot be folded at compile time (a call, a field access, `declassify`), or folds to a value past the compile-time budget. An array length or repeat count names a variable, parameter, function or type, or cannot be folded; use an integer or a `const`.",
    },
    Code {
        code: LANG_ARITY,
        title: "wrong number of arguments",
        explanation: "A function is called with the wrong number of arguments.",
    },
    Code {
        code: LANG_MISSING_FIELDS,
        title: "struct literal missing fields",
        explanation: "A struct literal must give every field of the struct. The message lists the missing ones.",
    },
    Code {
        code: LANG_MISSING_RETURN,
        title: "missing return value",
        explanation: "A function with a result type does not return a value on every path, or uses a bare `return;`.",
    },
    Code {
        code: LANG_RECURSION,
        title: "recursion",
        explanation: "A function is part of a recursive call cycle, a struct contains itself by value, or an array length depends on itself through constants. None is supported; use a loop, restructure the type, or define one of the constants on its own.",
    },
    Code {
        code: LANG_IMMUTABLE,
        title: "assignment to an immutable variable",
        explanation: "Only variables declared `let mut` can be assigned. Declare it `let mut`.",
    },
    Code {
        code: LANG_NO_EFFECT,
        title: "statement has no effect",
        explanation: "A statement is only a call of a built-in function, or a `declassify`. It computes a value and throws it away. Bind it with `let`, or drop it.",
    },
    Code {
        code: LANG_CANNOT_INFER,
        title: "cannot infer a type or constant",
        explanation: "An empty array literal gives no element type, and a use of a generic function or structure may not fix every parameter. An unsuffixed literal fixes no type. Add a type annotation or a suffix, or write every argument as in `name::<u8, 3>(..)`.",
    },
    Code {
        code: LANG_LIMIT,
        title: "compile-time limit exceeded",
        explanation: "A constant expression expands to more terms than the checker compares or needs larger numbers than it computes with, a constant argument, integer type or field modulus has more bits than the profile allows, or the program needs too many instances of its generic items or nests their types too deeply. The message gives the limit. Name a part of the expression with a `const`, split the definition, or select a profile that allows the width. A handler can also send more messages or draw more random slots than the profile allows for one entry, and a protocol can have more role instances than it allows.",
    },
    Code {
        code: LANG_UNSATISFIED,
        title: "`where` predicate is false",
        explanation: "The constant arguments of a generic function or structure do not meet its `where` clause. The note gives the predicate. Change the arguments.",
    },
    Code {
        code: LANG_NON_EXHAUSTIVE,
        title: "`match` without an arm for every variant",
        explanation: "A `match` needs exactly one arm for each variant of its enum. The message names the variants without one. Add an arm for each.",
    },
    Code {
        code: LANG_MISSING_IMPL,
        title: "type does not implement a trait",
        explanation: "A bound, or a trait that another trait requires, needs an implementation that the type does not have. Write `impl Trait for Type`, or use a type that has one.",
    },
    Code {
        code: LANG_IMPL_OVERLAP,
        title: "two implementations for one type",
        explanation: "At most one implementation of a trait may fit a type, whatever its bounds. The language supplies some of those in `std/algebra.mb`. Remove one of the two, or implement the trait for a `distinct` type.",
    },
    Code {
        code: LANG_IMPL_OWNER,
        title: "implementation that the module does not own",
        explanation: "The module of an `impl` declares the type, or for a trait the type or the trait. Wrap the type in a structure or a `distinct` type of this module.",
    },
    Code {
        code: LANG_IMPL_TYPE,
        title: "type that cannot have an implementation",
        explanation: "An `impl` is for a named or built-in type whose constant arguments are parameters or numbers. The type must use every parameter of the `impl`.",
    },
    Code {
        code: LANG_IMPL_ITEMS,
        title: "implementation that differs from its trait",
        explanation: "An implementation supplies each associated type, constant and function of its trait exactly once, with the declared signature, and nothing else.",
    },
    Code {
        code: LANG_AMBIGUOUS_ITEM,
        title: "item that two traits supply",
        explanation: "More than one trait supplies the name for this type. Call a function as `Trait::name(..)`.",
    },
    Code {
        code: SECRET_BRANCH,
        title: "branch on a secret",
        explanation: "An `if` condition, loop bound or left operand of `&&`/`||` depends on a secret, so the running time leaks it. Compute both sides and select with a mask.",
    },
    Code {
        code: SECRET_IN_CALLEE,
        title: "secret reaches a sink in a callee",
        explanation: "A secret argument flows into a sink inside the called function. The note gives the call chain to the sink.",
    },
    Code {
        code: SECRET_INDEX,
        title: "secret index",
        explanation: "An array or `bytes` index, a slice bound, or a `Vec` that is indexed depends on a secret. The memory access or the bounds check then leaks it. Scan a whole array and select with a mask.",
    },
    Code {
        code: SECRET_DIVISION,
        title: "secret operand of `/` or `%`",
        explanation: "Division time depends on its operands, so neither may be secret. The note says which side is secret.",
    },
    Code {
        code: SECRET_SHIFT_OR_ORDER,
        title: "secret shift or ordering",
        explanation: "A shift amount, or an operand of `<`, `<=`, `>` or `>=`, depends on a secret. For comparisons, compute a branch-free borrow mask in your code or curve library and choose with `select(...)` or a bitmask.",
    },
    Code {
        code: SECRET_BYTES_EQ,
        title: "`==` on secret `bytes`",
        explanation: "Comparing `bytes` stops at the first difference, which leaks where they differ. XOR-accumulate each byte pair in a loop and compare the accumulated byte with zero.",
    },
    Code {
        code: SECRET_PRECOMPILE,
        title: "secret operand of a variable-time precompile",
        explanation: "A `_VT` precompile's scalar, or a precompile's modulus or descriptor, is secret. Use the constant-time variant.",
    },
    Code {
        code: SECRET_ASSERT,
        title: "`assert` on a secret",
        explanation: "Whether an `assert` traps reveals its condition, so the condition must be public. The same holds for a `requires` or `ensures` clause, whether or not contracts are evaluated.",
    },
    Code {
        code: SECRET_TO_PUBLIC,
        title: "secret flows to `public`",
        explanation: "A secret is returned from a `public` result, or stored in a `public` field, binding or parameter. Keep it secret, or `declassify` it with a reason.",
    },
    Code {
        code: DECLASSIFY_REASON,
        title: "`declassify` without a reason",
        explanation: "`declassify` takes a non-empty string-literal reason, which `milkybar audit` lists.",
    },
    Code {
        code: QUALIFIER,
        title: "misplaced qualifier",
        explanation: "`secret` and `public` apply to `let`, parameter, result and field types, once each, and not to `()`.",
    },
    Code {
        code: DECLASSIFY_PUBLIC,
        title: "`declassify` of a public value",
        explanation: "(warning) The value is already public, so `declassify` does nothing. Drop it.",
    },
    Code {
        code: CONST_OVERFLOW,
        title: "constant expression overflows",
        explanation: "A checked `+`, `-` or `*` in a constant expression overflows its type. Widen the type, or use a wrapping operator if wrapping is meant.",
    },
    Code {
        code: CONST_CAST_OVERFLOW,
        title: "constant does not fit a narrowing `as`",
        explanation: "A narrowing `as` of a constant whose value does not fit the target type. Use a wider type, or a smaller constant.",
    },
    Code {
        code: SECRET_CHECKED,
        title: "unproven overflow check on a secret",
        explanation: "A checked operator on a secret operand, where the bounds do not prove that it cannot overflow: the overflow check is a branch on the secret. Narrow the operands' bounds, or use a wrapping or saturating form.",
    },
    Code {
        code: FIELD_MISMATCH,
        title: "field mixed with another type",
        explanation: "A field element is combined with an integer or with an element of another field. Convert explicitly; the help names the conversion.",
    },
    Code {
        code: FIELD_OPERATOR,
        title: "operator fields do not have",
        explanation: "Fields have no `<`, `%`, bit operators, shifts, wrapping operators, `~` or `as`. The help names the conversion to use instead.",
    },
    Code {
        code: FIELD_LITERAL,
        title: "field literal not below the modulus",
        explanation: "A field literal or constant must be below the field's modulus. Reduce it.",
    },
    Code {
        code: FIELD_DECL,
        title: "invalid `field` declaration",
        explanation: "A `field` declaration needs a constant odd prime modulus of at least 3, proven prime (by the built-in table or a certificate above 2^64), with a quadratic non-residue below 2^16. The note gives the failing check or the witness.",
    },
    Code {
        code: SECRET_FIELD_ZERO,
        title: "secret divisor of a field `/` or `inv`",
        explanation: "Field division and `inv` test their divisor for zero, a branch on it, so the divisor must be public. Use `try_inv`.",
    },
    Code {
        code: NEEDLESS_WRAP,
        title: "wrapping operator that can never wrap",
        explanation: "(warning) The bounds prove that this wrapping operator can never wrap. Use the checked form.",
    },
    Code {
        code: IMPORT_NOT_FOUND,
        title: "import not found",
        explanation: "The imported file does not exist, or the `std/` file is unknown. Fix the path.",
    },
    Code {
        code: IMPORT_CYCLE,
        title: "import cycle",
        explanation: "Modules import each other in a cycle; the note gives the chain. Move the shared items into a module both import.",
    },
    Code {
        code: IMPORT_PATH,
        title: "invalid import path",
        explanation: "An import path must be non-empty, relative, end in `.mb`, and stay inside `std/` when it starts there.",
    },
    Code {
        code: IMPORT_ALIAS,
        title: "import alias clash",
        explanation: "Two imports in one file have the same alias. Rename one of them.",
    },
    Code {
        code: UNRESOLVED_PATH,
        title: "unresolved path",
        explanation: "A path names no item: the module has no such item, or the prefix is not an alias or type. The help gives the nearest name.",
    },
    Code {
        code: PRIVATE_ITEM,
        title: "private item used from another module",
        explanation: "The item is private to its module. Mark it `pub`, or use a public item.",
    },
    Code {
        code: PRIVATE_IN_PUBLIC,
        title: "private type in a public signature",
        explanation: "A `pub` item's signature names a private type, which other modules could not name. Make the type `pub`, or the item private.",
    },
    Code {
        code: PUB_MISPLACED,
        title: "misplaced `pub`",
        explanation: "Only a function, a type, a struct, an enum, a trait, a field, a role or a constant can be `pub`. Remove it from anything else, such as a `test` block or an `import`.",
    },
    Code {
        code: LEGACY_AMBIGUOUS,
        title: "ambiguous name in a legacy bundle",
        explanation: "A legacy file of a transitional bundle sees the same name from two other files of its line. Rename one, or move the file to modules.",
    },
    Code {
        code: IMPORTED_ENTRY,
        title: "entry names an imported function",
        explanation: "An entry (`--entry` or a generated one) must be a function of the root module, not of an imported one.",
    },
    Code {
        code: UNUSED_IMPORT,
        title: "unused import",
        explanation: "(warning) No path in this module uses the imported alias. Remove the import, or reference an item through it.",
    },
    Code {
        code: UNUSED_ITEM,
        title: "unused private item",
        explanation: "(warning) A private item of an imported module is not reachable from any `pub` item, `test` block or root item. Remove it, or mark it `pub` if callers need it.",
    },
    Code {
        code: DUPLICATE_MODULE,
        title: "one file loaded as two modules",
        explanation: "(warning) The same file text is loaded as two modules through different paths, so its items are duplicated. Import it through one path.",
    },
    Code {
        code: LANG_UNSUPPORTED,
        title: "not supported",
        explanation: "Milkybar does not support this construct, or not in this place. The message names it, and a help line may say what to write instead. For example, write a `for` loop with constant bounds instead of `while`, and `//` instead of a block comment. Some constructs pass `check` and are only refused later, such as an input that `test` cannot enumerate or a secret result that `build` cannot record. The program may still be valid, so on its own this makes a stage `unsupported` and not `failed`. `docs/single-language/12a-known-limitations.md` lists what is not supported.",
    },
    Code {
        code: NO_SELECTION,
        title: "nothing to run, build or test",
        explanation: "A command needs an item the root module does not have: `run` a protocol, `build` a protocol or the `pub fn` named by `--entry`, `test` a `test` block or a `property`. Imported items are never selected implicitly.",
    },
    Code {
        code: NOT_LOWERED,
        title: "entry cannot be lowered",
        explanation: "The program is well typed, but an entry has no VM code: the lowering does not support a construct, or the entry needs more words than the ISA allows. The message says which.",
    },
    Code {
        code: UNREADABLE_FILE,
        title: "file cannot be read",
        explanation: "The file named on the command line does not exist, or that file or an imported one is not readable or is not UTF-8. The message names the file and the reason. An imported file that does not exist is L0440. Fix the path or the file.",
    },
    Code {
        code: LANG_EFFECT,
        title: "effect not allowed here",
        explanation: "A `property` only computes and asserts over its inputs. It cannot draw randomness, read the time, read or change the state of a role, or send a message. Take the value as an input of the property. In a protocol, `random` only initializes a binding, `knows` only imports a `public` binding of another role, and only a `verify` block without a role reads `Role.name`. A protocol has steps or handlers, and only a handler calls `now()`, updates a persistent field with `set`, at most once, and sends with `send value to Role;`. A role family needs handlers. An import is made after every role has run its declarations, so none of them can read it.",
    },
    Code {
        code: INT_OVERFLOW,
        title: "integer literal overflows u64",
        explanation: "An integer literal in a protocol must fit in 64 bits (at most \
18446744073709551615). Write a smaller literal, or build a large value from smaller \
ones with arithmetic.",
    },
    Code {
        code: UNTERMINATED_STRING,
        title: "unterminated string literal",
        explanation: "A string literal opened with `\"` has no closing `\"` on the same \
line. Strings cannot span lines; close the string, or write a line break as `\\n`.",
    },
    Code {
        code: UNKNOWN_ESCAPE,
        title: "unknown escape sequence",
        explanation: "Inside a string literal, `\\` starts an escape. The escapes are \
`\\\"`, `\\\\`, `\\n` and `\\t`; any other character after `\\` is an error. Write a \
literal backslash as `\\\\`.",
    },
    Code {
        code: UNEXPECTED_CHAR,
        title: "unexpected character",
        explanation: "The lexer met a character that starts no token of the protocol \
language, such as `@`, `$` or a lone `!`. Remove it; a lone `!` is often a mistyped `!=`.",
    },
    Code {
        code: SYNTAX,
        title: "syntax error",
        explanation: "The parser expected one token and found another. The message names what it expected and the token it found; fix the source at the caret. Only the first syntax error is reported, since everything after it would be guesswork.",
    },
    Code {
        code: TOO_DEEP,
        title: "nesting too deep",
        explanation: "An expression, or a chain of `fn` calls, nests deeper than the fixed limit the later passes can handle. Split it into named bindings or smaller `fn`s.",
    },
    Code {
        code: EXPANSION_TOO_LARGE,
        title: "`fn` expansion too large",
        explanation: "`fn` calls are expanded inline, and this protocol expands to more AST nodes than the limit. Call fewer `fn`s from inside other `fn`s, or bind shared results to names.",
    },
    Code {
        code: DUPLICATE_BLOCK,
        title: "duplicate declaration block",
        explanation: "A block that a protocol may have only once, such as `threat` or an unnamed `group`, appears twice. Merge the two into one.",
    },
    Code {
        code: BAD_THREAT,
        title: "invalid `threat` setting",
        explanation: "A `threat` block setting is unknown or has a bad value. Sessions take an integer in range and `network` takes `active` or `passive`; the message names the allowed values.",
    },
    Code {
        code: UNKNOWN_GOAL,
        title: "unknown goal",
        explanation: "A `goal` names a kind the attack engine does not know. The message lists the kinds it does.",
    },
    Code {
        code: NOT_ALLOWED_HERE,
        title: "construct not allowed here",
        explanation: "The construct is valid elsewhere but not in this position, for example `reveal`, `assert` or a `secret` binding inside a `fn` body, a qualified `Role.var` outside a global `verify`, or a string literal that is not a `hash` tag. Move it where the message says it is allowed.",
    },
    Code {
        code: FN_RESULT,
        title: "`fn` body has no result expression",
        explanation: "A `fn` body is a list of `let`s followed by one result expression with no trailing `;`. Add the expression, or drop the `;` after it.",
    },
    Code {
        code: BAD_PRIM_DECL,
        title: "invalid primitive or `psk` declaration",
        explanation: "A primitive declaration names a scheme of its own kind, and a `psk` names a declared key type, such as `E.Key`, and at least two distinct roles. The message says which part is wrong.",
    },
    Code {
        code: DEFAULT_GROUP,
        title: "no `group` line: Ristretto255 + SHA-256 by default",
        explanation: "A protocol with no `group` line and no declaration of a hash, a primitive \
or a `psk` used Ristretto255 with SHA-256. `group G = Ristretto255;` means the same.",
    },
    Code {
        code: NO_GROUP_VALUE,
        title: "a protocol with no group has no `Scalar` or `Point`",
        explanation: "A protocol with a WS20 declaration and no `group` line has no group: \
`Scalar` and `Point` values, integer literals, `*` on points, `inv` and `hash_scalar` do not \
exist in it, and it hashes in its own domain. Add `group G = Ristretto255;` (or another \
profile) if it needs group arithmetic.",
    },
    Code {
        code: UNKNOWN_SCHEME,
        title: "unknown scheme for a declaration",
        explanation: "Each declaration kind accepts a fixed set of schemes: `hash` `sha256`; \
`mac` `hmac_sha256`; `kdf` `hkdf_sha256`; `aead` `chacha20_poly1305`; `sig` `ed25519`, \
`bip340` or `ecdsa_secp256k1`; `kem` `dhkem_x25519_hkdf_sha256` or `ml_kem_512/768/1024`. \
Name one of them.",
    },
    Code {
        code: DECL_NAME,
        title: "declaration name is taken",
        explanation: "A declaration's name shares one namespace with roles, group generators, \
`fn` helpers and the other declarations, so `S.pk` can never mean a role's variable. Rename \
the declaration or the thing it collides with; reserved words cannot be declaration names.",
    },
    Code {
        code: ONE_HASH,
        title: "a protocol has one hash",
        explanation: "`hash(..)`, `hash_scalar(..)` and `H.hash(..)` all use the protocol's one \
hash function. Declare at most one `hash`, and with a `group` line name the hash its `hash` \
clause names.",
    },
    Code {
        code: PSK_DECL,
        title: "invalid `psk` declaration",
        explanation: "`psk NAME: TYPE shared R1, R2..;` needs a declared key type (such as \
`E.Key`), at least two distinct existing roles, a name no other psk uses, and a name free in \
every sharing role.",
    },
    Code {
        code: PRIM_TYPE,
        title: "unknown or undrawable declared type",
        explanation: "A declared type is `NAME.Type` for a type of that declaration's kind. \
`random` draws only keys, nonces, PRKs, secret keys and KEM coins, never a ciphertext, a tag, a \
public key or a signature.",
    },
    Code {
        code: PRIM_OP,
        title: "unknown operation or wrong arity",
        explanation: "Operations are `NAME.op(args)` from the declaration's kind: `mac`, \
`extract`/`expand`, `enc`/`dec`, `pk`/`sign`/`verify`, `pk`/`encaps`/`key`/`decaps`, `hash`, \
each with its own number of arguments.",
    },
    Code {
        code: PRIM_ARG,
        title: "operation argument of the wrong type",
        explanation: "Each operation's arguments have fixed types: a key of the declaration's \
own `Key` type, its `Nonce`, its `Ct`, and payload items (`Scalar`, `Point`, `Bytes` or a \
declared value). A string literal is accepted only where the operation takes a label.",
    },
    Code {
        code: PRIM_ANNOTATION,
        title: "`dec` or `expand` needs a typed binding",
        explanation: "`E.dec(..)` and `K.expand(..)` produce the type their binding declares, \
so each must be the whole right-hand side of a binding with a type annotation, such as \
`let m: Bytes = E.dec(k, n, \"ad\", c);`, and the type must be one the operation can produce.",
    },
    Code {
        code: BAD_BYTE_LITERAL,
        title: "invalid byte literal",
        explanation: "A byte literal is `b\"...\"` or `0x` followed by hex digits, and has \
at least one byte. Inside `b\"...\"` write printable ASCII or the escapes `\\\\`, \
`\\\"`, `\\n`, `\\t` and `\\xNN`. A hex literal has an even number of digits, two \
per byte: write `0x0a`, not `0xa`.",
    },
    Code {
        code: BYTES_WIDTH,
        title: "byte-string width out of range",
        explanation: "`Bytes<N>` takes a constant width `N` with `1 <= N <= 65536`. `Bytes` \
alone is `Bytes<32>`.",
    },
    Code {
        code: BYTES_MISMATCH,
        title: "byte-string width or type mismatch",
        explanation: "Byte strings of different widths are different types: there is no \
implicit padding or truncation. `==` and `!=` compare equal widths, and `++` joins two \
byte strings into one whose width is the sum (at most 65536). Slice or concatenate to \
reach the width you need.",
    },
    Code {
        code: BAD_SLICE,
        title: "invalid slice",
        explanation: "A slice `b[i..j]` takes a byte string and constant integer bounds \
with `0 <= i < j <= N`, where `N` is the width of `b`. The result is `Bytes<j - i>`. \
Run-time indices are not part of the language.",
    },
    Code {
        code: WIDE_DRAW,
        title: "random draw wider than 64 bytes",
        explanation: "`random(Bytes<N>)` takes the first `N` bytes of one 64-byte random \
draw, so `N` is at most 64. Draw several values and join them with `++` for a wider one.",
    },
    Code {
        code: BAD_STATE,
        title: "invalid state binding",
        explanation: "`state` marks a role-level `secret` or `public` binding whose value \
persists across the role's sessions and that `set` may assign. It is not allowed on a \
`nonce` or `let`, in a step, or on a value another role imports with `knows`, and a step \
binding may not reuse its name.",
    },
    Code {
        code: BAD_SET,
        title: "invalid set",
        explanation: "`set NAME = EXPR;` assigns a `state` binding of the role whose block \
it is in, with a value of the binding's type and a label it allows (a `state public` \
binding takes only public values). A block sets a binding at most once.",
    },
    Code {
        code: COUNTER_OP,
        title: "invalid Counter operation",
        explanation: "A `Counter` is an integer below 2^64. It allows `+ 1`, `==`, `!=`, \
`<`, `<=`, `>`, `>=` and `be_bytes(c)` (its 8 big-endian bytes) and nothing else; the \
orderings take only `Counter`s. An integer literal is a `Counter` where one is expected. \
`+ 1` on 2^64 - 1 aborts the role.",
    },
    Code {
        code: RESERVED_NAME,
        title: "reserved name",
        explanation: "The name is reserved, for a keyword, a builtin or a name the generated code uses. Pick another name.",
    },
    Code {
        code: DUPLICATE_NAME,
        title: "duplicate name",
        explanation: "Two declarations of the same kind, such as two roles, two steps, two `fn`s, two parameters or two bindings in one role, share a name. Rename one of them.",
    },
    Code {
        code: NAME_CLASH,
        title: "name collides with another declaration",
        explanation: "The name is already used by a declaration of another kind, such as a group generator, a role, a step or a `fn`, and would shadow it. Rename it.",
    },
    Code {
        code: UNKNOWN_NAME,
        title: "unknown name",
        explanation: "The name is not declared where it is used: a variable, role, binding, builtin or `fn`. Declare it, import it with `knows`, or fix the spelling. Each unknown name is reported once, at its first use.",
    },
    Code {
        code: CYCLE,
        title: "cyclic or forward reference",
        explanation: "A binding refers to itself, to a binding declared after it, or `fn`s call each other in a cycle. Bindings are evaluated in order, and `fn`s are expanded inline, so reorder or break the cycle.",
    },
    Code {
        code: BAD_KNOWS,
        title: "invalid `knows` import",
        explanation: "`knows Role.var` imports a public binding of another role. A role cannot import from itself, import a binding that is itself imported, or import a binding that is not `public`.",
    },
    Code {
        code: TYPE_MISMATCH,
        title: "type mismatch",
        explanation: "An operator, builtin, `fn` call, annotation or `assert` got a value of the wrong type. The message gives the types it allows and the ones it found.",
    },
    Code {
        code: UNKNOWN_TYPE,
        title: "unknown type",
        explanation: "A type annotation, `fn` signature or `random(...)` argument names a type that does not exist here. The types are `Scalar`, `Point`, `Bytes` and `Bool`; `random` takes `Scalar` or `Bytes`.",
    },
    Code {
        code: ARITY,
        title: "wrong number of arguments",
        explanation: "A builtin or `fn` was called with the wrong number of arguments. The message gives the number it takes.",
    },
    Code {
        code: HASH_ARGS,
        title: "bad `hash` arguments",
        explanation: "`hash` and `hash_scalar` take a non-empty string-literal tag, then one or more `Scalar`, `Point` or `Bytes` payload arguments.",
    },
    Code {
        code: INV_ZERO,
        title: "`inv(0)`",
        explanation: "The inverse of zero does not exist in the scalar field. Pass a value that cannot be zero.",
    },
    Code {
        code: SECRET_SENT,
        title: "secret sent in the clear",
        explanation: "A secret or nonce, or a value built from one, would leave its role without `reveal`, or a `public` binding is computed from secret data. Send only public data, mask the secret, or mark a deliberate disclosure with `reveal`.",
    },
    Code {
        code: NONCE_REUSE,
        title: "nonce reused",
        explanation: "A nonce is used to mask more than one value, or is masked and hash-blinded, or is used after it was revealed. Reusing a nonce lets an attacker solve for the secret, so draw a fresh nonce for each use, inside the step that uses it.",
    },
    Code {
        code: UNSAFE_REVEAL,
        title: "unsafe reveal",
        explanation: "A `reveal` would expose nonce material that still protects something else: an unused or linearly consumed nonce, or a commitment that also blinds another nonce. Reveal only after every use the nonce protects is complete.",
    },
    Code {
        code: RANDOM_PLACEMENT,
        title: "misplaced `random`",
        explanation: "`random(...)` must be the whole right-hand side of a binding, and a `nonce` must be initialised directly from `random(Scalar)` or `random(Bytes)`. It cannot appear inside an expression, an `assert` or a `verify` block.",
    },
    Code {
        code: UNCLASSIFIED_NONCE,
        title: "value the nonce analysis cannot classify",
        explanation: "The analysis cannot tell whether this value carries nonce material, so it refuses rather than guess. Bind the nonce and the values built from it to separate names.",
    },
    Code {
        code: LOW_ENTROPY_DLOG,
        title: "public key of a non-random secret",
        explanation: "(warning) A secret multiplied by a generator is published, but the secret did not come from `random(Scalar)`. Only a high-entropy secret is safe to expose this way.",
    },
    Code {
        code: UNBLINDED_HASH,
        title: "hash of a secret sent without a nonce",
        explanation: "(warning) A deterministic hash of a secret is sent, so an attacker can test guesses of the secret offline. Include a fresh nonce in the hash.",
    },
    Code {
        code: WEAK_COMMITMENT,
        title: "reveal weakens a commitment",
        explanation: "(warning) The revealed nonce blinds a commitment to secrets that are never revealed, so revealing it lets an attacker test guesses of those secrets.",
    },
    Code {
        code: REDUNDANT_REVEAL,
        title: "redundant `reveal`",
        explanation: "(warning) The value is already public, or already masked, so `reveal` changes nothing. Drop it.",
    },
    Code {
        code: BAD_SEND,
        title: "invalid send",
        explanation: "The send is not allowed: a role sending to itself, sending a group generator, re-sending a value with a different reveal mode, or overwriting a binding the receiver already has.",
    },
    Code {
        code: GROUP_ALIAS,
        title: "legacy `group` shorthand",
        explanation: "(note) `group G = Ristretto255;` is shorthand for `group G = Ristretto255 encoding ristretto255 hash sha256;`. Write the long form to make the encoding and hash explicit.",
    },
    Code {
        code: GROUP_CONFLICT,
        title: "conflicting group profiles",
        explanation: "The protocol's `group` declarations name different profiles. Every group in one protocol uses one profile.",
    },
    Code {
        code: GROUP_UNSUPPORTED,
        title: "group profile not supported here",
        explanation: "The group profile is valid, but this layer (the runtime, the attack engine or the VM) does not support it yet. Use a supported profile for this command.",
    },
    Code {
        code: GROUP_DECL,
        title: "invalid `group` declaration",
        explanation: "The `group` declaration names an unknown group, encoding or hash, an encoding of another group, or leaves out the encoding and hash a non-default group needs.",
    },
    Code {
        code: SESSION_COUNTS,
        title: "per-role session counts differ",
        explanation: "(warning) The `threat` block gives roles different session counts. `scan` runs every role for the largest count, then settles verdicts against the declared counts.",
    },
    Code {
        code: GOAL_UNCHECKABLE,
        title: "goal cannot be checked",
        explanation: "The goal refers to something the protocol lacks, such as a `verify` block for the role whose acceptance it is about. Add it, or change the goal.",
    },
    Code {
        code: SECRECY_OF_PUBLIC,
        title: "secrecy goal on a public value",
        explanation: "(warning) A secrecy goal names a binding declared `public`, which the attacker sees by definition.",
    },
    Code {
        code: SIMULATION,
        title: "attack simulation failed",
        explanation: "The attack engine could not run the protocol honestly, for example because a value is unavailable or a check fails with no attacker. Fix the protocol so `milkybar run` succeeds.",
    },
    Code {
        code: RUNTIME,
        title: "runtime error",
        explanation: "Evaluating the protocol failed, for example a type error that `check` would report, a failed draw or the inverse of zero. Run `milkybar check` first.",
    },
    Code {
        code: UNAVAILABLE,
        title: "value unavailable at runtime",
        explanation: "A role used a value it does not hold at that point, usually because the message carrying it was dropped or comes later.",
    },
    Code {
        code: UNENCODABLE,
        title: "value not encodable",
        explanation: "The group profile's encoding cannot carry this value on the wire or into a hash, such as the identity point in an encoding that excludes it.",
    },
    Code {
        code: NOT_COMPILABLE,
        title: "protocol cannot be compiled for the VM",
        explanation: "The protocol cannot be compiled to implementation-language code, such as a role that acts but holds no state, or a construct the code generator does not support. The message names the construct.",
    },
    Code {
        code: GENERATED_NAME_CLASH,
        title: "generated name collides",
        explanation: "A role or step name produces a generated name that another role or a library also defines. Rename the role or the step.",
    },
    Code {
        code: VM_STOPPED,
        title: "session stopped on the VM",
        explanation: "A role's program trapped or ran out of gas on the VM. The span is the protocol line the trap maps to through the manifest's `source_map`; the message says what happened.",
    },
    Code {
        code: ENTRY_REJECTED,
        title: "assertion failed",
        explanation: "An `assert` was false while a role entry, a `test` or a `property` ran. The site is that `assert`, which may be in a called function. With `--contracts`, the site can also be a false `requires` or `ensures` clause; the related site is then the call or the return that broke it. A rejected entry discards its writes and sends, and its role stops.",
    },
    Code {
        code: ROLE_BLOCKED,
        title: "role blocked",
        explanation: "A role needs a message that was never delivered, usually because its sender stopped first, so its later entries and `verify` blocks did not run.",
    },
    Code {
        code: INVALID_ARTIFACT,
        title: "artifact or build rejected",
        explanation: "The VM verifier rejected an artifact under the selected profile, or a build directory failed validation: a missing or changed file, manifests that disagree, or an unsupported format version. Nothing was executed.",
    },
    Code {
        code: NOT_PUBLISHED,
        title: "build not published",
        explanation: "The build could not be written, or publishing it would overwrite an input or an unrelated build. The previously selected build is unchanged.",
    },
    Code {
        code: PROPERTY_INCOMPLETE,
        title: "property not checked for every input",
        explanation: "No case that ran failed, but the case limit ended the run before the last input. An input that the `where` filter excludes counts towards the limit. Raise it with `--max-cases`, or give the property narrower input types. An enumeration is never replaced by sampling. With `--samples`, the `where` filter excluded every sample instead, which does not show that no input is admissible.",
    },
    Code {
        code: PROPERTY_EMPTY,
        title: "property without an admissible input",
        explanation: "The `where` filter of a property was false for every input, so the body never ran. That is no evidence for the property. Widen the filter or the input types.",
    },
    Code {
        code: EVENT_UNMATCHED,
        title: "event without a handler",
        explanation: "The receiver of a supplied event declares no handler for it. A delivery needs a handler with the same sender and the same type, by name, and a timeout needs `on timeout`. The run stops there, and what earlier events committed stays. No `verify` block runs.",
    },
    Code {
        code: RUN_INCOMPLETE,
        title: "event limit reached",
        explanation: "Events were left when the run had dispatched as many as `--event-limit` allows. What the dispatched events committed stays, but no `verify` block runs and no role accepts. Under `--policy fifo-v1` a sent message that waits for its delivery is such an event too. Raise the limit or supply fewer events.",
    },
];

pub fn lookup(code: &str) -> Option<&'static Code> {
    REGISTRY.iter().find(|c| c.code.eq_ignore_ascii_case(code))
}

pub fn retired(code: &str) -> Option<&'static Retired> {
    RETIRED.iter().find(|r| r.code.eq_ignore_ascii_case(code))
}

pub fn reservation(code: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    let code = code.to_ascii_uppercase();
    RESERVED.iter().find(|(first, last, _)| {
        code.len() == first.len() && code.as_str() >= *first && code.as_str() <= *last
    })
}

pub fn is_well_formed(code: &str) -> bool {
    let mut chars = code.chars();
    chars
        .next()
        .is_some_and(|p| PREFIXES.iter().any(|(q, _)| *q == p))
        && code.len() == 5
        && chars.all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_sorted_unique_and_well_formed() {
        assert!(REGISTRY.windows(2).all(|w| w[0].code < w[1].code));
        for c in REGISTRY {
            assert!(is_well_formed(c.code), "{}", c.code);
            assert!(!c.title.is_empty() && !c.explanation.is_empty());
        }
    }

    #[test]
    fn a_retired_code_stays_registered_and_names_a_live_replacement() {
        assert!(RETIRED.windows(2).all(|w| w[0].code < w[1].code));
        for r in RETIRED {
            assert!(lookup(r.code).is_some(), "{}", r.code);
            assert!(reservation(r.code).is_none(), "{}", r.code);
            assert!(r.replacement.is_some() || r.note.is_some(), "{}", r.code);
            let noted = r.note.into_iter().flat_map(|note| note.split('`'));
            let noted = noted.filter(|part| is_well_formed(part));
            for code in noted.chain(r.replacement) {
                assert!(lookup(code).is_some() && retired(code).is_none(), "{code}");
            }
        }
    }

    #[test]
    fn lookup_and_reservations() {
        assert_eq!(lookup("m0002").map(|c| c.code), Some(UNTERMINATED_STRING));
        assert!(lookup("M9999").is_none());
        assert!(reservation("L0401").is_some() && lookup("L0401").is_some());
        assert!(reservation("M0250").is_some());
        assert!(reservation("l0459").is_some());
        assert!(reservation("L0460").is_none());
        assert!(!is_well_formed("X0001") && !is_well_formed("M001") && !is_well_formed("M00a1"));
    }
}
