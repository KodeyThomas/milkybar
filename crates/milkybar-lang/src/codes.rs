pub const UNTERMINATED: &str = "L0001";
pub const UNEXPECTED_CHAR: &str = "L0002";
pub const BAD_INT_LITERAL: &str = "L0003";
pub const BAD_ESCAPE: &str = "L0004";
pub const SYNTAX: &str = "L0101";
pub const TOO_DEEP: &str = "L0102";
pub const DUPLICATE: &str = "L0201";
pub const BUILTIN_REDEFINED: &str = "L0202";
pub const UNKNOWN_NAME: &str = "L0203";
pub const TYPE_MISMATCH: &str = "L0204";
pub const OUT_OF_RANGE: &str = "L0205";
pub const NOT_CONSTANT: &str = "L0206";
pub const ARITY: &str = "L0207";
pub const MISSING_FIELDS: &str = "L0208";
pub const MISSING_RETURN: &str = "L0209";
pub const RECURSION: &str = "L0210";
pub const IMMUTABLE: &str = "L0211";
pub const NO_EFFECT: &str = "L0212";
pub const CANNOT_INFER: &str = "L0213";
pub const LIMIT: &str = "L0214";
pub const UNSATISFIED: &str = "L0215";
pub const NON_EXHAUSTIVE: &str = "L0216";
pub const MISSING_IMPL: &str = "L0217";
pub const IMPL_OVERLAP: &str = "L0218";
pub const IMPL_OWNER: &str = "L0219";
pub const IMPL_TYPE: &str = "L0220";
pub const IMPL_ITEMS: &str = "L0221";
pub const AMBIGUOUS_ITEM: &str = "L0222";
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
pub const FIELD_MISMATCH: &str = "L0423";
pub const FIELD_OPERATOR: &str = "L0424";
pub const FIELD_LITERAL: &str = "L0425";
pub const FIELD_DECL: &str = "L0426";
pub const SECRET_FIELD_ZERO: &str = "L0427";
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
pub const UNSUPPORTED: &str = "L0460";
pub const UNREADABLE_FILE: &str = "L0463";
pub const EFFECT: &str = "L0464";

pub const GOAL_SYNTAX: &str = "M0101";
pub const DUPLICATE_THREAT: &str = "M0104";
pub const BAD_THREAT: &str = "M0105";
pub const UNKNOWN_GOAL: &str = "M0106";
pub const NO_GROUP_VALUE: &str = "M0201";
pub const UNKNOWN_SCHEME: &str = "M0202";
pub const ONE_HASH: &str = "M0204";
pub const PRIMITIVE_TYPE: &str = "M0206";
pub const PRIMITIVE_CALL: &str = "M0208";
pub const PRIMITIVE_OPERAND: &str = "M0209";
pub const PRIMITIVE_PLACEMENT: &str = "M0210";
pub const BAD_STATE: &str = "M0225";
pub const BAD_SET: &str = "M0226";
pub const COUNTER_OP: &str = "M0227";
pub const UNKNOWN_HOLDER: &str = "M0304";
pub const GOAL_TYPES: &str = "M0401";
pub const PSK_DECL: &str = "M0205";
pub const HASH_ARGS: &str = "M0404";
pub const INV_ZERO: &str = "M0405";
pub const RANDOM_PLACEMENT: &str = "M0504";
pub const GROUP_CONFLICT: &str = "M0702";
pub const GROUP_DECL: &str = "M0704";
pub const SESSION_COUNTS: &str = "M0801";
pub const GOAL_UNCHECKABLE: &str = "M0802";
pub const SECRECY_OF_PUBLIC: &str = "M0803";
pub const NOT_COMPILABLE: &str = "M1001";

pub const CONST_OVERFLOW: &str = "L0420";
pub const CONST_CAST_OVERFLOW: &str = "L0421";
pub const SECRET_CHECKED: &str = "L0422";
pub const NEEDLESS_WRAP: &str = "L0428";

pub fn is_secrecy(code: &str) -> bool {
    (SECRET_BRANCH..=DECLASSIFY_PUBLIC).contains(&code)
        || matches!(code, SECRET_CHECKED | SECRET_FIELD_ZERO)
        || ("M0501"..="M0509").contains(&code)
}

pub const ALL: &[&str] = &[
    UNTERMINATED,
    UNEXPECTED_CHAR,
    BAD_INT_LITERAL,
    BAD_ESCAPE,
    SYNTAX,
    TOO_DEEP,
    DUPLICATE,
    BUILTIN_REDEFINED,
    UNKNOWN_NAME,
    TYPE_MISMATCH,
    OUT_OF_RANGE,
    NOT_CONSTANT,
    ARITY,
    MISSING_FIELDS,
    MISSING_RETURN,
    RECURSION,
    IMMUTABLE,
    NO_EFFECT,
    CANNOT_INFER,
    LIMIT,
    UNSATISFIED,
    NON_EXHAUSTIVE,
    MISSING_IMPL,
    IMPL_OVERLAP,
    IMPL_OWNER,
    IMPL_TYPE,
    IMPL_ITEMS,
    AMBIGUOUS_ITEM,
    SECRET_BRANCH,
    SECRET_IN_CALLEE,
    SECRET_INDEX,
    SECRET_DIVISION,
    SECRET_SHIFT_OR_ORDER,
    SECRET_BYTES_EQ,
    SECRET_PRECOMPILE,
    SECRET_ASSERT,
    SECRET_TO_PUBLIC,
    DECLASSIFY_REASON,
    QUALIFIER,
    DECLASSIFY_PUBLIC,
    FIELD_MISMATCH,
    FIELD_OPERATOR,
    FIELD_LITERAL,
    FIELD_DECL,
    SECRET_FIELD_ZERO,
    IMPORT_NOT_FOUND,
    IMPORT_CYCLE,
    IMPORT_PATH,
    IMPORT_ALIAS,
    UNRESOLVED_PATH,
    PRIVATE_ITEM,
    PRIVATE_IN_PUBLIC,
    PUB_MISPLACED,
    LEGACY_AMBIGUOUS,
    IMPORTED_ENTRY,
    UNUSED_IMPORT,
    UNUSED_ITEM,
    DUPLICATE_MODULE,
    UNSUPPORTED,
    UNREADABLE_FILE,
    EFFECT,
    CONST_OVERFLOW,
    CONST_CAST_OVERFLOW,
    SECRET_CHECKED,
    NEEDLESS_WRAP,
    GOAL_SYNTAX,
    DUPLICATE_THREAT,
    BAD_THREAT,
    UNKNOWN_GOAL,
    NO_GROUP_VALUE,
    BAD_STATE,
    BAD_SET,
    COUNTER_OP,
    UNKNOWN_SCHEME,
    ONE_HASH,
    PSK_DECL,
    UNKNOWN_HOLDER,
    GOAL_TYPES,
    PRIMITIVE_TYPE,
    PRIMITIVE_CALL,
    PRIMITIVE_OPERAND,
    PRIMITIVE_PLACEMENT,
    HASH_ARGS,
    INV_ZERO,
    RANDOM_PLACEMENT,
    NOT_COMPILABLE,
    GROUP_CONFLICT,
    GROUP_DECL,
    SESSION_COUNTS,
    GOAL_UNCHECKABLE,
    SECRECY_OF_PUBLIC,
];
