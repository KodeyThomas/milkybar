//! Pinned built-in model catalog for v1 (`legacy-v1`, `vetted-builtin`).

use crate::digest::{hex_of_digest, sha256_bytes};
use crate::json::{Value, to_canonical_bytes};
use crate::schema::{GroupParameters, HashParameters, ModelDeclaration, ModelParameters};

pub const LEGACY_V1_ID: &str = "legacy-v1";
pub const LEGACY_V1_ASSURANCE: &str = "vetted-builtin";
pub const MODEL_FORMAT: &str = "mb-model-decl-v1";

const RISTRETTO255_ORDER: &str =
    "7237005577332262213973186563042994240857116359379907606001950938285454250989";
const RISTRETTO255_BASEPOINT_COMPRESSED: &str =
    "0xe2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76";

pub fn legacy_v1_parameters() -> ModelParameters {
    ModelParameters {
        group: GroupParameters {
            cofactor: "1".to_string(),
            generator: RISTRETTO255_BASEPOINT_COMPRESSED.to_string(),
            name: "Ristretto255".to_string(),
            order: RISTRETTO255_ORDER.to_string(),
        },
        hash: HashParameters {
            construction: "milkybar-v1".to_string(),
            name: "SHA-256".to_string(),
            output_bytes: "32".to_string(),
        },
    }
}

pub fn legacy_v1_declaration() -> ModelDeclaration {
    let params = legacy_v1_parameters();
    ModelDeclaration {
        assurance: LEGACY_V1_ASSURANCE.to_string(),
        format: MODEL_FORMAT.to_string(),
        group: params.group,
        hash: params.hash,
        id: LEGACY_V1_ID.to_string(),
    }
}

pub fn legacy_v1_value() -> Value {
    let declaration = legacy_v1_declaration();
    Value::object([
        ("assurance", Value::string(declaration.assurance)),
        ("format", Value::string(declaration.format)),
        (
            "group",
            Value::object([
                ("cofactor", Value::string(declaration.group.cofactor)),
                ("generator", Value::string(declaration.group.generator)),
                ("name", Value::string(declaration.group.name)),
                ("order", Value::string(declaration.group.order)),
            ]),
        ),
        (
            "hash",
            Value::object([
                ("construction", Value::string(declaration.hash.construction)),
                ("name", Value::string(declaration.hash.name)),
                ("output_bytes", Value::string(declaration.hash.output_bytes)),
            ]),
        ),
        ("id", Value::string(declaration.id)),
    ])
}

pub fn legacy_v1_canonical_bytes() -> Vec<u8> {
    to_canonical_bytes(&legacy_v1_value())
}

pub fn legacy_v1_sha256() -> String {
    hex_of_digest(&sha256_bytes(&legacy_v1_canonical_bytes()))
}
