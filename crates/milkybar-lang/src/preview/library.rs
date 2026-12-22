use crate::ast::{GenericParam, Generics, ParamKind, StructDef, Type};
use crate::span::Span;
use crate::types::{Bits, Variant};

/// A generic enum that every module can name without an import.
#[derive(Clone, Copy)]
pub(super) struct Item {
    pub name: &'static str,
    params: &'static [&'static str],
    variants: &'static [(&'static str, Option<&'static str>)],
}

pub(super) const OPTION: usize = 0;

pub(super) const ITEMS: [Item; 2] = [
    Item {
        name: crate::OPTION,
        params: &["T"],
        variants: &[("None", None), ("Some", Some("T"))],
    },
    Item {
        name: "Result",
        params: &["T", "E"],
        variants: &[("Ok", Some("T")), ("Err", Some("E"))],
    },
];

impl Item {
    pub fn variant_names(self) -> Vec<String> {
        self.variants
            .iter()
            .map(|(name, _)| name.to_string())
            .collect()
    }

    pub fn kinds(self) -> impl Iterator<Item = ParamKind> {
        self.params.iter().map(|_| ParamKind::Type)
    }

    /// The declaration under `name`, at an empty span because no source has it.
    pub fn declaration(self, name: String) -> StructDef {
        let span = Span::new(0, 0);
        let mut fields = vec![(crate::VARIANT.to_string(), Type::U(Bits::B32), span)];
        let mut variants = Vec::with_capacity(self.variants.len());
        for (variant, payload) in self.variants {
            let first = fields.len();
            let payload = payload.map(|param| Type::Named(param.to_string()));
            fields.extend(payload.map(|ty| (format!("{variant}.0"), ty, span)));
            variants.push(Variant {
                name: variant.to_string(),
                fields: first..fields.len(),
            });
        }
        let param = |name: &&str| GenericParam {
            name: name.to_string(),
            kind: ParamKind::Type,
            bounds: Vec::new(),
            span,
        };
        StructDef {
            public: true,
            opaque: false,
            distinct: false,
            variants,
            name,
            generics: Generics {
                params: self.params.iter().map(param).collect(),
                predicates: Vec::new(),
            },
            fields,
            span,
        }
    }
}
