use crate::ast::{
    BinOp, Block, ConstKind, Contract, Expr, FuncDef, GenericParam, Generics, Length, Param,
    ParamKind, Place, Stmt, StructDef, Type, TypeArg,
};
use crate::int::IntType;
use crate::span::Span;
use crate::types::{Bits, Variant};
use crate::u256::U256;

const HERE: Span = Span { start: 0, end: 0 };

pub(super) const LINEAR: &str = "std/linear.mb";

pub(super) const UNUSED: &str = "unused";

/// A type that every module can name without an import.
#[derive(Clone, Copy)]
pub(super) struct Item {
    pub name: &'static str,
    params: &'static [(&'static str, ParamKind)],
    body: Body,
}

#[derive(Clone, Copy)]
enum Body {
    Enum(&'static [(&'static str, Option<&'static str>)]),
    Vector,
}

const T: (&str, ParamKind) = ("T", ParamKind::Type);
const E: (&str, ParamKind) = ("E", ParamKind::Type);
const N: (&str, ParamKind) = ("N", ParamKind::Const(ConstKind::Usize));

pub(super) const OPTION: usize = 0;
const RESULT: usize = 1;
const CAPACITY_ERROR: usize = 2;
const VEC: usize = 3;

pub(super) const ITEMS: [Item; 4] = [
    Item {
        name: crate::OPTION,
        params: &[T],
        body: Body::Enum(&[("None", None), ("Some", Some("T"))]),
    },
    Item {
        name: "Result",
        params: &[T, E],
        body: Body::Enum(&[("Ok", Some("T")), ("Err", Some("E"))]),
    },
    Item {
        name: "CapacityError",
        params: &[],
        body: Body::Enum(&[("Full", None)]),
    },
    Item {
        name: "Vec",
        params: &[T, N],
        body: Body::Vector,
    },
];

fn named(name: &str) -> Type {
    Type::Named(name.into())
}

fn generics(params: &[(&str, ParamKind)]) -> Generics {
    let param = |&(name, kind): &(&str, ParamKind)| GenericParam {
        name: name.to_string(),
        kind,
        bounds: Vec::new(),
        span: HERE,
    };
    Generics {
        params: params.iter().map(param).collect(),
        predicates: Vec::new(),
    }
}

impl Item {
    pub fn variant_names(self) -> Vec<(String, Span)> {
        let named = |(name, _): &(&str, _)| (name.to_string(), HERE);
        match self.body {
            Body::Enum(variants) => variants.iter().map(named).collect(),
            Body::Vector => Vec::new(),
        }
    }

    pub fn kinds(self) -> impl Iterator<Item = ParamKind> {
        self.params.iter().map(|(_, kind)| *kind)
    }

    pub fn is_vector(self) -> bool {
        matches!(self.body, Body::Vector)
    }

    /// The declaration under `name`.
    pub fn declaration(self, name: String) -> StructDef {
        let (fields, variants) = match self.body {
            Body::Enum(variants) => alternatives(variants),
            Body::Vector => {
                let capacity = Length::Expr(Box::new(local("N")));
                let items = Type::Array(Box::new(named("T")), capacity);
                let length = Type::U(Bits::B32);
                let fields = [(crate::LENGTH, length), (crate::ITEMS, items)];
                let fields = fields.map(|(name, ty)| (name.to_string(), ty, HERE));
                (fields.into(), Vec::new())
            }
        };
        StructDef {
            public: true,
            opaque: false,
            distinct: false,
            variants,
            name,
            generics: generics(self.params),
            fields,
            span: HERE,
        }
    }
}

fn alternatives(declared: &[(&str, Option<&str>)]) -> (Vec<(String, Type, Span)>, Vec<Variant>) {
    let mut fields = vec![(crate::VARIANT.to_string(), Type::U(Bits::B32), HERE)];
    let mut variants = Vec::with_capacity(declared.len());
    for (variant, payload) in declared {
        let first = fields.len();
        fields.extend(payload.map(|param| (format!("{variant}.0"), named(param), HERE)));
        variants.push(Variant {
            name: variant.to_string(),
            fields: first..fields.len(),
        });
    }
    (fields, variants)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Function {
    Push,
    Get,
}

impl Function {
    pub const ALL: [Self; 2] = [Self::Push, Self::Get];

    pub fn name(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Get => "get",
        }
    }

    pub fn kinds(self) -> impl Iterator<Item = ParamKind> {
        [T, N].into_iter().map(|(_, kind)| kind)
    }

    pub fn uses(self) -> &'static [usize] {
        match self {
            Self::Push => &[RESULT, CAPACITY_ERROR, VEC],
            Self::Get => &[OPTION, VEC],
        }
    }

    pub fn declaration<'a>(self, name: String, item: impl Fn(usize) -> &'a str) -> FuncDef {
        let vector = Type::Instance(
            item(VEC).into(),
            [TypeArg::Type(named("T"), HERE), TypeArg::Const(local("N"))].into(),
        );
        let instance = |of: usize, args: Vec<Type>| {
            let args = args.into_iter().map(|ty| TypeArg::Type(ty, HERE));
            Type::Instance(item(of).into(), args.collect())
        };
        let (second, ret, stmts) = match self {
            Self::Push => {
                let error = named(item(CAPACITY_ERROR));
                let ret = instance(RESULT, vec![vector.clone(), error]);
                let full = variant(item(CAPACITY_ERROR), "Full", None);
                let full = variant(item(RESULT), "Err", Some(full));
                let next = |field: &str| Place::Field {
                    base: Box::new(Place::Local {
                        name: "next".to_string(),
                        span: HERE,
                    }),
                    field: field.to_string(),
                    span: HERE,
                };
                let element = Place::Index {
                    base: Box::new(next(crate::ITEMS)),
                    index: field("xs", crate::LENGTH),
                    span: HERE,
                };
                let one = Expr::Int {
                    value: U256::ONE.into(),
                    ty: Some(IntType::unsigned(Bits::B32)),
                    span: HERE,
                };
                let longer = binary(BinOp::Add, field("xs", crate::LENGTH), one);
                let stmts = vec![
                    when(binary(BinOp::Eq, length("xs"), local("N")), full),
                    Stmt::Let {
                        name: "next".to_string(),
                        mutable: true,
                        ty: None,
                        value: local("xs"),
                        span: HERE,
                    },
                    assign(element, local("value")),
                    assign(next(crate::LENGTH), longer),
                    returned(variant(item(RESULT), "Ok", Some(local("next")))),
                ];
                (("value", named("T")), ret, stmts)
            }
            Self::Get => {
                let found = Expr::Index {
                    base: Box::new(field("xs", crate::ITEMS)),
                    index: Box::new(local("i")),
                    span: HERE,
                };
                let found = variant(item(OPTION), "Some", Some(found));
                let stmts = vec![
                    when(binary(BinOp::Lt, local("i"), length("xs")), found),
                    returned(variant(item(OPTION), "None", None)),
                ];
                let ret = instance(OPTION, vec![named("T")]);
                (("i", Type::U(Bits::B64)), ret, stmts)
            }
        };
        let params = [("xs", vector), second].map(|(name, ty)| Param {
            name: name.to_string(),
            ty,
            span: HERE,
        });
        FuncDef {
            public: true,
            name,
            owner: None,
            generics: generics(&[T, N]),
            params: params.into(),
            ret,
            contract: Contract::default(),
            body: Block { stmts, span: HERE },
            span: HERE,
        }
    }
}

fn local(name: &str) -> Expr {
    Expr::Local {
        name: name.to_string(),
        span: HERE,
    }
}

fn field(base: &str, field: &str) -> Expr {
    Expr::Field {
        base: Box::new(local(base)),
        field: field.to_string(),
        span: HERE,
    }
}

fn length(xs: &str) -> Expr {
    Expr::Cast {
        value: Box::new(field(xs, crate::LENGTH)),
        ty: Type::U(Bits::B64),
        span: HERE,
    }
}

fn binary(op: BinOp, lhs: Expr, rhs: Expr) -> Expr {
    Expr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        span: HERE,
    }
}

fn variant(ty: &str, variant: &str, payload: Option<Expr>) -> Expr {
    Expr::Variant {
        ty: ty.to_string(),
        variant: variant.to_string(),
        args: payload.map(|payload| vec![payload]),
        span: HERE,
    }
}

fn assign(place: Place, value: Expr) -> Stmt {
    Stmt::Assign {
        set: false,
        place,
        value,
        span: HERE,
    }
}

fn returned(value: Expr) -> Stmt {
    Stmt::Return {
        value: Some(value),
        span: HERE,
    }
}

fn when(cond: Expr, value: Expr) -> Stmt {
    Stmt::If {
        cond,
        then: Block {
            stmts: vec![returned(value)],
            span: HERE,
        },
        els: None,
        span: HERE,
    }
}
