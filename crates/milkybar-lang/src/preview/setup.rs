use super::{Members, RoleRef, group};
use crate::constant::Size;
use crate::span::Span;
use crate::types::{StructDef, Type};
use crate::{ast, ir};

const MAX_DRAW_BYTES: u64 = 64;

/// How many bytes a draw of a field value reads beyond the length of its encoding.
pub const FIELD_DRAW_EXCESS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingKind {
    Let,
    Secret,
    Nonce,
    Public,
}

#[derive(Debug, Clone)]
pub enum Declaration<S = ir::Stmt, T = Type> {
    Value {
        kind: BindingKind,
        /// Whether it is a `state` field, whose value the next session starts with.
        persistent: bool,
        name_span: Span,
        /// Where the type is written, if it is. The statement holds the type itself.
        annotation: Option<Span>,
        stmt: S,
    },
    Draw {
        kind: BindingKind,
        persistent: bool,
        name: String,
        name_span: Span,
        annotation: Option<(T, Span)>,
        ty: T,
        ty_span: Span,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub enum SetupItem<S = ir::Stmt, T = Type, I = u64> {
    Declare(Declaration<S, T>),
    Import {
        owner: RoleRef,
        name: String,
        span: Span,
        extent: Span,
    },
    /// An import of a role with handlers, which holds what `value` is at one endpoint, or an array
    /// of what it is at each member of a family.
    Copy {
        owner: RoleRef,
        members: Members<I>,
        value: (String, Span),
        name: String,
        name_span: Span,
        ty: T,
        ty_span: Span,
        extent: Span,
    },
}

impl<I> SetupItem<ast::Stmt, ast::Type, I> {
    /// The name it binds.
    pub(crate) fn name(&self) -> Option<&String> {
        match self {
            Self::Declare(declaration) => declaration.name(),
            Self::Import { name, .. } | Self::Copy { name, .. } => Some(name),
        }
    }

    /// The name it binds, and where that is written.
    pub(super) fn named(&self) -> Option<(&str, Span)> {
        let at = match self {
            Self::Declare(declaration) => declaration.name_span(),
            Self::Import { span, .. } => *span,
            Self::Copy { name_span, .. } => *name_span,
        };
        Some((self.name()?, at))
    }

    pub(super) fn extent(&self) -> Span {
        match self {
            Self::Declare(Declaration::Value { stmt, .. }) => stmt.span(),
            Self::Declare(Declaration::Draw { span, .. }) => *span,
            Self::Import { extent, .. } | Self::Copy { extent, .. } => *extent,
        }
    }
}

impl<T> Declaration<ast::Stmt, T> {
    pub(super) fn name(&self) -> Option<&String> {
        match self {
            Self::Value {
                stmt: ast::Stmt::Let { name, .. },
                ..
            }
            | Self::Draw { name, .. } => Some(name),
            Self::Value { .. } => None,
        }
    }
}

impl<S, T> Declaration<S, T> {
    pub(crate) fn name_span(&self) -> Span {
        match self {
            Self::Value { name_span, .. } | Self::Draw { name_span, .. } => *name_span,
        }
    }

    pub fn is_persistent(&self) -> bool {
        match self {
            Self::Value { persistent, .. } | Self::Draw { persistent, .. } => *persistent,
        }
    }
}

/// How many bytes `random(ty)` takes from the random stream, or none if `ty` cannot be drawn.
pub fn draw_len<N: Size>(
    ty: &Type<N>,
    structs: &[StructDef<N>],
    fields: &[ir::FieldDef],
) -> Option<usize> {
    match ty.underlying(structs) {
        Type::Bool => Some(1),
        Type::U(bits) | Type::I(bits) => Some(bits.width() as usize / 8),
        Type::Wide(int) => {
            let len = int.bits.known()? / 8;
            (len <= MAX_DRAW_BYTES).then_some(len as usize)
        }
        Type::Field(id) => {
            let field = &fields[*id];
            if let Some((curve, "Scalar")) = group::split_item(&field.name) {
                return Some(curve.scalar_draw_len());
            }
            let len = usize::try_from(field.byte_len()).ok()?;
            len.checked_add(FIELD_DRAW_EXCESS)
        }
        Type::Array(elem, len) if **elem == Type::U(crate::Bits::B8) => drawn_bytes(len),
        ty => drawn_bytes(ty.fixed_bytes(structs)?),
    }
}

fn drawn_bytes<N: Size>(len: &N) -> Option<usize> {
    let len = len.known()?;
    (1..=MAX_DRAW_BYTES).contains(&len).then_some(len as usize)
}
