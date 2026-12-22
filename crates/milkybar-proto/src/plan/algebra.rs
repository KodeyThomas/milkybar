use std::collections::HashMap;

use milkybar_lang::ir::{self, Expr, Type};
use milkybar_lang::preview::{Checked, group};

const SCALE_LEFT: &str = "std/algebra.mb::scale_left";

/// What a function of a group type computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Generator,
    Add,
    Neg,
    Equal,
    /// The product of a scalar and a point.
    Scale,
    /// The product of a point and a scalar.
    ScaleLeft,
}

/// The functions of the types that implement `Group`.
#[derive(Debug, Default)]
pub(super) struct Algebra {
    operations: HashMap<String, (Operation, Type)>,
    groups: Vec<Type>,
}

impl Operation {
    /// The operation of a function that a catalog module declares.
    pub fn of_catalog(name: &str) -> Option<Self> {
        Some(match group::member(name)? {
            "add" => Self::Add,
            "neg" => Self::Neg,
            "equal" => Self::Equal,
            "scale" => Self::Scale,
            _ => return None,
        })
    }

    fn of_interface(interface: &str, item: &str) -> Option<Self> {
        Some(match (interface, item) {
            ("Group", "generator") => Self::Generator,
            ("Additive", "add") => Self::Add,
            ("AdditiveGroup", "neg") => Self::Neg,
            ("Equal", "equal") => Self::Equal,
            ("Module", "scale") => Self::Scale,
            _ => return None,
        })
    }

    fn group(self, function: &ir::FuncDef) -> Option<&Type> {
        let at = match self {
            Self::Generator => return Some(&function.ret),
            Self::Scale => 1,
            Self::Add | Self::Neg | Self::Equal | Self::ScaleLeft => 0,
        };
        function.params.get(at).map(|(_, ty)| ty)
    }
}

impl Algebra {
    pub fn new(checked: &Checked) -> Self {
        let interfaces = checked.interfaces();
        let mut operations = HashMap::new();
        for function in &checked.program.funcs {
            let name = function.declared_name();
            let operation = if name == SCALE_LEFT {
                Some(Operation::ScaleLeft)
            } else {
                (interfaces.get(name)).and_then(|(of, item)| Operation::of_interface(of, item))
            };
            if let Some(operation) = operation
                && let Some(ty) = operation.group(function)
            {
                operations.insert(function.name.clone(), (operation, ty.clone()));
            }
        }
        let generators = operations.values();
        let groups: Vec<_> = (generators.filter(|(op, _)| *op == Operation::Generator))
            .map(|(_, ty)| ty.clone())
            .collect();
        operations.retain(|_, (_, ty)| groups.contains(ty));
        Self { operations, groups }
    }

    pub fn has_groups(&self) -> bool {
        !self.groups.is_empty()
    }

    pub fn is_group(&self, ty: &Type) -> bool {
        self.groups.contains(ty)
    }

    /// The operation and the group type of a function that implements an interface.
    pub fn operation(&self, function: &str) -> Option<(Operation, &Type)> {
        (self.operations.get(function)).map(|(operation, ty)| (*operation, ty))
    }

    fn is_generator(&self, e: &Expr) -> bool {
        match e {
            Expr::Const { name, .. } => group::is_generator(name),
            Expr::Call { name, .. } => {
                (self.operation(name)).is_some_and(|(op, _)| op == Operation::Generator)
            }
            _ => false,
        }
    }

    /// The operands of a product with a generator, the scalar first, by their positions.
    fn product(&self, e: &Expr) -> Option<[usize; 2]> {
        let Expr::Call { name, args, .. } = e else {
            return None;
        };
        let operation = Operation::of_catalog(name)
            .or_else(|| self.operation(name).map(|(operation, _)| operation));
        let operands = match operation? {
            Operation::Scale => [0, 1],
            Operation::ScaleLeft => [1, 0],
            _ => return None,
        };
        (self.is_generator(args.get(operands[1])?)).then_some(operands)
    }

    pub fn generator_scalar<'e>(&self, e: &'e Expr) -> Option<&'e Expr> {
        let [scalar, _] = self.product(e)?;
        match e {
            Expr::Call { args, .. } => args.get(scalar),
            _ => None,
        }
    }

    /// Replaces a product with a generator by the generator, which is public like the product.
    pub fn without_scalar(&self, e: &mut Expr) -> bool {
        let Some([_, generator]) = self.product(e) else {
            return false;
        };
        if let Expr::Call { args, .. } = e {
            *e = args.swap_remove(generator);
        }
        true
    }
}
