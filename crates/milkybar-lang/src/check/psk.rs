use super::{Checker, LocalInfo, Scope};
use crate::constant::Size;
use crate::preview::Psk;
use crate::span::Diagnostic;
use crate::types::Type;
use crate::{ast, codes};

impl<N: Size> Checker<'_, N> {
    pub(super) fn check_psks(
        &mut self,
        psks: &[Psk<ast::Type>],
        scopes: &mut [Scope<N>],
    ) -> Vec<Psk<Type<N>>> {
        let mut checked: Vec<Psk<Type<N>>> = Vec::with_capacity(psks.len());
        for psk in psks {
            let (name, at) = &psk.name;
            let ty = self.resolve_declared(&psk.ty, psk.ty_span);
            let is_repeated = checked.iter().any(|earlier| earlier.name.0 == *name);
            let refused = match &ty {
                Some((ty, _)) if !self.is_shared_key(ty) => Some((
                    format!("`{}` is not the type of a shared key", self.type_str(ty)),
                    psk.ty_span,
                )),
                _ if is_repeated => Some((format!("duplicate `psk {name}`"), *at)),
                _ => None,
            };
            if let Some((message, at)) = &refused {
                let error = Diagnostic::error(codes::PSK_DECL, message.clone(), *at);
                self.errors.push(error.with_help(
                    "write `psk NAME: E.Key shared A, B;`, with the `Key` of a `mac`, `aead` or `kem`",
                ));
            }
            let Some((ty, _)) = ty.filter(|_| refused.is_none()) else {
                for holder in &psk.holders {
                    scopes[holder.id].failed.insert(name.clone());
                }
                continue;
            };
            for holder in &psk.holders {
                let info = LocalInfo {
                    ty: ty.clone(),
                    mutable: false,
                    span: *at,
                };
                scopes[holder.id].declare(name, info);
            }
            checked.push(Psk {
                name: psk.name.clone(),
                ty,
                ty_span: psk.ty_span,
                holders: psk.holders.clone(),
                extent: psk.extent,
            });
        }
        checked
    }

    fn is_shared_key(&self, ty: &Type<N>) -> bool {
        matches!(ty, Type::Struct(id)
            if self.structs[*id].declared().is_some_and(|(_, name)| name == "Key"))
    }
}
