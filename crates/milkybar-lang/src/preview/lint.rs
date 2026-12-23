use std::cell::RefCell;
use std::collections::HashSet;

use super::helper;
use crate::ast::{ConstDef, FuncDef, StructDef};
use crate::codes;
use crate::ir::Builtin;
use crate::span::{Diagnostic, SourceMap, Span};

/// A private structure, constant or function of an imported module.
struct Private {
    kind: &'static str,
    name: String,
    span: Span,
    /// The private items that it names.
    uses: Vec<usize>,
}

/// What the linked modules name, for the warnings about what nothing uses.
#[derive(Default)]
pub(super) struct Lints {
    duplicates: Vec<Diagnostic>,
    imports: Vec<Diagnostic>,
    private: Vec<Private>,
    /// The private items that a `pub` item, a test or anything else that is never reported names.
    used: Vec<usize>,
    /// The private items and the import aliases that the linked part of a module names so far.
    named: RefCell<Vec<usize>>,
    aliases: RefCell<HashSet<String>>,
}

impl Lints {
    /// Warns about an import of `path` if a file with the same `text` is already in `sources`.
    pub(super) fn load(&mut self, sources: &SourceMap, path: &str, text: &str, at: Span) {
        if let Some((_, first, _)) = sources.files().find(|(_, _, known)| *known == text) {
            let message =
                format!("`{path}` has the same text as `{first}`, loaded as another module");
            self.duplicates.push(
                Diagnostic::warning(codes::DUPLICATE_MODULE, message, at)
                    .with_help("their items are distinct; import the file through one path"),
            );
        }
    }

    /// Adds the private items of an imported module, and gives the name and the number of each.
    pub(super) fn declare(
        &mut self,
        structs: &[StructDef],
        consts: &[ConstDef],
        funcs: &[FuncDef],
    ) -> Vec<(String, usize)> {
        let structs = structs.iter().map(|s| (kind(s), &s.name, s.public, s.span));
        let consts = consts.iter();
        let consts = consts.map(|c| ("constant", &c.name, c.public, c.span));
        let funcs = funcs.iter();
        let funcs = funcs.map(|f| ("function", &f.name, f.public, f.span));
        let mut private: Vec<_> = (structs.chain(consts).chain(funcs))
            .filter(|(_, name, public, _)| {
                !public && !Builtin::reserved(name) && !helper::is_linked(name)
            })
            .collect();
        private.sort_by_key(|(_, _, _, span)| span.start);
        let first = self.private.len();
        self.private
            .extend(private.iter().map(|&(kind, name, _, span)| Private {
                kind,
                name: name.clone(),
                span,
                uses: Vec::new(),
            }));
        let names = private.into_iter().map(|(_, name, ..)| name.clone());
        names.zip(first..).collect()
    }

    /// Keeps a private item that the checker names although no source does.
    pub(super) fn keep(&mut self, item: usize) {
        self.used.push(item);
    }

    pub(super) fn name_item(&self, item: usize) {
        self.named.borrow_mut().push(item);
    }

    pub(super) fn name_alias(&self, alias: &str) {
        let mut aliases = self.aliases.borrow_mut();
        if !aliases.contains(alias) {
            aliases.insert(alias.to_string());
        }
    }

    /// Ends the linking of the private item `item`, or of something that is never reported.
    pub(super) fn linked(&mut self, item: Option<&usize>) {
        let named = self.named.get_mut();
        match item {
            Some(&item) => self.private[item].uses.append(named),
            None => self.used.append(named),
        }
    }

    /// Ends the linking of a module with these imports, each with whether its alias has to be named.
    pub(super) fn end_module(&mut self, imports: &[(String, Span, bool)]) {
        self.linked(None);
        let named = self.aliases.take();
        for (alias, at, _) in (imports.iter()).filter(|i| i.2 && !named.contains(&i.0)) {
            let message = format!("unused import `{alias}`");
            self.imports.push(
                Diagnostic::warning(codes::UNUSED_IMPORT, message, *at)
                    .with_help("remove the import"),
            );
        }
    }

    pub(super) fn warnings(mut self, sources: &SourceMap) -> Vec<Diagnostic> {
        let mut reached = vec![false; self.private.len()];
        while let Some(item) = self.used.pop() {
            if !std::mem::replace(&mut reached[item], true) {
                self.used.append(&mut self.private[item].uses);
            }
        }
        let unused = (self.private.into_iter().zip(reached)).filter(|(_, reached)| !reached);
        let unused = unused.map(|(item, _)| {
            let message = format!("{} `{}` is never used", item.kind, item.name);
            let module = sources.file(item.span.start).1;
            Diagnostic::warning(codes::UNUSED_ITEM, message, item.span).with_help(format!(
                "mark it `pub`, use it, or remove it from `{module}`"
            ))
        });
        (self.duplicates.into_iter().chain(self.imports))
            .chain(unused)
            .collect()
    }
}

fn kind(def: &StructDef) -> &'static str {
    if def.distinct {
        "type"
    } else if def.variants.is_empty() {
        "struct"
    } else {
        "enum"
    }
}
