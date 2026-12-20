//! The group profile a protocol declares: one group, one wire encoding and one
//! hash function, shared by every `group` declaration (plan WS9 design 3).

use super::{EncodingId, GroupId, HashId, refusal};
use crate::ast::{GroupClauses, Ident, Protocol};
use crate::codes;
use crate::span::{Diagnostic, Span};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub group: GroupId,
    pub encoding: EncodingId,
    pub hash: HashId,
    /// `false` for a protocol with no group (WS20 part a, phase W): it has no `Scalar` or
    /// `Point`, so `group` and `encoding` only name the engine instance it runs on, and it hashes
    /// in its own domain.
    pub grouped: bool,
}

/// The hash domain a profile uses (decision D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    /// `milkybar-v1`, frozen: the bytes every existing protocol hashes today.
    V1,
    /// `milkybar-v2`, which also binds the group, encoding and hash ids.
    V2,
}

impl Profile {
    /// What `group G = Ristretto255;`, and a protocol with no `group` line, mean:
    /// a permanent, exact alias of `Ristretto255 encoding ristretto255 hash sha256`.
    pub const LEGACY: Profile = Profile {
        group: GroupId::Ristretto255,
        encoding: EncodingId::Ristretto255,
        hash: HashId::Sha256,
        grouped: true,
    };

    /// No group, hash SHA-256: a protocol with a WS20 declaration and no `group` line.
    pub const NONE: Profile = Profile {
        grouped: false,
        ..Profile::LEGACY
    };

    /// `Secp256k1 encoding sec1_compressed hash sha256`.
    pub const SECP256K1: Profile = Profile {
        group: GroupId::Secp256k1,
        encoding: EncodingId::Sec1Compressed,
        hash: HashId::Sha256,
        grouped: true,
    };

    pub fn domain(self) -> Domain {
        if self == Self::LEGACY {
            Domain::V1
        } else {
            Domain::V2
        }
    }

    /// The ids `milkybar-v2` binds after its name: group, encoding and hash, each `none` but the
    /// hash for a protocol with no group (WS20 part a, §3.1). `None` in the `milkybar-v1` domain.
    pub fn domain_ids(self) -> Option<[&'static str; 3]> {
        let hash = self.hash.spec().name;
        match (self.domain(), self.grouped) {
            (Domain::V1, _) => None,
            (Domain::V2, true) => Some([self.group.spec().name, self.encoding.spec().name, hash]),
            (Domain::V2, false) => Some(["none", "none", hash]),
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (g, e, h) = (self.group.spec(), self.encoding.spec(), self.hash.spec());
        match self.grouped {
            true => write!(f, "{} encoding {} hash {}", g.name, e.name, h.name),
            false => write!(f, "no group, hash {}", h.name),
        }
    }
}

impl Protocol {
    /// The profile every `group` declaration agrees on; [`Profile::LEGACY`] when
    /// the protocol has none. Errors carry the span of the offending name.
    pub fn group_profile(&self) -> Result<Profile, Diagnostic> {
        let decls = self
            .groups
            .iter()
            .map(|g| (&g.curve, g.clauses.as_ref(), g.span))
            .chain(
                self.group_spec
                    .iter()
                    .map(|g| (&g.curve, Some(&g.clauses), g.span)),
            );
        let mut first: Option<Profile> = None;
        for (curve, clauses, span) in decls {
            let profile = resolve(curve, clauses)?;
            match first {
                None => first = Some(profile),
                Some(p) if p != profile => {
                    return Err(Diagnostic::error(
                        codes::GROUP_CONFLICT,
                        format!("this declaration names `{profile}`, an earlier one `{p}`"),
                        span,
                    )
                    .with_help(
                        "every `group` declaration must name the same group, encoding and hash",
                    ));
                }
                Some(_) => {}
            }
        }
        match first {
            Some(p) => Ok(p),
            None if self.groupless() => Ok(Profile::NONE),
            None => Ok(Profile::LEGACY),
        }
    }

    /// The span of the first `group` declaration, if there is one.
    pub fn group_span(&self) -> Option<Span> {
        let spec = self.group_spec.as_ref().map(|g| g.span);
        self.groups.first().map(|g| g.span).or(spec)
    }
}

/// The same protocol over another group profile, as source: each legacy profile declaration,
/// `= Ristretto255;` or the explicit `Ristretto255 encoding ristretto255 hash sha256;` (with or
/// without a generator), names `profile` instead, and a protocol without a `group` line gets the
/// generator-less `group <profile>;`. The rewrite is textual, so the rest of the source keeps
/// its bytes. `None` if the source has no `protocol ... {`.
pub fn twin(source: &str, profile: Profile) -> Option<String> {
    let start = source.find("protocol")?;
    let open = start + source[start..].find('{')? + 1;
    let decl = format!("{profile};");
    let explicit = format!("{};", Profile::LEGACY);
    Some(if source.contains(&explicit) {
        source.replace(&explicit, &decl)
    } else if source.contains("= Ristretto255;") {
        source.replace("= Ristretto255;", &format!("= {decl}"))
    } else {
        format!("{} group {decl}{}", &source[..open], &source[open..])
    })
}

/// Refuses every profile but [`Profile::LEGACY`] in a layer that supports only it.
pub fn require_legacy(proto: &Protocol, layer: &str) -> Result<(), Diagnostic> {
    let profile = proto.group_profile()?;
    if profile == Profile::LEGACY {
        return Ok(());
    }
    let span = proto
        .group_span()
        .expect("a non-legacy profile is declared");
    Err(Diagnostic::error(
        codes::GROUP_UNSUPPORTED,
        format!("group profile `{profile}` is not yet supported in {layer}"),
        span,
    ))
}

fn resolve(curve: &Ident, clauses: Option<&GroupClauses>) -> Result<Profile, Diagnostic> {
    let group = lookup(curve, "group", super::group)?;
    let Some(c) = clauses else {
        if group == GroupId::Ristretto255 {
            return Ok(Profile::LEGACY);
        }
        let encoding = group.spec().encodings[0].spec().name;
        return Err(Diagnostic::error(
            codes::GROUP_DECL,
            format!("group `{}` needs an explicit encoding and hash", curve.name),
            curve.span,
        )
        .with_help(format!(
            "write `group G = {} encoding {encoding} hash sha256;`",
            curve.name
        )));
    };
    let encoding = lookup(&c.encoding, "encoding", super::encoding)?;
    if encoding.spec().group != group {
        return Err(Diagnostic::error(
            codes::GROUP_DECL,
            format!(
                "encoding `{}` is not an encoding of group `{}`",
                c.encoding.name, curve.name
            ),
            c.encoding.span,
        ));
    }
    let hash = lookup(&c.hash, "hash function", super::hash)?;
    Ok(Profile {
        group,
        encoding,
        hash,
        grouped: true,
    })
}

fn lookup<T>(name: &Ident, what: &str, find: fn(&str) -> Option<T>) -> Result<T, Diagnostic> {
    find(&name.name).ok_or_else(|| {
        let d = Diagnostic::error(
            codes::GROUP_DECL,
            format!("unknown {what} `{}`", name.name),
            name.span,
        );
        match refusal(&name.name) {
            Some(why) => d.with_help(why),
            None => d.with_help(format!("the catalog has: {}", catalog_names(what))),
        }
    })
}

fn catalog_names(what: &str) -> String {
    let names: Vec<&str> = match what {
        "group" => super::GROUPS.iter().map(|g| g.name).collect(),
        "encoding" => super::ENCODINGS.iter().map(|e| e.name).collect(),
        _ => super::HASHES.iter().map(|h| h.name).collect(),
    };
    names.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_str;

    fn profile(groups: &str) -> Result<Profile, String> {
        let src = format!("protocol P {{ {groups} role A {{}} }}");
        let proto = parse_str(&src).map_err(|d| format!("parse: {}", d[0].message))?;
        proto.group_profile().map_err(|d| d.message)
    }

    #[test]
    fn legacy_forms_are_the_legacy_profile() {
        let full = "group G = Ristretto255 encoding ristretto255 hash sha256;";
        for groups in [
            "",
            "group G = Ristretto255;",
            "group G = Ristretto255; group H = Ristretto255;",
            full,
            "group Ristretto255 encoding ristretto255 hash sha256;",
            "group G = Ristretto255; group H = Ristretto255 encoding ristretto255 hash sha256;",
        ] {
            assert_eq!(profile(groups), Ok(Profile::LEGACY), "{groups}");
        }
        assert_eq!(Profile::LEGACY.domain(), Domain::V1);
        assert_eq!(
            Profile::LEGACY.to_string(),
            "Ristretto255 encoding ristretto255 hash sha256"
        );
    }

    #[test]
    fn secp256k1_needs_the_full_declaration() {
        let secp = Profile {
            group: GroupId::Secp256k1,
            encoding: EncodingId::Sec1Compressed,
            hash: HashId::Sha256,
            grouped: true,
        };
        assert_eq!(
            profile("group G = Secp256k1 encoding sec1_compressed hash sha256;"),
            Ok(secp)
        );
        assert_eq!(
            profile(
                "group Secp256k1 encoding sec1_compressed hash sha256; group G = Secp256k1 encoding sec1_compressed hash sha256;"
            ),
            Ok(secp)
        );
        assert_eq!(secp.domain(), Domain::V2);
        let err = profile("group G = Secp256k1;").unwrap_err();
        assert!(err.contains("needs an explicit encoding and hash"), "{err}");
    }

    #[test]
    fn refuses_names_outside_the_catalog() {
        for (groups, expected) in [
            (
                "group G = P256 encoding sec1_compressed hash sha256;",
                "unknown group `P256`",
            ),
            ("group G = Ed25519;", "unknown group `Ed25519`"),
            (
                "group G = Secp256k1 encoding bip340_xonly hash sha256;",
                "unknown encoding",
            ),
            (
                "group G = Secp256k1 encoding sec1_compressed hash md5;",
                "unknown hash function",
            ),
            (
                "group G = Secp256k1 encoding ristretto255 hash sha256;",
                "not an encoding of group",
            ),
            (
                "group G = Ristretto255; group H = Secp256k1 encoding sec1_compressed hash sha256;",
                "an earlier one",
            ),
        ] {
            let err = profile(groups).unwrap_err();
            assert!(err.contains(expected), "{groups}: {err}");
        }
    }

    #[test]
    fn refusal_reasons_reach_the_diagnostic() {
        let proto = parse_str(
            "protocol P { group G = Secp256k1 encoding bip340_xonly hash sha256; role A {} }",
        )
        .unwrap();
        let d = proto.group_profile().unwrap_err();
        assert!(d.help.unwrap().contains("P and -P"));
    }

    #[test]
    fn layers_refuse_other_profiles_with_a_span() {
        let src = "protocol P {\n  group G = Secp256k1 encoding sec1_compressed hash sha256;\n  role A {}\n}";
        let proto = parse_str(src).unwrap();
        let d = require_legacy(&proto, "runtime").unwrap_err();
        assert_eq!(
            d.message,
            "group profile `Secp256k1 encoding sec1_compressed hash sha256` is not yet supported in runtime"
        );
        assert_eq!(
            &src[d.span.start..d.span.end],
            "group G = Secp256k1 encoding sec1_compressed hash sha256;"
        );
        let legacy = parse_str("protocol P { group G = Ristretto255; role A {} }").unwrap();
        assert!(require_legacy(&legacy, "runtime").is_ok());
    }

    #[test]
    fn a_twin_names_the_other_profile() {
        let declared = "protocol P { group G = Ristretto255; group H = Ristretto255; role A {} }";
        let bare = "protocol P { role A {} }";
        let explicit =
            "protocol P { group G = Ristretto255 encoding ristretto255 hash sha256; role A {} }";
        let spec = "protocol P { group Ristretto255 encoding ristretto255 hash sha256; role A {} }";
        for src in [declared, bare, explicit, spec] {
            let twin = twin(src, Profile::SECP256K1).unwrap();
            let proto = parse_str(&twin).unwrap();
            assert_eq!(proto.group_profile().unwrap(), Profile::SECP256K1, "{twin}");
        }
        assert_eq!(
            twin(bare, Profile::SECP256K1).unwrap(),
            "protocol P { group Secp256k1 encoding sec1_compressed hash sha256; role A {} }"
        );
        assert_eq!(
            twin(spec, Profile::SECP256K1),
            twin(bare, Profile::SECP256K1)
        );
        assert_eq!(twin("role A {}", Profile::SECP256K1), None);
        assert_eq!(twin("// x = Ristretto255;", Profile::SECP256K1), None);
    }
}
