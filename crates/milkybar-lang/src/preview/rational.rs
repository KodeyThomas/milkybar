const TYPE: &str = "std/rational.mb::Rational";

/// The function of the library that says whether two parts are those of a fraction.
pub const IS_LOWEST: &str = "std/rational.mb::is_lowest";

pub(crate) fn is_declaration(name: &str) -> bool {
    name == TYPE
}

pub fn is_instance(name: &str) -> bool {
    (name.strip_prefix(TYPE)).is_some_and(|arguments| arguments.starts_with('<'))
}
