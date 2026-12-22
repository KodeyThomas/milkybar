/// What the parser decided about a token whose kind leaves its use open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenRole {
    #[default]
    Plain,
    /// A word that is a keyword in its place and not a name.
    Word,
    /// `<`, `>`, `>>` or `>=` around type and constant parameters or arguments.
    Angle,
    /// A `-` with one operand.
    Prefix,
    /// The `^` before an exponent of a certificate.
    Exponent,
    /// The `{` of a structure literal or a certificate.
    List,
    /// The `{` of a structure declaration.
    Fields,
    /// The `{` of the arms of a `match`.
    Arms,
}
