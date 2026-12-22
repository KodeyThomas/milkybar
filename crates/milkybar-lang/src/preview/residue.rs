use crate::integer::Integer;

const TYPE: &str = "std/residue.mb::Residue";

pub(crate) fn is_declaration(name: &str) -> bool {
    name == TYPE
}

pub fn modulus(name: &str) -> Option<Integer> {
    let argument = name.strip_prefix(TYPE)?.strip_prefix('<')?;
    Integer::parse(argument.strip_suffix('>')?, 10)
}
