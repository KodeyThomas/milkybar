#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Secret,
    Nonce,
    Public,
    Let,
    Received,
    Knows,
    Psk,
}

impl Origin {
    pub fn name(self) -> &'static str {
        match self {
            Self::Secret | Self::Psk => "secret",
            Self::Nonce => "nonce",
            Self::Public => "public",
            Self::Let => "let",
            Self::Received => "received",
            Self::Knows => "knows",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label {
    pub origin: Origin,
    pub secret: bool,
}
