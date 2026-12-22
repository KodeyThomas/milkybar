mod position;
mod root;
mod server;
mod uri;
mod wire;

#[cfg(test)]
mod tests;

use std::io;
use std::process;

pub fn main() -> ! {
    process::exit(server::serve(io::stdin().lock(), io::stdout().lock()))
}
