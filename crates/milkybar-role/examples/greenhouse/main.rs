mod service;

use std::error::Error;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

use milkybar_role::Build;
use service::{Greenhouse, Store, provision, random, report};

const USAGE: &str = "usage: greenhouse provision BUILD SENSOR_STATE DISPLAY_STATE
       greenhouse serve BUILD DISPLAY_STATE ADDRESS
       greenhouse report BUILD SENSOR_STATE ADDRESS";

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let store = |path: &str| Store::at(Path::new(path));
    match args[..] {
        ["provision", build, sensor, display] => provision(
            &Build::open(build)?,
            &store(sensor),
            &store(display),
            random,
        ),
        ["serve", build, state, address] => {
            let greenhouse = Greenhouse::new(&Build::open(build)?, store(state))?;
            for connection in TcpListener::bind(address)?.incoming() {
                let mut connection = connection?;
                connection.set_read_timeout(Some(Duration::from_secs(5)))?;
                match greenhouse.receive(&mut connection) {
                    Ok(tenths) => println!("{:.1} degrees", f64::from(tenths) / 10.0),
                    Err(error) => eprintln!("refused: {error}"),
                }
            }
            Ok(())
        }
        ["report", build, state, address] => report(
            &Build::open(build)?,
            &store(state),
            &mut TcpStream::connect(address)?,
        ),
        _ => Err(USAGE.into()),
    }
}
