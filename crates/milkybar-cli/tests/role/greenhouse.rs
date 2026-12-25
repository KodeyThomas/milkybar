use std::io::Write;
use std::net::{TcpListener, TcpStream};

use milkybar_role::Build;

use super::service::{Greenhouse, Store, provision, report};
use super::{Workspace, run_build, seeded, unhex};

fn framed(messages: &[Vec<u8>]) -> Vec<u8> {
    (messages.iter())
        .flat_map(|bytes| [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat())
        .collect()
}

#[test]
fn a_greenhouse_reads_the_thermometer_of_the_command_line() {
    let ws = Workspace::new("greenhouse");
    let dir = ws.build_example("unified/thermometer.mb");
    let build = || Build::open(&dir).unwrap();
    let store = |name: &str| Store::at(&ws.path(name));
    provision(&build(), &store("sensor"), &store("display"), seeded()).unwrap();

    let (printed, _) = run_build(&dir, 3, &[]);
    let sent: Vec<_> = (printed.lines().filter(|line| line.starts_with("  [")))
        .map(|line| unhex(line.rsplit(' ').next().unwrap()))
        .collect();
    let sessions: Vec<_> = sent.chunks(2).map(framed).collect();
    assert_eq!(sessions.len(), 3);

    for session in &sessions {
        let mut reported = Vec::new();
        report(&build(), &store("sensor"), &mut reported).unwrap();
        assert_eq!(&reported, session);
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let receive = |bytes: &[u8]| {
        let mut sensor = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        sensor.write_all(bytes).unwrap();
        drop(sensor);
        let restarted = Greenhouse::new(&build(), store("display")).unwrap();
        let (mut connection, _) = listener.accept().unwrap();
        (restarted.receive(&mut connection)).map_err(|error| error.to_string())
    };
    assert_eq!(receive(&sessions[0]), Ok(215));
    assert_eq!(receive(&sessions[1]), Ok(215));
    let refused = receive(&sessions[0]).unwrap_err();
    assert!(
        refused.starts_with("`Display_step_report_0` rejected at "),
        "{refused}"
    );
    let refused = receive(&sessions[1]).unwrap_err();
    assert!(refused.contains(" rejected at "), "{refused}");
    let mut forged = sessions[2].clone();
    forged[13] ^= 1;
    let refused = receive(&forged).unwrap_err();
    assert!(refused.contains(" rejected at "), "{refused}");
    assert!(receive(&sessions[2][..20]).is_err());
    let refused = receive(&[0xff; 8]).unwrap_err();
    assert!(refused.contains("is too long"), "{refused}");
    assert_eq!(receive(&sessions[2]), Ok(215));
}
