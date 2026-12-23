#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use milkybar_host::report::host_output;
use milkybar_host::{Delivery, Host, Network, RngDraws, SplitMix64};
use milkybar_lang::{InterpOptions, Span};
use milkybar_lower::RejectTag;
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::{self, Abort, Executor, Rejection, Stop};
use milkybar_proto::{AssertKind, AssertSite, Generated};
use milkybar_vm::Profile;
use replay::{Frontend, on_both};

const A: usize = 0;
const B: usize = 1;
const SUM: usize = 2;
const DRAWS: [[u8; 64]; 2] = [[7; 64], [9; 64]];

const PROTOCOL: &str = "protocol Sites {
    group G = Ristretto255;
    role A { state public n: Counter = 0; }
    role B {}
    step s {
        A {
            let a = random(Scalar);
            let b = random(Scalar);
            let c = a + b;
            assert a != b;
            set n = n + 1;
            assert c != a;
        }
        A -> B: a;
        A -> B: b;
        A -> B: c;
        B {
            assert a != b;
            assert a + b == c;
            assert c != b;
        }
    }
}";

type Deliver = fn(usize, &[u8]) -> Vec<u8>;

fn honest(_: usize, sent: &[u8]) -> Vec<u8> {
    sent.to_vec()
}

fn another_sum(message: usize, sent: &[u8]) -> Vec<u8> {
    let mut bytes = sent.to_vec();
    bytes[0] ^= u8::from(message == SUM);
    bytes
}

fn no_scalar(message: usize, sent: &[u8]) -> Vec<u8> {
    if message == SUM {
        vec![0xff; sent.len()]
    } else {
        sent.to_vec()
    }
}

struct Changed(Deliver);

impl Network for Changed {
    fn deliver(&mut self, _: usize, message: usize, sent: &[u8]) -> Delivery {
        Delivery::Deliver((self.0)(message, sent))
    }
}

/// Where each role stopped, which the interpreter, the VM and the host must agree on, and what
/// `host_output` prints for each assertion of the source, in order.
fn stopped(
    frontend: Frontend,
    source: &str,
    deliver: Deliver,
) -> (Vec<Option<AssertSite>>, Vec<String>) {
    let profile = Profile::default_profile();
    let root = frontend.read(source).unwrap();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let has_lines = g.asserts.iter().all(|site| site.line > 0);
    let has_none = g.asserts.iter().all(|site| site.line == 0);
    assert_eq!(
        (has_lines, has_none),
        (frontend == Frontend::Legacy, frontend == Frontend::Unified)
    );

    let options = InterpOptions {
        fuel: u64::MAX / 2,
        ..InterpOptions::default()
    };
    let own = root.interpreted(&g).unwrap();
    let mut interp = root.interpreter(&own, options).unwrap();
    let mut vm = Vm::new(&artifacts, profile.clone());
    let run = |g: &Generated, exec: &mut dyn Executor| {
        let mut network = |message, sent: &[u8]| Some(deliver(message, sent));
        drive::run(g, exec, &DRAWS, &mut network).unwrap().aborted
    };
    let aborted = run(&own, interp.as_mut());
    assert_eq!(run(&g, &mut vm), aborted, "the VM");

    let host = Host::new(&g, &artifacts, profile);
    let ran = host
        .run(&mut RngDraws(&mut SplitMix64(7)), &mut Changed(deliver))
        .unwrap_or_else(|unknown| panic!("{unknown}"));
    assert_eq!(ran.sessions[0].aborted, aborted, "the host");
    let output = host_output(&host, root.protocol(), source, &ran, false).unwrap();
    let checks = (output.stdout.lines())
        .filter(|line| line.starts_with("  s::"))
        .map(|line| line.rsplit_once(": ").unwrap().1.to_string())
        .collect::<Vec<_>>();
    let failed = checks.iter().filter(|status| *status == "FAIL").count();
    assert_eq!(output.failed, failed, "{}", output.stdout);

    let sites = aborted.into_iter().map(|abort| match abort {
        Some(Abort::Rejected(site)) => Some(site),
        Some(Abort::Blocked(_)) | None => None,
    });
    (sites.collect(), checks)
}

/// The entry, the kind and the text of an assertion. The legacy frontend ends a statement after its
/// semicolon, and places a decode at the whole send.
fn described<'s>(source: &'s str, site: &'s AssertSite) -> (&'s str, AssertKind, &'s str) {
    let text = source[site.span.start..site.span.end].trim_end_matches(';');
    let text = match site.kind {
        AssertKind::Decode(_) => text.rsplit(' ').next().unwrap(),
        _ => text,
    };
    (&site.entry, site.kind, text)
}

#[test]
fn an_honest_session_passes_every_assertion() {
    on_both(|frontend| {
        let (sites, checks) = stopped(frontend, PROTOCOL, honest);
        assert_eq!(sites, [None, None]);
        assert_eq!(checks, ["PASS"; 5]);
    });
}

#[test]
fn the_second_assertion_of_an_entry_is_the_one_that_fails() {
    on_both(|frontend| {
        let (sites, checks) = stopped(frontend, PROTOCOL, another_sum);
        assert_eq!(sites[A], None);
        assert_eq!(
            described(PROTOCOL, sites[B].as_ref().unwrap()),
            ("B_step_s_0", AssertKind::Protocol, "assert a + b == c")
        );
        assert_eq!(checks, ["PASS", "PASS", "PASS", "FAIL", "NOT RUN"]);
    });
}

#[test]
fn a_malformed_message_stops_its_receiver_before_every_assertion() {
    on_both(|frontend| {
        let (sites, checks) = stopped(frontend, PROTOCOL, no_scalar);
        assert_eq!(sites[A], None);
        assert_eq!(
            described(PROTOCOL, sites[B].as_ref().unwrap()),
            ("B_step_s_0", AssertKind::Decode(SUM), "c")
        );
        assert_eq!(checks, ["PASS", "PASS", "NOT RUN", "NOT RUN", "NOT RUN"]);
    });
}

#[test]
fn a_counter_overflow_stops_between_two_assertions() {
    let source = PROTOCOL.replace("Counter = 0;", "Counter = 18446744073709551615;");
    on_both(|frontend| {
        let (sites, checks) = stopped(frontend, &source, honest);
        assert_eq!(
            described(&source, sites[A].as_ref().unwrap()),
            ("A_step_s_0", AssertKind::Protocol, "n + 1")
        );
        assert_eq!(sites[B], None);
        assert_eq!(checks, ["PASS", "NOT RUN", "NOT RUN", "NOT RUN", "NOT RUN"]);
    });
}

struct Stops(Rejection);

impl Executor for Stops {
    fn call(&mut self, _: &str, _: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        Err(Stop::Reject(self.0.clone()))
    }
}

/// The first entry to run is one of A.
#[test]
fn a_rejection_at_no_assertion_of_its_entry_is_an_error() {
    on_both(|frontend| {
        let root = frontend.read(PROTOCOL).unwrap();
        let (g, _) = root.lower(&Profile::default_profile()).unwrap();
        let of_b = g.asserts_of("B_step_s_0").next().unwrap();
        let tag = Rejection::Tag(RejectTag {
            tag: of_b.tag,
            function: of_b.function.clone(),
            scope: 0,
            span: Span::new(0, 0),
            blame: None,
        });
        let span = Rejection::At(Span::new(of_b.span.start, of_b.span.end));
        for rejection in [tag, span, Rejection::At(Span::new(0, 0))] {
            let honest = &mut |_: usize, sent: &[u8]| Some(sent.to_vec());
            let found = drive::run(&g, &mut Stops(rejection), &DRAWS, honest);
            assert!(found.is_err_and(|why| why.contains("has no assertion")));
        }
    });
}
