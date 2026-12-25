use super::{Workspace, example};

const PROPERTIES: &str = "import \"std/result.mb\" as result;
import \"std/state/counter.mb\" as counter;
import \"std/state/quota.mb\" as quota;
import \"std/state/window.mb\" as window;

fn only_if<T>(kept: bool, value: T) -> Option<T> {
    if kept { return Option::Some(value); }
    return Option::None;
}

property a_counter_only_rises(last: u8, value: u8) {
    assert counter::accept(last, value) == only_if(value > last, value);
    assert counter::next(last) == only_if(last < 255, last +% 1);
}

property a_quota_is_never_exceeded(used: u8, amount: u8) {
    let total = used as u64 + amount as u64;
    let limits: [u8; 6] = [0, 1, 7, 128, 254, 255];
    for i in 0..6 {
        let taken = quota::take(used, amount, limits[i]);
        assert taken == only_if(total <= limits[i] as u64, (total & 255) as u8);
    }
}

property a_window_takes_each_number_once(order: u16) {
    let mut seen: window::Window<8> = window::empty();
    let mut taken = [false; 16];
    let mut highest = 0u64;
    for i in 0..4 {
        let value = (order as u64 >> (4 * i)) & 15;
        let error = result::err(window::accept(seen, value));
        if value + 8 <= highest {
            assert error == Option::Some(window::ReplayError::TooOld);
        } else {
            assert error == only_if(taken[value], window::ReplayError::Repeated);
            taken[value] = true;
            if value > highest { highest = value; }
        }
        seen = result::unwrap_or(window::accept(seen, value), seen);
    }
}
";

const REPORTED: &str = "ok: a_counter_only_rises (all 65536 case(s) of `last: u8, value: u8`)
ok: a_quota_is_never_exceeded (all 65536 case(s) of `used: u8, amount: u8`)
ok: a_window_takes_each_number_once (all 65536 case(s) of `order: u16`)
summary: 0 test(s) passed, 0 failed; 3 of 3 property(s) exhaustive
";

#[test]
fn the_state_helpers_hold_on_every_input_of_a_small_domain() {
    let ws = Workspace::new("state-helpers");
    ws.write("state.mb", PROPERTIES);
    assert_eq!(ws.passes("test state.mb"), REPORTED);
}

#[test]
fn a_thermometer_sends_its_first_reading() {
    let ws = Workspace::new("thermometer");
    ws.write("thermometer.mb", &example("thermometer.mb"));
    ws.passes("check thermometer.mb --all");
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test thermometer.mb{engine}"));
        assert!(tested.ends_with("\nsummary: 3 test(s) passed, 0 failed\n"));
    }
    ws.passes("build thermometer.mb --out out");
    for root in ["thermometer.mb", "out/Thermometer"] {
        let ran = ws.passes(&format!("run {root}"));
        assert!(ran.contains(" reading: 000000000000000100d7\n"), "{ran}");
        assert!(ran.ends_with("  verify Display: PASS\n"), "{ran}");
    }
}
