use super::{Workspace, example};

const SUPPER: &str = "protocol Supper
  [plan] Host -> Cook send guests: 00000003
  [plan] Cook -> Host send amounts: 000000000000017700000002000000000000000300000008000000000000000900000004000000000000000100000004
  [plan] Cook -> Host send enough: 01
  verify Host: PASS
  verify Cook: PASS
";

const SAFE: &str = "protocol OpenSafe
  [open] Ada -> Safe send first: 000198
  [open] Ben -> Safe send third: 005e35
  [open] Cem -> Safe send fourth: 00cba1
  verify Safe: PASS
";

fn passes_all_four_commands(name: &str, tests: usize, protocol: &str, printed: &str) {
    let ws = Workspace::new(name);
    let file = format!("{name}.mb");
    ws.write(&file, &example(&file));
    ws.passes(&format!("check {file} --all"));
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test {file}{engine}"));
        assert!(tested.ends_with(&format!("\nsummary: {tests} test(s) passed, 0 failed\n")));
    }
    assert_eq!(ws.passes(&format!("run {file}")), printed);
    ws.passes(&format!("build {file} --out out"));
    assert_eq!(ws.passes(&format!("run out/{protocol}")), printed);
}

#[test]
fn a_recipe_for_four_is_exact_for_three() {
    passes_all_four_commands("recipe", 5, "Supper", SUPPER);
}

#[test]
fn three_shares_open_the_safe() {
    passes_all_four_commands("safe", 4, "OpenSafe", SAFE);
}
