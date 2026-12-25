use super::{Workspace, example};

const PRINTED: &str = "protocol Download
  [fetch] Mirror -> Reader send file: 57656174686572206d61702c20323420446563656d6265722c203620432c206c6967687420736e6f77
  [fetch] Reader -> Mirror send intact: 01
  verify Mirror: PASS
  verify Reader: PASS
";

#[test]
fn a_download_is_compared_with_its_published_digest_by_all_four_commands() {
    let ws = Workspace::new("download");
    let source = example("download.mb");
    ws.write("download.mb", &source);
    ws.passes("check download.mb --all");
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test download.mb{engine}"));
        assert!(tested.ends_with("\nsummary: 4 test(s) passed, 0 failed\n"));
    }
    assert_eq!(ws.passes("run download.mb"), PRINTED);
    ws.passes("build download.mb --out out");
    assert_eq!(ws.passes("run out/Download"), PRINTED);

    let sent = "role Mirror { let file: [u8; SIZE] = FILE; }";
    let changed = "role Mirror { let file: [u8; SIZE] = [0; SIZE]; }";
    assert!(source.contains(sent));
    ws.write("changed.mb", &source.replace(sent, changed));
    let refused = ws.fails("run changed.mb", 1);
    assert!(refused.contains("`Reader_verify` rejected: the assertion is false"));
}
