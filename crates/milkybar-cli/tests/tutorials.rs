mod common;

use std::fs;
use std::io::{Read, pipe};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{repo_root, temp_path};

struct Block<'a> {
    line: usize,
    info: Vec<&'a str>,
    body: Vec<&'a str>,
}

fn blocks(page: &str) -> Vec<Block<'_>> {
    let mut found = Vec::new();
    let mut lines = page.lines().zip(1..);
    while let Some((text, line)) = lines.next() {
        if let Some(info) = text.strip_prefix("```") {
            let body = lines.by_ref().map(|(text, _)| text);
            found.push(Block {
                line,
                info: info.split_whitespace().collect(),
                body: body.take_while(|text| *text != "```").collect(),
            });
        }
    }
    found
}

fn apply(diff: &[&str], source: &str) -> Option<String> {
    let side = |marker| {
        let kept = diff.iter().filter(|line| line.starts_with([' ', marker]));
        kept.map(|line| format!("{}\n", &line[1..]))
            .collect::<String>()
    };
    let (old, new) = (side('-'), side('+'));
    (source.matches(&old).count() == 1).then(|| source.replace(&old, &new))
}

fn run(dir: &Path, command: &str) -> (Option<i32>, String) {
    let args = command.strip_prefix("milkybar ").expect("a command");
    let (mut reader, writer) = pipe().expect("pipe");
    let mut child = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(dir)
        .args(args.split_whitespace())
        .stdout(writer.try_clone().expect("clone the pipe"))
        .stderr(writer)
        .spawn()
        .expect("run milkybar");
    let mut output = String::new();
    reader.read_to_string(&mut output).expect("read the output");
    (child.wait().expect("wait for milkybar").code(), output)
}

fn matches(expected: &str, actual: &str) -> bool {
    let Some((start, rest)) = expected.split_once('…') else {
        return expected == actual;
    };
    let Some(actual) = actual.strip_prefix(start) else {
        return false;
    };
    let mut ends = actual.char_indices().map(|(at, c)| at + c.len_utf8());
    ends.any(|end| matches(rest, &actual[end..]))
}

fn lines_match(expected: &[&str], actual: &[&str]) -> bool {
    match expected {
        [] => actual.is_empty(),
        ["…", rest @ ..] => {
            (0..=actual.len()).any(|skipped| lines_match(rest, &actual[skipped..]))
        }
        [first, rest @ ..] => (actual.split_first())
            .is_some_and(|(line, after)| matches(first, line) && lines_match(rest, after)),
    }
}

fn follow(page: &str, block: &Block, dir: &Path) -> bool {
    let at = format!("{page}:{}", block.line);
    let code = match block.info[..] {
        ["milkybar", file] => {
            fs::write(dir.join(file), block.body.join("\n") + "\n").expect("write the program");
            return false;
        }
        ["milkybar", "from", file] => {
            let source = fs::read_to_string(dir.join(file)).expect("read the program");
            let quoted = block.body.join("\n") + "\n";
            assert!(source.contains(&quoted), "{at}: {file} has no such lines");
            return false;
        }
        ["diff", file] => {
            assert!(
                (block.body.iter()).all(|line| line.starts_with([' ', '-', '+'])),
                "{at}: every line of a diff starts with ' ', '-' or '+'"
            );
            let source = fs::read_to_string(dir.join(file)).expect("read the program");
            let changed = apply(&block.body, &source)
                .unwrap_or_else(|| panic!("{at}: the old lines must occur once in {file}"));
            fs::write(dir.join(file), changed).expect("write the program");
            return false;
        }
        ["text"] => return false,
        ["console"] => 0,
        ["console", "fails"] => 1,
        _ => panic!("{at}: unknown block {:?}", block.info),
    };
    let mut lines = block.body.iter().peekable();
    while let Some(line) = lines.next() {
        let command = line
            .strip_prefix("$ ")
            .unwrap_or_else(|| panic!("{at}: expected a command, found {line:?}"));
        let mut expected = Vec::new();
        while let Some(line) = lines.next_if(|line| !line.starts_with("$ ")) {
            expected.push(*line);
        }
        let (exit, output) = run(dir, command);
        let actual: Vec<&str> = output.lines().collect();
        assert!(
            lines_match(&expected, &actual) && exit == Some(code),
            "{at}: {command}\nexit {exit:?}, want {code}\n--- page\n{}\n--- output\n{output}",
            expected.join("\n")
        );
    }
    true
}

fn follow_pages(folder: &str, prepare: impl Fn(&Path)) {
    let pages = repo_root().join(folder);
    let index = fs::read_to_string(pages.join("README.md")).expect("read the index");
    for entry in fs::read_dir(&pages).expect("read the pages") {
        let path = entry.expect("read an entry of the folder").path();
        let name = path.file_name().expect("a file name").to_string_lossy();
        if name == "README.md" {
            continue;
        }
        assert!(
            index.contains(&format!("]({name})")),
            "{name} is not in the index"
        );
        let page = fs::read_to_string(&path).expect("read the page");
        let dir = temp_path("tutorial", &name);
        fs::create_dir(&dir).expect("create a directory for the page");
        prepare(&dir);
        let mut ran = false;
        for block in blocks(&page) {
            ran |= follow(&name, &block, &dir);
        }
        assert!(ran, "{name} runs no command");
        fs::remove_dir_all(&dir).expect("remove the directory of the page");
    }
}

fn copy_programs(dir: &Path) {
    for entry in fs::read_dir(repo_root().join("examples/unified")).expect("read the programs") {
        let path = entry.expect("read an entry of the programs").path();
        if path.extension().is_some_and(|extension| extension == "mb") {
            let name = path.file_name().expect("a file name");
            fs::copy(&path, dir.join(name)).expect("copy a program");
        }
    }
}

#[test]
fn every_example_of_the_library_reference_passes_its_tests() {
    let name = "14b-library-reference.md";
    let page = repo_root().join("docs/single-language").join(name);
    let page = fs::read_to_string(page).expect("read the reference");
    let dir = temp_path("reference", name);
    fs::create_dir(&dir).expect("create a directory for the examples");
    let mut ran = false;
    for block in blocks(&page) {
        if block.info == ["milkybar"] {
            fs::write(dir.join("main.mb"), block.body.join("\n") + "\n")
                .expect("write the example");
            let (exit, output) = run(&dir, "milkybar test main.mb");
            assert_eq!(exit, Some(0), "{name}:{}\n{output}", block.line);
            ran = true;
        }
    }
    assert!(ran, "{name} has no example");
    fs::remove_dir_all(&dir).expect("remove the directory of the examples");
}

fn pages(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).expect("read the directory");
    let paths = entries.map(|entry| entry.expect("read an entry of the directory").path());
    paths
        .flat_map(|path| {
            if path.is_dir() {
                pages(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

#[test]
fn every_example_of_the_library_api_passes_on_both_engines() {
    let pages = pages(&repo_root().join("lib/lang/api"));
    assert!(!pages.is_empty(), "no page has an example");
    let dir = temp_path("api", "examples");
    fs::create_dir(&dir).expect("create a directory for the examples");
    for path in pages {
        let page = fs::read_to_string(&path).expect("read the page");
        let blocks = blocks(&page);
        let [example] = &blocks[..] else {
            panic!("{} has no single example", path.display());
        };
        fs::write(dir.join("main.mb"), example.body.join("\n") + "\n").expect("write the example");
        for command in [
            "milkybar fmt main.mb --check",
            "milkybar test main.mb",
            "milkybar test main.mb --interpreter --fuel 2000000000 --mem 268435456",
        ] {
            let (exit, output) = run(&dir, command);
            assert_eq!(exit, Some(0), "{}: {command}\n{output}", path.display());
        }
    }
    fs::remove_dir_all(&dir).expect("remove the directory of the examples");
}

#[test]
fn every_page_shows_what_its_commands_do() {
    follow_pages("docs/tutorials", |_| ());
}

#[test]
fn every_reference_page_shows_what_its_program_does() {
    follow_pages("docs/reference", copy_programs);
}

#[test]
fn a_line_of_dots_alone_stands_for_any_number_of_lines() {
    let output = ["one", "two (gas 7)", "three"];
    for page in [
        &["one", "two (gas …)", "three"][..],
        &["…", "three"],
        &["one", "…", "three", "…"],
        &["…"],
    ] {
        assert!(lines_match(page, &output), "{page:?}");
    }
    for page in [
        &["one", "three"][..],
        &["…", "two (gas …)"],
        &["one", "…", "two (gas 8)", "…"],
        &["one …", "three"],
        &[],
    ] {
        assert!(!lines_match(page, &output), "{page:?}");
    }
}
