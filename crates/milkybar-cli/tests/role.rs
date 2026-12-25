mod common;
#[path = "role/greenhouse.rs"]
mod greenhouse;
#[path = "role/refusals.rs"]
mod refusals;
#[path = "../../milkybar-role/examples/greenhouse/service.rs"]
mod service;
#[path = "role/transcripts.rs"]
mod transcripts;

use std::fs;
use std::path::{Path, PathBuf};

use common::{repo_root, run_in, temp_path, text};
use milkybar_core::drbg::Sha256CtrDrbg;
use rand_core::RngCore;

const SEED: [u8; 32] = [0x5a; 32];

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = temp_path("role", name);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Builds the protocol of `source`, unless `build` refuses it.
    fn try_build(&self, source: &Path, name: &str) -> Result<PathBuf, String> {
        let out = run_in(
            &repo_root(),
            &[
                "build",
                source.to_str().unwrap(),
                "--out",
                self.path(name).to_str().unwrap(),
            ],
        );
        if !out.status.success() {
            return Err(text(&out));
        }
        let home = fs::read_dir(self.path(name)).unwrap().next().unwrap();
        Ok(home.unwrap().path())
    }

    fn build_example(&self, example: &str) -> PathBuf {
        let source = repo_root().join("examples").join(example);
        self.try_build(&source, &example.replace('/', "-")).unwrap()
    }

    fn build_text(&self, name: &str, program: &str) -> PathBuf {
        let source = self.path(&format!("{name}.mb"));
        fs::write(&source, program).unwrap();
        self.try_build(&source, name).unwrap()
    }
}

/// What `milkybar run` prints of the sessions of a build, and its messages.
fn run_build(build: &Path, sessions: usize, fault: &[&str]) -> (String, String) {
    let seed = format!("0x{}", "5a".repeat(32));
    let sessions = sessions.to_string();
    let mut args = vec!["run", build.to_str().unwrap(), "--full-values"];
    args.extend(["--seed", &seed, "--sessions", &sessions]);
    args.extend(fault);
    let out = run_in(&repo_root(), &args);
    let decoded = |bytes| String::from_utf8(bytes).unwrap();
    (decoded(out.stdout), decoded(out.stderr))
}

fn seeded() -> impl FnMut(&mut [u8]) -> Result<(), String> {
    let mut stream = Sha256CtrDrbg::new(SEED);
    move |buffer| {
        stream.fill_bytes(buffer);
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}
