use std::time::Instant;

fn enabled() -> bool {
    std::env::var_os("MILKYBAR_TIMING").is_some_and(|v| v != "0")
}

pub fn phase(label: &str, started: Instant) {
    if enabled() {
        eprintln!("timing {label} {} ms", started.elapsed().as_millis());
    }
}

pub fn work_counts() {
    if enabled() {
        eprintln!("count line-tables {}", crate::exec::line_tables_built());
        eprintln!(
            "count reachability-traversals {}",
            milkybar_lower::reachability_traversals()
        );
        eprintln!(
            "count primitive-scans {}",
            milkybar_lower::primitive_scans()
        );
        eprintln!("count artifact-passes {}", milkybar_vm::artifact_passes());
    }
}
