use milkybar_lang::compile;
use milkybar_lang::ir::Program;

pub fn compile_ok(source: &str) -> Program {
    compile(source).unwrap_or_else(|diagnostics| {
        let rendered: Vec<String> = diagnostics
            .iter()
            .map(|diagnostic| diagnostic.render("<test>", source))
            .collect();
        panic!("compile failed:\n{}", rendered.join("\n"))
    })
}
