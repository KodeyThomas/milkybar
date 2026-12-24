use std::fmt::Write;
use std::path::Path;

use milkybar_lang::preview::{Unformatted, format};
use milkybar_lang::stdlib;
use milkybar_source::scan::scan;

fn formatted(source: &str) -> String {
    format(source).unwrap_or_else(|e| panic!("{e:?}"))
}

fn lays_out(source: &str, expected: &str) {
    assert_eq!(formatted(source), expected);
    assert_eq!(formatted(expected), expected, "a second run");
}

fn statement(source: &str, expected: &str) {
    let within = |s: &str| format!("fn f() {{\n    {s}\n}}\n");
    lays_out(&within(source), &within(expected));
}

fn comments_and_tokens(source: &str) -> Vec<(Vec<&str>, &str)> {
    let mut end = 0;
    let tokens = scan(source).unwrap_or_else(|e| panic!("{e:?}\n{source}"));
    (tokens.iter())
        .map(|token| {
            let gap = &source[end..token.span.start];
            end = token.span.end;
            let lines = gap.split('\n').map(str::trim_ascii);
            (lines.filter(|line| !line.is_empty()).collect(), token.text)
        })
        .collect()
}

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % limit as u64) as usize
    }

    fn space(&mut self) -> &'static str {
        [
            " ", " ", " ", "  ", "\t", "\n", "\r\n", "\n\n\n", "\n      ",
        ][self.below(9)]
    }
}

fn variant(source: &str, random: &mut Random) -> String {
    let mut out = String::with_capacity(2 * source.len());
    let mut end = 0;
    for token in scan(source).unwrap() {
        let gap = &source[end..token.span.start];
        end = token.span.end;
        for comment in gap.split('\n').map(str::trim_ascii) {
            if !comment.is_empty() {
                let _ = writeln!(out, "{}{comment}  ", random.space());
            }
        }
        if random.below(50) == 0 {
            let _ = write!(out, "{}// é \t\r\n", random.space());
        }
        if !gap.is_empty() || random.below(4) == 0 {
            out.push_str(random.space());
        }
        out.push_str(token.text);
    }
    out
}

const CONSTRUCTS: &str = r#"// Every construct whose layout the examples do not show.
import "std/sha256.mb" as sha;

pub type Id = distinct [u8; 32];
type Rows = [Pair<u8, 2>; N];

field Small = 0x11u256;
pub field Big = 0x73u256 by {
    2^32: 5, 3: 2,
    7: 2 by { 2^4: 17 },
} encoding little_endian;

const LABEL: bytes = b"a//b";
table POWERS: [u64; 4] = [
    1, 2,
    4, 8,
];

struct Pair<T, const N: usize> { items: [T; N], id: Id }

pub enum Shape<T> { Empty, Line(u64), Text(bytes, T) }

enum Held {
    Nothing, // no key
    One(Pair<u8, 2>),
}

fn size(s: Shape<bool>, held: Held) -> u64
    ensures match s { Shape::Line(n) => result == n, Shape::Empty => true, Shape::Text(b, t) => t }
{
    let match = 1u64;
    return match s {
        Shape::Empty => 0,
        Shape::Line(n) => match (held) { Held::Nothing => n, Held::One(p) => p.items[0] as u64 },
        // the length
        Shape::Text(b, twice) =>
            len(b) * (twice as u64 + match(1)),
    };
}

pub struct Shares<const N: usize, const T: usize>
    where 1 <= T, T <= N
{
    threshold: secret [u8; T], // read once
    all: [u8; N],
}

fn first<T, const N: usize>(rows: [T; N], at: u64) -> T where N >= 1 {
    return rows[at];
}

fn square(x: u64) -> u64
    requires x <= 100u64
    ensures result <= 10_000u64
{
    return x * x;
}

fn mixed(k: secret bytes, a: bool) -> secret [u8; 32] requires (a) ensures (true) {
    let mut out = [0u8; 32];
    let joined = k[0..4] + b"\x00ab"[1..2] + k[4..len(k)];
    if (a) { out[0] = 1; } else if !a { out[1] = 2; } else {}
    for i in (0)..(8 - 1) {
        { out[i] = first::<u8, 2 * 4>([0; 8], i) >> 1; }
    }
    let big = Pair { items: [1u8, 2], id: Id(out) }.items[0] as u64 < 5;
    assert big
        && joined[0] == -1i8 as u8;
    return sha::hash(
        joined,
        [
            out, // the last block
            out,
        ]
    );
}

property bounded(x: u8, y: i8) where x <= 15u8 && y != -1 { assert (x | 1) <= 15; }

property random_input(x: u8) {
    assert random(u8) == x;
}

protocol Exchange {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    group H = Ristretto255;
    role Alice { secret a = random(Scalar); }
    role Bob { knows Alice.id; }

    step send {
        Alice {
            // Sent as 32 bytes.
            let A = a * G + -H;
        }
        Alice -> Bob: A;
    }

    verify Bob {}
    verify { assert Alice.A == Bob.A; }
}

test "the square of ten" {
    assert(square(10) == 100);
}
"#;

fn modules() -> Vec<(String, String)> {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/unified");
    let mut found: Vec<_> = (stdlib::FILES.iter())
        .map(|(name, source)| ((*name).to_string(), (*source).to_string()))
        .collect();
    for entry in std::fs::read_dir(examples).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "mb") {
            let source = std::fs::read_to_string(&path).unwrap();
            found.push((path.display().to_string(), source));
        }
    }
    found.sort();
    assert!(found.len() > stdlib::FILES.len());
    found
}

fn holds_the_programs(heading: &str, names: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap();
    let specification = read("docs/single-language/SPEC.md");
    let (_, section) = (specification.split_once(&format!("### {heading}\n"))).unwrap();
    let (section, _) = section.split_once("\n## ").unwrap();
    let blocks = section.split("```milkybar\n").skip(1);
    let programs: Vec<_> = blocks.map(|b| b.split_once("```").unwrap().0).collect();
    assert_eq!(programs.len(), names.len());
    for (name, program) in names.iter().zip(programs) {
        let example = read(&format!("examples/unified/{name}.mb"));
        assert!(example.starts_with(program), "{name}");
    }
}

#[test]
fn m26_the_examples_hold_the_programs_of_the_specification() {
    holds_the_programs(
        "Three complete programs",
        &["schnorr", "ring_lwe", "pairing"],
    );
}

#[test]
fn h14_the_examples_hold_the_worked_programs_of_the_specification() {
    holds_the_programs(
        "Worked program: threshold reconstruction",
        &["reconstruct", "commit_reveal"],
    );
}

#[test]
fn d7_1_every_token_keeps_its_spelling() {
    for (source, expected) in [
        ("return a - -1 ;", "return a - -1;"),
        ("return a- - - b;", "return a - --b;"),
        ("return a>>1;", "return a >> 1;"),
        (
            "return x as UInt<2*B> >>1<y as Int<(N+1)*256>;",
            "return x as UInt<2 * B> >> 1 < y as Int<(N + 1) * 256>;",
        ),
        (
            "let x:UInt<512> =1000000000000000000000000000000000000000000000000000000000000000000000000000007;",
            "let x: UInt<512> = 1000000000000000000000000000000000000000000000000000000000000000000000000000007;",
        ),
        ("let x:[ [u8;2] ;2 ]=y;", "let x: [[u8; 2]; 2] = y;"),
        ("let x = g ::< N+1 > (x);", "let x = g::<N + 1>(x);"),
        ("return 0x0Au8+1_000 ;", "return 0x0Au8 + 1_000;"),
        ("return( (x) );", "return ((x));"),
        ("assert(a|b)==c;", "assert (a | b) == c;"),
        ("assert (a|b) ;", "assert(a | b);"),
        ("assert ok;", "assert ok;"),
        ("let x:P<Q<3>>=y;", "let x: P<Q<3>> = y;"),
        ("let x:P<Q<3> > =y;", "let x: P<Q<3> > = y;"),
        ("let x:P<3>=y;", "let x: P<3>= y;"),
        (
            "return f ::<P<Q<3>>>( x )>>1;",
            "return f::<P<Q<3>>>(x) >> 1;",
        ),
        (
            "return x as u8<y&&z>= !w;",
            "return x as u8 < y && z >= !w;",
        ),
    ] {
        statement(source, expected);
    }
    lays_out(
        "enum E{A,B( u8 ,[u8;2] ),}fn f(e:E)->u8{return match e{E::A=>-1,E::B(x,y)=>x>>y[0],};}",
        "enum E { A, B(u8, [u8; 2]), }
fn f(e: E) -> u8 { return match e { E::A => -1, E::B(x, y) => x >> y[0], }; }
",
    );
    statement(
        "return match(x){E::A=>1,\nE::B=>match(2)};",
        "return match (x) {\n        E::A => 1,\n        E::B => match(2)\n    };",
    );
    lays_out("import\t\"a//b.mb\"as m ;", "import \"a//b.mb\" as m;\n");
}

#[test]
fn d7_2_formatting_keeps_the_content_and_settles_at_once() {
    let mut modules = modules();
    modules.push(("constructs".to_string(), CONSTRUCTS.to_string()));
    let mut random = Random(7);
    for (name, source) in &modules {
        let once = formatted(source);
        assert!(
            comments_and_tokens(source) == comments_and_tokens(&once),
            "{name}: the content"
        );
        assert!(formatted(&once) == once, "{name}: a second run");
        let seeds = if source.len() < 20_000 { 100 } else { 4 };
        for seed in 0..seeds {
            let variant = variant(source, &mut random);
            let once = formatted(&variant);
            assert!(
                comments_and_tokens(&variant) == comments_and_tokens(&once),
                "{name}: variant {seed}"
            );
            assert!(formatted(&once) == once, "{name}: variant {seed} twice");
        }
    }
}

#[test]
fn d7_2_lost_indentation_is_restored() {
    let mut modules = modules();
    modules.push(("constructs".to_string(), CONSTRUCTS.to_string()));
    let mut random = Random(11);
    for (name, source) in &modules {
        let once = formatted(source);
        let mut shifted = String::with_capacity(source.len());
        for line in once.lines() {
            let _ = writeln!(shifted, "{:1$}{2}", "", random.below(12), line.trim_start());
        }
        assert!(formatted(&shifted) == once, "{name}");
    }
}

#[test]
fn every_construct_has_its_layout() {
    lays_out(CONSTRUCTS, CONSTRUCTS);
    lays_out(
        "fn  fee( amount:u64,rate : u16 )->u64{\nreturn amount*( rate as u64 )/10_000 ;}",
        "fn fee(amount: u64, rate: u16) -> u64 {\n    return amount * (rate as u64) / 10_000;\n}\n",
    );
    lays_out(
        "protocol P{role A{\n\n\n}role B{ }step s{A{let x=true;}\n\n\nA->B :x ;}}",
        "protocol P {
    role A {}
    role B {}
    step s {
        A { let x = true; }

        A -> B: x;
    }
}
",
    );
    lays_out(
        "fn f(a: u8,\nb: u8) requires g(\na\n) { return; }",
        "fn f(a: u8,
    b: u8) requires g(
        a
    )
{ return; }
",
    );
    lays_out(
        "fn f() {\nif a\n{ x = 1; }\n\nelse\n{\nx = P\n{\n\na: 1,\n\n}; } }",
        "fn f() {
    if a { x = 1; } else {
        x = P
            {
                a: 1,
            };
    }
}
",
    );
    for empty in ["", " \n\n", "\r\n"] {
        assert_eq!(formatted(empty), "");
    }
}

#[test]
fn traits_and_implementations_are_laid_out_like_blocks() {
    lays_out(
        "pub   trait A :b::Ring+Equal{type  X:Module< Scalar:Field >+Y<Z=u8> ; const N:usize ;
fn f( a:Self )->[ u8;Self::N ] ;}
pub  opaque   struct  S< T :Module<Scalar:Field>>{ x:T }
impl  < T : Module < Scalar : Field >,const N:usize>  A  for  S < T >where N>=1{ type X=T ;
const N:usize=2*3 ; pub fn f( a:Self )->[ u8;Self::N ]{ return [ 0;Self::N ] ; } }
impl S<u8>{}
",
        "pub trait A: b::Ring + Equal {
    type X: Module<Scalar: Field> + Y<Z = u8>;
    const N: usize;
    fn f(a: Self) -> [u8; Self::N];
}
pub opaque struct S<T: Module<Scalar: Field>> { x: T }
impl<T: Module<Scalar: Field>, const N: usize> A for S<T> where N >= 1 {
    type X = T;
    const N: usize = 2 * 3;
    pub fn f(a: Self) -> [u8; Self::N] { return [0; Self::N]; }
}
impl S<u8> {}
",
    );
}

#[test]
fn a_release_is_laid_out_as_a_send() {
    lays_out(
        "protocol P{role A{secret x=random(u8);let reveal=1u8;}role B{}
            step s{reveal  A->B:x;A -> B :reveal; // kept
            }}",
        "protocol P {
    role A { secret x = random(u8); let reveal = 1u8; }
    role B {}
    step s {
        reveal A -> B: x;
        A -> B: reveal; // kept
    }
}
",
    );
}

#[test]
fn a_threat_and_goals_have_their_layout() {
    lays_out(
        "protocol P{role A{let x=true;}role B{knows A.x;}verify A{}threat{sessions A=2,B=2 ;
            network   active;leak A . x;}goal secrecy A . x;
            goal agreement A accepts   with B on{x,x}non_injective;goal soundness A accepts=>knows B.x;
            goal never{A.x==B.x};}",
        "protocol P {
    role A { let x = true; }
    role B { knows A.x; }
    verify A {}
    threat {
        sessions A = 2, B = 2;
        network active;
        leak A.x;
    }
    goal secrecy A.x;
    goal agreement A accepts with B on { x, x } non_injective;
    goal soundness A accepts => knows B.x;
    goal never { A.x == B.x };
}
",
    );
}

#[test]
fn a_handler_is_laid_out_as_a_function() {
    lays_out(
        "protocol P{role A{state   public n:u8=0;on receive (m:u8)from B{set n=m;
            if m==1{send(n)to B;}send [n ;2] to   B;}on   timeout{}}role B{}}",
        "protocol P {
    role A {
        state public n: u8 = 0;
        on receive(m: u8) from B {
            set n = m;
            if m == 1 { send (n) to B; }
            send [n; 2] to B;
        }
        on timeout {}
    }
    role B {}
}
",
    );
}

#[test]
fn a_word_is_a_keyword_only_in_its_place() {
    statement("if(a){}", "if (a) {}");
    statement("let x=if(a)+where [0];", "let x = if(a) + where[0];");
    statement(
        "let secret:secret [u8;1]=secret [0];",
        "let secret: secret [u8; 1] = secret[0];",
    );
    statement("requires (x);", "requires(x);");
}

#[test]
fn d7_7_comments_keep_their_place_and_text() {
    lays_out(
        "\r\n// é  \r\nfn f(a: u8) {// opens \t\r\n\r\n\r\n    return g(a,   // the é\r\n// next\r\na);// done\r\n  // last\r\n}//end",
        "// é
fn f(a: u8) { // opens

    return g(a, // the é
        // next
        a); // done
// last
} //end
",
    );
    assert!(matches!(format("// a\rb\n"), Err(Unformatted::Unparsed(_))));
}

#[test]
fn d7_8_a_block_stays_on_a_line_of_at_most_100_characters() {
    let line = |width: usize| {
        let rest = "test \"é\" { let x = ; assert x == x; }".chars().count();
        format!(
            "test \"é\" {{ let x = {}; assert x == x; }}",
            "y".repeat(width - rest)
        )
    };
    let (fits, wide) = (line(100), line(101));
    assert_eq!(fits.chars().count(), 100);
    lays_out(&fits, &format!("{fits}\n"));
    let value = "y".repeat(wide.matches('y').count());
    lays_out(
        &wide,
        &format!("test \"é\" {{\n    let x = {value};\n    assert x == x;\n}}\n"),
    );

    let commented = format!("{} // c", line(95));
    lays_out(&commented, &format!("{commented}\n"));
    let commented = format!("{} // c", line(96));
    assert!(formatted(&commented).starts_with("test \"é\" {\n"));

    let branches = |value: &str| format!("if a {{ x = 1; }} else {{ x = {value}; }}");
    let wide = "y".repeat(80);
    statement(&branches("2"), &branches("2"));
    statement(
        &branches(&wide),
        &format!("if a {{ x = 1; }} else {{\n        x = {wide};\n    }}"),
    );
}
