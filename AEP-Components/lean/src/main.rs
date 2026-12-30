#![forbid(unsafe_code)]

fn main() {
    let code = aep_lean_verify::run(std::env::args().skip(1).collect());
    std::process::exit(code);
}
