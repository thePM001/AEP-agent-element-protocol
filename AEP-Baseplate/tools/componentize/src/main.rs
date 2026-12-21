//! `baseplate-componentize <core.wasm> <wit-dir> <out.wasm>`
//!
//! Embeds the world `aep:baseplate/app` into a core module and encodes it as a component.

use anyhow::{bail, Context, Result};
use wit_component::{embed_component_metadata, ComponentEncoder, StringEncoding};
use wit_parser::Resolve;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [core, wit_dir, out] = args.as_slice() else {
        bail!("usage: baseplate-componentize <core.wasm> <wit-dir> <out.wasm>");
    };
    let mut module = std::fs::read(core).with_context(|| format!("reading {core}"))?;
    let mut resolve = Resolve::default();
    let (package, _) = resolve
        .push_dir(wit_dir)
        .with_context(|| format!("reading WIT from {wit_dir}"))?;
    let world = resolve.select_world(&[package], Some("app"))?;
    embed_component_metadata(&mut module, &resolve, world, StringEncoding::UTF8)?;
    let component = ComponentEncoder::default()
        .module(&module)?
        .validate(true)
        .encode()?;
    std::fs::write(out, &component).with_context(|| format!("writing {out}"))?;
    println!("{out}: {} bytes", component.len());
    Ok(())
}
