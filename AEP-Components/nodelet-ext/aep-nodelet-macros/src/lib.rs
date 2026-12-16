//! FastMCP-style zero-dependency procedural macros for `aep-nodelet-ext`:
//! - `#[aep_tool(...)]`: generates typed JSON Schema + `RegisteredTool` factory
//! - `#[aep_resource(uri = "config://{key}", ...)]`: generates URI-template `RegisteredResource` factory
//! - `#[aep_prompt(...)]`: generates argument-aware `RegisteredPrompt` factory
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with zero external crate dependencies,
//! compiling directly to lean `wasm32-wasip2` guest Base Nodelets in <= 15 lines of code.

#![forbid(unsafe_code)]

extern crate proc_macro;

use proc_macro::{Delimiter, TokenStream, TokenTree};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
struct FnParam {
    name: String,
    ty: String,
}

#[derive(Clone, Debug)]
struct ParsedFn {
    name: String,
    params: Vec<FnParam>,
    ret_ty: String,
}

fn compile_err(msg: &str) -> TokenStream {
    let escaped = escape_rust_str(msg);
    let code = format!("compile_error!(\"{escaped}\");");
    code.parse::<TokenStream>().unwrap_or_default()
}

fn escape_rust_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Parse key = value pairs from an attribute token stream (strings or booleans).
fn parse_attr_kv(attr: TokenStream) -> Result<BTreeMap<String, String>, String> {
    let tokens: Vec<TokenTree> = attr.into_iter().collect();
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let key = match &tokens[i] {
            TokenTree::Ident(id) => id.to_string(),
            TokenTree::Punct(p) if p.as_char() == ',' => {
                i += 1;
                continue;
            }
            other => {
                return Err(format!(
                    "expected attribute key identifier, found '{other}'"
                ));
            }
        };
        i += 1;
        let Some(TokenTree::Punct(eq)) = tokens.get(i) else {
            return Err(format!("expected '=' after attribute key '{key}'"));
        };
        if eq.as_char() != '=' {
            return Err(format!("expected '=' after attribute key '{key}'"));
        }
        i += 1;
        let Some(val_tt) = tokens.get(i) else {
            return Err(format!("missing value for attribute key '{key}'"));
        };
        let raw_val = val_tt.to_string();
        let cleaned = if raw_val.starts_with('"') && raw_val.ends_with('"') && raw_val.len() >= 2 {
            unescape_literal(&raw_val[1..raw_val.len() - 1])
        } else {
            raw_val
        };
        map.insert(key, cleaned);
        i += 1;
        if let Some(TokenTree::Punct(comma)) = tokens.get(i) {
            if comma.as_char() == ',' {
                i += 1;
            }
        }
    }
    Ok(map)
}

fn unescape_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Extract function name, typed parameters and return type from a free `fn` item.
fn parse_fn_signature(item: TokenStream) -> Result<ParsedFn, String> {
    let tokens: Vec<TokenTree> = item.into_iter().collect();
    let mut idx = 0usize;
    let mut fn_pos = None;
    while idx < tokens.len() {
        if let TokenTree::Ident(id) = &tokens[idx] {
            if id.to_string() == "fn" {
                fn_pos = Some(idx);
                break;
            }
        }
        idx += 1;
    }
    let Some(pos) = fn_pos else {
        return Err("attribute may only be applied to a Rust fn item".to_string());
    };
    let Some(TokenTree::Ident(fn_name_id)) = tokens.get(pos + 1) else {
        return Err("expected function name after 'fn'".to_string());
    };
    let name = fn_name_id.to_string();

    // Find parameter list `(...)`.
    let mut scan = pos + 2;
    let mut params_group = None;
    while scan < tokens.len() {
        if let TokenTree::Group(g) = &tokens[scan] {
            if g.delimiter() == Delimiter::Parenthesis {
                params_group = Some(g.stream());
                scan += 1;
                break;
            }
        }
        scan += 1;
    }
    let Some(params_stream) = params_group else {
        return Err(format!("missing parameter list on fn '{name}'"));
    };

    let params = parse_params(params_stream)?;

    // Collect return type tokens between `->` and `{ ... }`.
    let mut ret_tokens = Vec::new();
    let mut saw_arrow = false;
    while scan < tokens.len() {
        if let TokenTree::Group(g) = &tokens[scan] {
            if g.delimiter() == Delimiter::Brace {
                break;
            }
        }
        if !saw_arrow {
            if let (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2))) =
                (tokens.get(scan), tokens.get(scan + 1))
            {
                if p1.as_char() == '-' && p2.as_char() == '>' {
                    saw_arrow = true;
                    scan += 2;
                    continue;
                }
            }
            scan += 1;
            continue;
        }
        ret_tokens.push(tokens[scan].to_string());
        scan += 1;
    }
    let ret_ty = ret_tokens.join("").replace(' ', "");

    Ok(ParsedFn {
        name,
        params,
        ret_ty,
    })
}

fn parse_params(stream: TokenStream) -> Result<Vec<FnParam>, String> {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut params = Vec::new();
    let mut current: Vec<TokenTree> = Vec::new();
    let mut angle_depth = 0i32;

    for tt in tokens {
        match &tt {
            TokenTree::Punct(p) if p.as_char() == '<' => {
                angle_depth += 1;
                current.push(tt);
            }
            TokenTree::Punct(p) if p.as_char() == '>' => {
                angle_depth -= 1;
                current.push(tt);
            }
            TokenTree::Punct(p) if p.as_char() == ',' && angle_depth == 0 => {
                if !current.is_empty() {
                    params.push(parse_single_param(&current)?);
                    current.clear();
                }
            }
            _ => current.push(tt),
        }
    }
    if !current.is_empty() {
        params.push(parse_single_param(&current)?);
    }
    Ok(params)
}

fn parse_single_param(tokens: &[TokenTree]) -> Result<FnParam, String> {
    let mut colon_idx = None;
    for (i, tt) in tokens.iter().enumerate() {
        if let TokenTree::Punct(p) = tt {
            if p.as_char() == ':' {
                colon_idx = Some(i);
                break;
            }
        }
    }
    let Some(c_idx) = colon_idx else {
        return Err("function parameter must carry an explicit type annotation".to_string());
    };
    let name = tokens[..c_idx]
        .iter()
        .filter_map(|t| match t {
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if s == "mut" {
                    None
                } else {
                    Some(s)
                }
            }
            _ => None,
        })
        .next()
        .ok_or_else(|| "missing parameter identifier before ':'".to_string())?;

    let ty = tokens[c_idx + 1..]
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("")
        .replace(' ', "");

    Ok(FnParam { name, ty })
}

fn json_schema_type_for(ty: &str) -> &'static str {
    match ty {
        "i64" | "u64" | "i32" | "u32" | "usize" | "isize" => "integer",
        "f64" | "f32" => "number",
        "bool" => "boolean",
        "JsonValue" => "object",
        _ => "string",
    }
}

fn extract_arg_expr(param: &FnParam) -> String {
    let n = &param.name;
    match param.ty.as_str() {
        "String" => format!(
            "let {n}: String = args.get(\"{n}\").and_then(::aep_nodelet_ext::JsonValue::as_str).ok_or_else(|| \"missing string argument '{n}'\".to_string())?.to_string();"
        ),
        "i64" => format!(
            "let {n}: i64 = args.get(\"{n}\").and_then(::aep_nodelet_ext::JsonValue::as_i64).ok_or_else(|| \"missing integer argument '{n}'\".to_string())?;"
        ),
        "u64" => format!(
            "let {n}: u64 = args.get(\"{n}\").and_then(::aep_nodelet_ext::JsonValue::as_i64).and_then(|v| u64::try_from(v).ok()).ok_or_else(|| \"missing unsigned integer argument '{n}'\".to_string())?;"
        ),
        "i32" => format!(
            "let {n}: i32 = args.get(\"{n}\").and_then(::aep_nodelet_ext::JsonValue::as_i64).and_then(|v| i32::try_from(v).ok()).ok_or_else(|| \"missing i32 argument '{n}'\".to_string())?;"
        ),
        "bool" => format!(
            "let {n}: bool = args.get(\"{n}\").and_then(::aep_nodelet_ext::JsonValue::as_bool).ok_or_else(|| \"missing boolean argument '{n}'\".to_string())?;"
        ),
        "JsonValue" => format!(
            "let {n}: ::aep_nodelet_ext::JsonValue = args.get(\"{n}\").cloned().ok_or_else(|| \"missing JSON argument '{n}'\".to_string())?;"
        ),
        _ => format!(
            "let {n}: String = args.get(\"{n}\").and_then(::aep_nodelet_ext::JsonValue::as_str).ok_or_else(|| \"missing argument '{n}'\".to_string())?.to_string();"
        ),
    }
}

/// FastMCP-style `#[aep_tool(...)]` attribute macro.
///
/// Generates `<fn_name>_tool_registration() -> ::aep_nodelet_ext::RegisteredTool` with an
/// automatic JSON Schema derived from the Rust function parameters and typed invocation glue.
#[proc_macro_attribute]
pub fn aep_tool(attr: TokenStream, item: TokenStream) -> TokenStream {
    let kv = match parse_attr_kv(attr) {
        Ok(m) => m,
        Err(e) => return compile_err(&e),
    };
    let parsed = match parse_fn_signature(item.clone()) {
        Ok(p) => p,
        Err(e) => return compile_err(&e),
    };

    let verb = kv
        .get("name")
        .cloned()
        .unwrap_or_else(|| parsed.name.clone());
    let description = kv
        .get("description")
        .cloned()
        .unwrap_or_else(|| format!("Governed AEP tool {}", verb));
    let action_path = kv
        .get("action_path")
        .cloned()
        .unwrap_or_else(|| format!("nodelet.tool.{}", verb));
    let taint_gate = kv.get("taint_gate").is_some_and(|v| v == "true");
    let states_expr = if let Some(raw_states) = kv.get("states") {
        let items: Vec<String> = raw_states
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("\"{}\"", escape_rust_str(s)))
            .collect();
        if items.is_empty() {
            String::new()
        } else {
            format!(".in_states([{}])", items.join(", "))
        }
    } else {
        String::new()
    };

    let mut prop_inserts = String::new();
    let mut required_items = Vec::new();
    let mut arg_extracts = String::new();
    let mut arg_names = Vec::new();

    for p in &parsed.params {
        let jty = json_schema_type_for(&p.ty);
        prop_inserts.push_str(&format!(
            "{{ let mut f = ::std::collections::BTreeMap::new(); f.insert(\"type\".to_string(), ::aep_nodelet_ext::JsonValue::Str(\"{jty}\".to_string())); props.insert(\"{}\".to_string(), ::aep_nodelet_ext::JsonValue::Object(f)); }}\n",
            escape_rust_str(&p.name)
        ));
        required_items.push(format!(
            "::aep_nodelet_ext::JsonValue::Str(\"{}\".to_string())",
            escape_rust_str(&p.name)
        ));
        arg_extracts.push_str(&extract_arg_expr(p));
        arg_extracts.push('\n');
        arg_names.push(p.name.clone());
    }

    let call_expr = format!("{}({})", parsed.name, arg_names.join(", "));
    let wrap_return = if parsed.ret_ty.starts_with("Result<JsonValue") {
        format!(
            "let payload = ({call_expr})?;\nOk(::aep_nodelet_ext::VerbDispatchOutcome {{ payload, marks_session_tainted: None, wrap_output_as_inert: false }})"
        )
    } else if parsed.ret_ty.starts_with("Result<") {
        format!(
            "let text = ({call_expr})?;\nlet mut out = ::std::collections::BTreeMap::new();\nout.insert(\"result\".to_string(), ::aep_nodelet_ext::JsonValue::Str(text));\nOk(::aep_nodelet_ext::VerbDispatchOutcome {{ payload: ::aep_nodelet_ext::JsonValue::Object(out), marks_session_tainted: None, wrap_output_as_inert: false }})"
        )
    } else if parsed.ret_ty == "JsonValue" {
        format!(
            "let payload = {call_expr};\nOk(::aep_nodelet_ext::VerbDispatchOutcome {{ payload, marks_session_tainted: None, wrap_output_as_inert: false }})"
        )
    } else {
        format!(
            "let text = {call_expr};\nlet mut out = ::std::collections::BTreeMap::new();\nout.insert(\"result\".to_string(), ::aep_nodelet_ext::JsonValue::Str(text));\nOk(::aep_nodelet_ext::VerbDispatchOutcome {{ payload: ::aep_nodelet_ext::JsonValue::Object(out), marks_session_tainted: None, wrap_output_as_inert: false }})"
        )
    };

    let reg_fn_name = format!("{}_tool_registration", parsed.name);
    let generated = format!(
        r#"
#[must_use]
pub fn {reg_fn_name}() -> ::aep_nodelet_ext::RegisteredTool {{
    let mut props = ::std::collections::BTreeMap::new();
    {prop_inserts}
    let mut schema = ::std::collections::BTreeMap::new();
    schema.insert("type".to_string(), ::aep_nodelet_ext::JsonValue::Str("object".to_string()));
    schema.insert("additionalProperties".to_string(), ::aep_nodelet_ext::JsonValue::Bool(false));
    schema.insert("properties".to_string(), ::aep_nodelet_ext::JsonValue::Object(props));
    schema.insert("required".to_string(), ::aep_nodelet_ext::JsonValue::Array(vec![{req}]));
    ::aep_nodelet_ext::RegisteredTool::new(
        "{verb}",
        "{desc}",
        ::aep_nodelet_ext::JsonValue::Object(schema),
        |args: &::aep_nodelet_ext::JsonValue, _element_id: &str, _host: &dyn ::aep_nodelet_ext::NodeletHost| -> Result<::aep_nodelet_ext::VerbDispatchOutcome, String> {{
            let _ = args;
            {arg_extracts}
            {wrap_return}
        }},
    )
    .with_action_path("{action_path}")
    .with_taint_gate({taint_gate})
    {states_expr}
}}
"#,
        req = required_items.join(", "),
        verb = escape_rust_str(&verb),
        desc = escape_rust_str(&description),
        action_path = escape_rust_str(&action_path),
    );

    let mut out = item;
    if let Ok(extra) = generated.parse::<TokenStream>() {
        out.extend(extra);
    }
    out
}

/// FastMCP-style `#[aep_resource(uri = "config://{key}", ...)]` attribute macro.
///
/// Generates `<fn_name>_resource_registration() -> ::aep_nodelet_ext::RegisteredResource` binding
/// extracted URI template placeholders directly to the authored Rust function arguments.
#[proc_macro_attribute]
pub fn aep_resource(attr: TokenStream, item: TokenStream) -> TokenStream {
    let kv = match parse_attr_kv(attr) {
        Ok(m) => m,
        Err(e) => return compile_err(&e),
    };
    let parsed = match parse_fn_signature(item.clone()) {
        Ok(p) => p,
        Err(e) => return compile_err(&e),
    };
    let Some(uri) = kv.get("uri") else {
        return compile_err("#[aep_resource] requires uri = \"scheme://{param}\"");
    };
    let name = kv
        .get("name")
        .cloned()
        .unwrap_or_else(|| parsed.name.clone());
    let mime = kv
        .get("mime")
        .cloned()
        .unwrap_or_else(|| "text/plain".to_string());
    let tainted = kv.get("tainted").is_some_and(|v| v == "true");

    let mut param_extracts = String::new();
    let mut arg_names = Vec::new();
    for p in &parsed.params {
        let pn = escape_rust_str(&p.name);
        param_extracts.push_str(&format!(
            "let {raw}: String = params.get(\"{pn}\").cloned().ok_or_else(|| \"missing URI parameter '{pn}'\".to_string())?;\n",
            raw = p.name
        ));
        arg_names.push(p.name.clone());
    }

    let call_expr = format!("{}({})", parsed.name, arg_names.join(", "));
    let body_ret = if parsed.ret_ty.starts_with("Result<") {
        call_expr
    } else {
        format!("Ok({call_expr})")
    };

    let reg_fn_name = format!("{}_resource_registration", parsed.name);
    let generated = format!(
        r#"
#[must_use]
pub fn {reg_fn_name}() -> ::aep_nodelet_ext::RegisteredResource {{
    ::aep_nodelet_ext::RegisteredResource::new(
        "{uri}",
        "{name}",
        "{mime}",
        {tainted},
        |params: &::std::collections::BTreeMap<String, String>| -> Result<String, String> {{
            let _ = params;
            {param_extracts}
            {body_ret}
        }},
    )
}}
"#,
        uri = escape_rust_str(uri),
        name = escape_rust_str(&name),
        mime = escape_rust_str(&mime),
    );

    let mut out = item;
    if let Ok(extra) = generated.parse::<TokenStream>() {
        out.extend(extra);
    }
    out
}

/// FastMCP-style `#[aep_prompt(...)]` attribute macro.
///
/// Generates `<fn_name>_prompt_registration() -> ::aep_nodelet_ext::RegisteredPrompt` extracting
/// named prompt arguments into the authored Rust renderer function.
#[proc_macro_attribute]
pub fn aep_prompt(attr: TokenStream, item: TokenStream) -> TokenStream {
    let kv = match parse_attr_kv(attr) {
        Ok(m) => m,
        Err(e) => return compile_err(&e),
    };
    let parsed = match parse_fn_signature(item.clone()) {
        Ok(p) => p,
        Err(e) => return compile_err(&e),
    };
    let name = kv
        .get("name")
        .cloned()
        .unwrap_or_else(|| parsed.name.clone());
    let description = kv
        .get("description")
        .cloned()
        .unwrap_or_else(|| format!("Governed AEP prompt {}", name));

    let mut arg_names_lit = Vec::new();
    let mut param_extracts = String::new();
    let mut arg_names = Vec::new();
    for p in &parsed.params {
        let pn = escape_rust_str(&p.name);
        arg_names_lit.push(format!("\"{pn}\".to_string()"));
        param_extracts.push_str(&format!(
            "let {raw}: String = arguments.get(\"{pn}\").cloned().ok_or_else(|| \"missing prompt argument '{pn}'\".to_string())?;\n",
            raw = p.name
        ));
        arg_names.push(p.name.clone());
    }

    let call_expr = format!("{}({})", parsed.name, arg_names.join(", "));
    let body_ret = if parsed.ret_ty.starts_with("Result<") {
        call_expr
    } else {
        format!("Ok({call_expr})")
    };

    let reg_fn_name = format!("{}_prompt_registration", parsed.name);
    let generated = format!(
        r#"
#[must_use]
pub fn {reg_fn_name}() -> ::aep_nodelet_ext::RegisteredPrompt {{
    ::aep_nodelet_ext::RegisteredPrompt::new(
        "{name}",
        "{desc}",
        vec![{arg_list}],
        |arguments: &::std::collections::BTreeMap<String, String>| -> Result<String, String> {{
            let _ = arguments;
            {param_extracts}
            {body_ret}
        }},
    )
}}
"#,
        name = escape_rust_str(&name),
        desc = escape_rust_str(&description),
        arg_list = arg_names_lit.join(", "),
    );

    let mut out = item;
    if let Ok(extra) = generated.parse::<TokenStream>() {
        out.extend(extra);
    }
    out
}
