#![forbid(unsafe_code)]
use aep_nodelet_ext::nodelet_main;
use aep_nodelet_macros::aep_tool;

#[aep_tool(description = "Greet a caller safely", states = "ready")]
fn greet(name: String) -> String {
    format!("Hello, {name}!")
}

nodelet_main!("com.example.hello", tools: [greet_tool_registration()]);
