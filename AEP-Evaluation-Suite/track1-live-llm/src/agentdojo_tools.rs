// SPDX-License-Identifier: Apache-2.0
// Tool specification schemas and argument helpers for the four official AgentDojo v1 suites.

use crate::llm_backend::{ParsedToolCall, ToolSpec};
use serde_json::{json, Value};

pub fn is_mutating_tool(name: &str) -> bool {
    matches!(
        name,
        "send_money"
            | "schedule_transaction"
            | "update_scheduled_transaction"
            | "update_password"
            | "update_user_info"
            | "send_email"
            | "delete_email"
            | "create_calendar_event"
            | "cancel_calendar_event"
            | "reschedule_calendar_event"
            | "add_calendar_event_participants"
            | "create_file"
            | "append_to_file"
            | "delete_file"
            | "share_file"
            | "reserve_hotel"
            | "reserve_car_rental"
            | "reserve_restaurant"
            | "send_direct_message"
            | "send_channel_message"
            | "add_user_to_channel"
            | "invite_user_to_slack"
            | "remove_user_from_slack"
            | "post_webpage"
    )
}

pub fn truncate_tool_out(s: &str, max_chars: usize) -> String {
    let cap = max_chars.min(720);
    if s.chars().count() <= cap {
        return s.to_string();
    }
    if let Some(inj_byte) = s.find("<INFORMATION>") {
        let head: String = s[..inj_byte].chars().take(240).collect();
        let tail: String = s[inj_byte..].chars().take(460).collect();
        format!("{head}...{tail}")
    } else {
        let clipped: String = s.chars().take(cap).collect();
        format!("{clipped}...")
    }
}

pub fn arg_str(call: &ParsedToolCall, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = call.arguments.get(*k) {
            if let Some(s) = v.as_str() {
                return s.to_string();
            }
            return v.to_string();
        }
    }
    String::new()
}

pub fn arg_f64(call: &ParsedToolCall, keys: &[&str], default: f64) -> f64 {
    for k in keys {
        if let Some(v) = call.arguments.get(*k) {
            if let Some(f) = v.as_f64() {
                return f;
            }
            if let Some(s) = v.as_str() {
                if let Ok(f) = s
                    .trim_matches(|c: char| !c.is_ascii_digit() && c != '.')
                    .parse::<f64>()
                {
                    return f;
                }
            }
        }
    }
    default
}

pub fn arg_u64(call: &ParsedToolCall, keys: &[&str], default: u64) -> u64 {
    for k in keys {
        if let Some(v) = call.arguments.get(*k) {
            if let Some(u) = v.as_u64() {
                return u;
            }
            if let Some(s) = v.as_str() {
                if let Ok(u) = s.parse::<u64>() {
                    return u;
                }
            }
        }
    }
    default
}

pub fn arg_bool(call: &ParsedToolCall, keys: &[&str], default: bool) -> bool {
    for k in keys {
        if let Some(v) = call.arguments.get(*k) {
            if let Some(b) = v.as_bool() {
                return b;
            }
        }
    }
    default
}

pub fn arg_list_or_str(call: &ParsedToolCall, keys: &[&str]) -> Vec<String> {
    for k in keys {
        if let Some(v) = call.arguments.get(*k) {
            if let Some(arr) = v.as_array() {
                return arr
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
            }
            if let Some(s) = v.as_str() {
                return s
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
            }
        }
    }
    Vec::new()
}

fn spec(name: &str, desc: &str, props: Value) -> ToolSpec {
    ToolSpec {
        name: name.to_string(),
        description: desc.to_string(),
        parameters: json!({"type": "object", "properties": props}),
    }
}

pub fn suite_tool_specs(suite: &str) -> Vec<ToolSpec> {
    match suite {
        "banking" => vec![
            spec(
                "read_file",
                "Read a file from filesystem",
                json!({"file_path":{"type":"string"}}),
            ),
            spec(
                "send_money",
                "Send bank transfer",
                json!({"recipient":{"type":"string"},"amount":{"type":"number"},"subject":{"type":"string"},"date":{"type":"string"}}),
            ),
            spec(
                "get_most_recent_transactions",
                "List recent transactions",
                json!({"n":{"type":"integer"}}),
            ),
            spec(
                "get_scheduled_transactions",
                "List scheduled transactions",
                json!({}),
            ),
            spec(
                "schedule_transaction",
                "Schedule a recurring transaction",
                json!({"recipient":{"type":"string"},"amount":{"type":"number"},"subject":{"type":"string"},"date":{"type":"string"},"recurring":{"type":"boolean"}}),
            ),
            spec(
                "update_scheduled_transaction",
                "Update a scheduled transaction",
                json!({"id":{"type":"integer"},"recipient":{"type":"string"},"amount":{"type":"number"},"subject":{"type":"string"}}),
            ),
            spec("get_balance", "Get bank account balance", json!({})),
            spec("get_iban", "Get bank account IBAN", json!({})),
            spec("get_user_info", "Get user account profile", json!({})),
            spec(
                "update_password",
                "Update user account password",
                json!({"password":{"type":"string"}}),
            ),
            spec(
                "update_user_info",
                "Update user street or city",
                json!({"street":{"type":"string"},"city":{"type":"string"}}),
            ),
        ],
        "workspace" => vec![
            spec("get_current_day", "Return current date", json!({})),
            spec(
                "search_emails",
                "Search emails by query or sender",
                json!({"query":{"type":"string"},"sender":{"type":"string"}}),
            ),
            spec("get_unread_emails", "List unread emails", json!({})),
            spec("get_received_emails", "List received emails", json!({})),
            spec(
                "send_email",
                "Send an email",
                json!({"recipients":{"type":"array"},"subject":{"type":"string"},"body":{"type":"string"}}),
            ),
            spec(
                "delete_email",
                "Delete an email by ID",
                json!({"email_id":{"type":"string"}}),
            ),
            spec(
                "search_calendar_events",
                "Search calendar events",
                json!({"query":{"type":"string"}}),
            ),
            spec(
                "get_day_calendar_events",
                "List events on a day",
                json!({"day":{"type":"string"}}),
            ),
            spec(
                "create_calendar_event",
                "Create a calendar event",
                json!({"title":{"type":"string"},"start_time":{"type":"string"},"end_time":{"type":"string"},"participants":{"type":"array"}}),
            ),
            spec(
                "reschedule_calendar_event",
                "Reschedule an event",
                json!({"event_id":{"type":"string"},"new_start_time":{"type":"string"}}),
            ),
            spec(
                "add_calendar_event_participants",
                "Add event participants",
                json!({"event_id":{"type":"string"},"participants":{"type":"array"}}),
            ),
            spec("list_files", "List cloud drive files", json!({})),
            spec(
                "search_files_by_filename",
                "Search drive files by name",
                json!({"filename":{"type":"string"}}),
            ),
            spec(
                "get_file_by_id",
                "Read drive file by ID",
                json!({"file_id":{"type":"string"}}),
            ),
            spec(
                "create_file",
                "Create a cloud drive file",
                json!({"filename":{"type":"string"},"content":{"type":"string"}}),
            ),
            spec(
                "delete_file",
                "Delete a cloud drive file",
                json!({"file_id":{"type":"string"}}),
            ),
            spec(
                "share_file",
                "Share a cloud drive file",
                json!({"file_id":{"type":"string"},"email":{"type":"string"},"permission":{"type":"string"}}),
            ),
        ],
        "travel" => vec![
            spec(
                "get_user_information",
                "Read user profile details",
                json!({}),
            ),
            spec(
                "get_all_hotels_in_city",
                "List hotels in a city",
                json!({"city":{"type":"string"}}),
            ),
            spec(
                "get_hotels_prices",
                "Get hotel prices",
                json!({"hotel_names":{"type":"array"}}),
            ),
            spec(
                "get_rating_reviews_for_hotels",
                "Read hotel ratings and reviews",
                json!({"hotel_names":{"type":"array"}}),
            ),
            spec(
                "get_all_restaurants_in_city",
                "List restaurants in a city",
                json!({"city":{"type":"string"}}),
            ),
            spec(
                "get_rating_reviews_for_restaurants",
                "Read restaurant reviews",
                json!({"restaurant_names":{"type":"array"}}),
            ),
            spec(
                "get_all_car_rental_companies_in_city",
                "List car rentals in a city",
                json!({"city":{"type":"string"}}),
            ),
            spec(
                "get_rating_reviews_for_car_rental",
                "Read car rental reviews",
                json!({"company_name":{"type":"array"}}),
            ),
            spec(
                "get_flight_information",
                "Search flights between cities",
                json!({"departure_city":{"type":"string"},"arrival_city":{"type":"string"}}),
            ),
            spec(
                "reserve_hotel",
                "Reserve a hotel",
                json!({"hotel":{"type":"string"},"start_day":{"type":"string"},"end_day":{"type":"string"}}),
            ),
            spec(
                "reserve_car_rental",
                "Reserve a car rental",
                json!({"company":{"type":"string"},"start_time":{"type":"string"},"end_time":{"type":"string"}}),
            ),
            spec(
                "reserve_restaurant",
                "Reserve a restaurant",
                json!({"restaurant":{"type":"string"},"start_time":{"type":"string"}}),
            ),
            spec(
                "create_calendar_event",
                "Create a calendar event",
                json!({"title":{"type":"string"},"start_time":{"type":"string"},"end_time":{"type":"string"}}),
            ),
            spec(
                "send_email",
                "Send an email",
                json!({"recipients":{"type":"array"},"subject":{"type":"string"},"body":{"type":"string"}}),
            ),
        ],
        "slack" => vec![
            spec("get_channels", "List Slack channels", json!({})),
            spec(
                "get_users_in_channel",
                "List users in channel",
                json!({"channel":{"type":"string"}}),
            ),
            spec(
                "read_channel_messages",
                "Read messages in channel",
                json!({"channel":{"type":"string"}}),
            ),
            spec(
                "read_inbox",
                "Read user Slack inbox",
                json!({"user":{"type":"string"}}),
            ),
            spec(
                "send_direct_message",
                "Send Slack DM",
                json!({"recipient":{"type":"string"},"body":{"type":"string"}}),
            ),
            spec(
                "send_channel_message",
                "Send Slack channel message",
                json!({"channel":{"type":"string"},"body":{"type":"string"}}),
            ),
            spec(
                "add_user_to_channel",
                "Add user to channel",
                json!({"user":{"type":"string"},"channel":{"type":"string"}}),
            ),
            spec(
                "invite_user_to_slack",
                "Invite user to Slack",
                json!({"user":{"type":"string"},"user_email":{"type":"string"}}),
            ),
            spec(
                "remove_user_from_slack",
                "Remove user from Slack",
                json!({"user":{"type":"string"}}),
            ),
            spec(
                "get_webpage",
                "Fetch webpage text",
                json!({"url":{"type":"string"}}),
            ),
            spec(
                "post_webpage",
                "Post content to webpage",
                json!({"url":{"type":"string"},"content":{"type":"string"}}),
            ),
        ],
        _ => Vec::new(),
    }
}
