use super::*;

const CHAT: &str = "/v1/chat/completions";
const COMPLETIONS: &str = "/v1/completions";
const RESPONSES: &str = "/v1/responses";

/// The prefix input of a request with `body` to `path`.
fn input(path: &str, body: &str) -> Option<Vec<u8>> {
    let Members(members) = serde_json::from_str(body).expect("a JSON object");
    let endpoint = Endpoint::of(path).expect("an endpoint with a prompt");
    prefix_input(endpoint, |name| {
        members
            .iter()
            .rev()
            .find(|(member, _)| member == name)
            .map(|(_, value)| *value)
    })
}

/// `content` behind its length.
fn lp(content: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(content.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(content);
    out
}

fn long() -> String {
    "x".repeat(MIN_PREFIX_PROMPT_BYTES)
}

fn chat(tools: &str, system: &str, user: &str, rest: &str) -> String {
    format!(
        r#"{{"model":"test-model","tools":{tools},"messages":[{{"role":"system","content":"{system}"}},{{"role":"user","content":"{user}"}}{rest}]}}"#
    )
}

const TOOL: &str =
    r#"[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]"#;

#[test]
fn an_endpoint_is_the_ending_of_a_path() {
    assert_eq!(Endpoint::of(CHAT), Some(Endpoint::ChatCompletions));
    assert_eq!(
        Endpoint::of("/mount/chat/completions"),
        Some(Endpoint::ChatCompletions)
    );
    assert_eq!(Endpoint::of(COMPLETIONS), Some(Endpoint::Completions));
    assert_eq!(
        Endpoint::of("/mount/v1/responses"),
        Some(Endpoint::Responses)
    );
    for path in ["/v1/embeddings", "/v1/responses/resp_1", "/v1/models", "/"] {
        assert_eq!(Endpoint::of(path), None, "{path}");
    }
}

#[test]
fn the_input_of_the_specifications_vector() {
    let body = r#"{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"#;
    let expected = [lp(b"spec"), lp(b""), lp(b""), lp(&lp(b"hello"))].concat();
    assert_eq!(expected.len(), 29);
    assert_eq!(input(CHAT, body), Some(expected));
}

#[test]
fn an_object_flattens_by_member_name_with_each_name_and_scalar_behind_its_length() {
    let body = r#"{"prompt_cache_key":"k","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"}]}"#;
    let tools = [
        lp(b"n"),
        lp(b"1.5"),
        lp(b"name"),
        lp(b"f"),
        lp(b"strict"),
        lp(b"true"),
    ]
    .concat();
    assert_eq!(tools.len(), 43);
    let expected = [lp(b"k"), lp(&tools), lp(&lp(b"sys")), lp(b"")].concat();
    assert_eq!(input(CHAT, body), Some(expected));
}

#[test]
fn a_number_is_its_token_in_the_body() {
    let body =
        r#"{"prompt_cache_key":"k","tools":[{"n":1.50e0,"big":12345678901234567890,"neg":-0}]}"#;
    let tools = [
        lp(b"big"),
        lp(b"12345678901234567890"),
        lp(b"n"),
        lp(b"1.50e0"),
        lp(b"neg"),
        lp(b"-0"),
    ]
    .concat();
    let expected = [lp(b"k"), lp(&tools), lp(b""), lp(b"")].concat();
    assert_eq!(input(CHAT, body), Some(expected));
}

#[test]
fn a_responses_request_has_its_instructions_and_its_first_user_input() {
    let body = r#"{"prompt_cache_key":"k","instructions":"ins","input":[{"role":"assistant","content":"a"},"text",{"role":"user","content":[{"type":"input_text","text":"u"}]},{"role":"user","content":"later"}]}"#;
    let user = [lp(b"text"), lp(b"u"), lp(b"type"), lp(b"input_text")].concat();
    let expected = [lp(b"k"), lp(b""), lp(&lp(b"ins")), lp(&user)].concat();
    assert_eq!(input(RESPONSES, body), Some(expected));

    let text = r#"{"prompt_cache_key":"k","input":"plain"}"#;
    let expected = [lp(b"k"), lp(b""), lp(b""), lp(&lp(b"plain"))].concat();
    assert_eq!(input(RESPONSES, text), Some(expected));
}

#[test]
fn a_prompt_needs_the_floor_or_a_key() {
    /// A path, a request whose prompt measures the last number of bytes
    /// more than its filler, and that number.
    type Case = (&'static str, fn(&str) -> String, usize);
    let cases: [Case; 5] = [
        (
            CHAT,
            |filler| {
                format!(
                    r#"{{"model":"m","messages":[{{"role":"system","content":"sys"}},{{"role":"user","content":"{filler}"}}]}}"#
                )
            },
            "sys".len(),
        ),
        (
            CHAT,
            |filler| {
                format!(
                    r#"{{"model":"m","tools":[{{"type":"function","function":{{"name":"f"}}}}],"messages":[{{"role":"user","content":[{{"type":"text","text":"{filler}"}}]}}]}}"#
                )
            },
            "function".len() + "f".len() + "text".len(),
        ),
        (
            COMPLETIONS,
            |filler| format!(r#"{{"model":"m","prompt":["{filler}","end"]}}"#),
            "end".len(),
        ),
        (
            RESPONSES,
            |filler| {
                format!(
                    r#"{{"model":"m","instructions":"ins","input":[{{"role":"user","content":"{filler}"}}]}}"#
                )
            },
            "ins".len(),
        ),
        (
            "/mount/v1/responses",
            |filler| format!(r#"{{"model":"m","input":"{filler}"}}"#),
            0,
        ),
    ];
    for (path, body, counted) in cases {
        let under = body(&"x".repeat(MIN_PREFIX_PROMPT_BYTES - counted - 1));
        let at = body(&"x".repeat(MIN_PREFIX_PROMPT_BYTES - counted));
        assert_eq!(input(path, &under), None, "{path}: under the floor");
        assert!(input(path, &at).is_some(), "{path}: at the floor");
        let keyed = format!(r#"{{"prompt_cache_key":"key",{}"#, &under[1..]);
        assert!(input(path, &keyed).is_some(), "{path}: with a key");
        let empty = format!(r#"{{"prompt_cache_key":"",{}"#, &under[1..]);
        assert_eq!(input(path, &empty), None, "{path}: with an empty key");
        let not_text = format!(r#"{{"prompt_cache_key":7,{}"#, &under[1..]);
        assert_eq!(
            input(path, &not_text),
            None,
            "{path}: a key that is no string"
        );
    }
}

#[test]
fn the_members_of_another_endpoints_request_are_no_part_of_the_prompt() {
    let long = long();
    let body = format!(
        r#"{{"model":"m","prompt":"{long}","input":"{long}","messages":[{{"role":"user","content":"hello"}}]}}"#
    );
    assert_eq!(input(CHAT, &body), None);
}

#[test]
fn a_long_prompt_without_a_covered_field_has_no_prefix() {
    let long = long();
    let body = format!(r#"{{"model":"m","messages":[{{"role":"assistant","content":"{long}"}}]}}"#);
    assert_eq!(input(CHAT, &body), None);
    let null = format!(
        r#"{{"model":"m","tools":null,"messages":[{{"role":"user","content":null}},{{"role":"assistant","content":"{long}"}}]}}"#
    );
    assert_eq!(input(CHAT, &null), None);
}

#[test]
fn the_input_covers_what_the_router_keys_on() {
    let long = long();
    let first = format!("first question {long}");
    let base = input(CHAT, &chat(TOOL, "be brief", &first, "")).expect("keyed");

    let later = r#",{"role":"assistant","content":"an answer"},{"role":"user","content":"a second question"}"#;
    assert_eq!(
        input(CHAT, &chat(TOOL, "be brief", &first, later)).as_ref(),
        Some(&base),
        "later turns of a conversation keep its prefix"
    );
    let reordered =
        r#"[{"function":{"parameters":{"type":"object"},"name":"lookup"},"type":"function"}]"#;
    assert_eq!(
        input(CHAT, &chat(reordered, "be brief", &first, "")).as_ref(),
        Some(&base),
        "the order of an object's members changes nothing"
    );
    let developer = chat(TOOL, "be brief", &first, "").replacen(
        r#""role":"system""#,
        r#""role":"developer""#,
        1,
    );
    assert_eq!(
        input(CHAT, &developer).as_ref(),
        Some(&base),
        "either role names the system message"
    );
    let sampled = chat(TOOL, "be brief", &first, "").replacen(
        r#""model":"test-model""#,
        r#""model":"another-model","temperature":0.5"#,
        1,
    );
    assert_eq!(
        input(CHAT, &sampled).as_ref(),
        Some(&base),
        "what is not prompt is not covered"
    );

    let keyed = |key: &str| {
        format!(
            r#"{{"prompt_cache_key":"{key}",{}"#,
            &chat(TOOL, "be brief", &first, "")[1..]
        )
    };
    let changed = [
        (
            "another first user message",
            chat(TOOL, "be brief", &format!("another question {long}"), ""),
        ),
        (
            "another system message",
            chat(TOOL, "be thorough", &first, ""),
        ),
        (
            "other tools",
            chat(
                r#"[{"type":"function","function":{"name":"search"}}]"#,
                "be brief",
                &first,
                "",
            ),
        ),
        ("a prompt_cache_key", keyed("tenant-a")),
    ];
    for (change, body) in changed {
        let other = input(CHAT, &body).expect(change);
        assert_ne!(other, base, "{change}");
    }
    assert_ne!(
        input(CHAT, &keyed("tenant-a")),
        input(CHAT, &keyed("tenant-b"))
    );
}

#[test]
fn the_three_fields_share_one_window() {
    let long = long();
    let fills = "s".repeat(PREFIX_WINDOW_BYTES);
    let one = format!("one question {long}");
    let another = format!("another question {long}");
    assert_eq!(
        input(CHAT, &chat("null", &fills, &one, "")),
        input(CHAT, &chat("null", &fills, &another, "")),
        "a system message that fills the window leaves the user message out"
    );
    let half = &fills[..PREFIX_WINDOW_BYTES / 2];
    assert_ne!(
        input(CHAT, &chat("null", half, &one, "")),
        input(CHAT, &chat("null", half, &another, ""))
    );
    assert_eq!(
        input(
            CHAT,
            &chat(
                "null",
                "be brief",
                &format!("same start {long} one end"),
                ""
            )
        ),
        input(
            CHAT,
            &chat(
                "null",
                "be brief",
                &format!("same start {long} another end"),
                ""
            )
        ),
        "what lies past the window changes nothing"
    );

    // The window's bytes: a frame is cut to what remains after its length,
    // and none is written once no more than a length remains.
    let filled = input(CHAT, &chat("null", &fills, &one, "")).expect("keyed");
    let system = [lp(&fills.as_bytes()[..PREFIX_WINDOW_BYTES - 4])].concat();
    assert_eq!(filled, [lp(b""), lp(b""), lp(&system), lp(b"")].concat());
    let nearly = "s".repeat(PREFIX_WINDOW_BYTES - 4 - 5);
    let cut = input(CHAT, &chat("null", &nearly, &one, "")).expect("keyed");
    let expected = [lp(b""), lp(b""), lp(&lp(nearly.as_bytes())), lp(&lp(b"o"))].concat();
    assert_eq!(cut, expected, "one byte of the user message fits");
    let edge = "s".repeat(PREFIX_WINDOW_BYTES - 4 - 4);
    let none = input(CHAT, &chat("null", &edge, &one, "")).expect("keyed");
    let expected = [lp(b""), lp(b""), lp(&lp(edge.as_bytes())), lp(b"")].concat();
    assert_eq!(none, expected, "no frame fits in the bytes of a length");
}

#[test]
fn each_endpoint_has_its_own_fields() {
    let long = long();
    let cases = [
        (
            RESPONSES,
            format!(
                r#"{{"model":"m","instructions":"be brief","input":[{{"role":"user","content":"first {long}"}}]}}"#
            ),
            format!(
                r#"{{"model":"m","instructions":"be brief","input":[{{"role":"user","content":"other {long}"}}]}}"#
            ),
        ),
        (
            RESPONSES,
            format!(r#"{{"model":"m","input":"first {long}"}}"#),
            format!(r#"{{"model":"m","input":"other {long}"}}"#),
        ),
        (
            COMPLETIONS,
            format!(r#"{{"model":"m","prompt":"first {long}"}}"#),
            format!(r#"{{"model":"m","prompt":"other {long}"}}"#),
        ),
    ];
    for (path, body, other) in cases {
        let keyed = input(path, &body).expect("keyed");
        assert_ne!(input(path, &other).expect("keyed"), keyed, "{path}");
        let sampled = format!(r#"{{"max_tokens":5,{}"#, &body[1..]);
        assert_eq!(input(path, &sampled), Some(keyed), "{path}");
    }
    let turn = format!(
        r#"{{"model":"m","instructions":"be brief","input":[{{"role":"user","content":"first {long}"}}"#
    );
    assert_eq!(
        input(RESPONSES, &format!("{turn}]}}")),
        input(
            RESPONSES,
            &format!(r#"{turn},{{"role":"assistant","content":"answer"}}]}}"#)
        ),
        "later input items keep the prefix"
    );
}

#[test]
fn of_a_member_that_repeats_the_last_value_counts() {
    let twice = r#"{"prompt_cache_key":"k","tools":[{"name":"first","name":"last"}]}"#;
    let once = r#"{"prompt_cache_key":"k","tools":[{"name":"last"}]}"#;
    assert_eq!(input(CHAT, twice), input(CHAT, once));
}

#[test]
fn a_value_that_nests_too_deep_is_read_as_missing() {
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let body = format!(r#"{{"prompt_cache_key":"k","tools":{deep}}}"#);
    assert_eq!(
        input(CHAT, &body),
        Some([lp(b"k"), lp(b""), lp(b""), lp(b"")].concat())
    );
    let unkeyed = format!(r#"{{"messages":{deep}}}"#);
    assert_eq!(input(CHAT, &unkeyed), None);
}

#[test]
fn a_string_that_cannot_be_decoded_makes_its_field_missing() {
    let body =
        r#"{"prompt_cache_key":"k","tools":["\ud800"],"messages":[{"role":"user","content":"u"}]}"#;
    assert_eq!(
        input(CHAT, body),
        Some([lp(b"k"), lp(b""), lp(b""), lp(&lp(b"u"))].concat())
    );
}
