use super::*;

const SECRET: &[u8] = b"test-secret";
const CHAT: &str = "/v1/chat/completions";
const COMPLETIONS: &str = "/v1/completions";
const RESPONSES: &str = "/v1/responses";

/// The cache hints of a request with `body` to `path`, under `secret`.
fn hints_under(secret: &[u8], path: &str, body: &str) -> String {
    let Members(members) = serde_json::from_str(body).expect("a JSON object");
    let endpoint = Endpoint::of(path).expect("an endpoint with a prompt");
    let member = |name: &str| {
        members
            .iter()
            .rev()
            .find(|(member, _)| member == name)
            .map(|(_, value)| *value)
    };
    cache_hints(endpoint, member, secret, body.len()).unwrap()
}

fn hints(path: &str, body: &str) -> String {
    hints_under(SECRET, path, body)
}

/// `content` behind its length.
fn lp(content: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(content.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(content);
    out
}

/// The member `name` of the hints, with the token of `input`, computed
/// apart from [`cache_hints`].
fn token(name: &str, input: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &derive(SECRET, HINTS_INFO).unwrap());
    let hash = hmac::sign(&key, &[name.as_bytes(), &[0], input].concat());
    format!("; {name}={}", lower_hex(&hash.as_ref()[..TOKEN_BYTES]))
}

/// The hints of a body of `size` bytes whose tokens are `tokens`, behind
/// the token of the partition.
fn expected(tokens: &[String], size: usize) -> String {
    format!("v=1{}{}; n={size}", token("p", b""), tokens.concat())
}

fn chat(tools: &str, system: &str, user: &str, rest: &str) -> String {
    format!(
        r#"{{"model":"test-model","tools":{tools},"messages":[{{"role":"system","content":"{system}"}},{{"role":"user","content":"{user}"}}{rest}]}}"#
    )
}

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
fn each_token_is_the_keyed_hash_of_its_field_in_the_specifications_vector() {
    let body = r#"{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#;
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
    let tokens = [
        token("k", b"spec"),
        token("t", &tools),
        token("s", &lp(b"sys")),
        token("u", &lp(b"hello")),
        token("c", &lp(b"hello")),
    ];
    assert_eq!(hints(CHAT, body), expected(&tokens, 174));
    assert_eq!(
        hints(CHAT, body),
        "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; k=51bdb59471bd66de059ebb31078d37a3; \
         t=6d8e0eab54c5877e6fddf427d0ad6bc0; s=f182391294f72c108830a4841b5eecc1; \
         u=547ca5cd239b55d21b629ae556826be4; c=36a2a06026fdd9f98935dbc585c5c944; n=174"
    );
}

#[test]
fn a_number_is_its_token_in_the_body() {
    let body = r#"{"tools":[{"n":1.50e0,"big":12345678901234567890,"neg":-0}]}"#;
    let tools = [
        lp(b"big"),
        lp(b"12345678901234567890"),
        lp(b"n"),
        lp(b"1.50e0"),
        lp(b"neg"),
        lp(b"-0"),
    ]
    .concat();
    assert_eq!(
        hints(CHAT, body),
        expected(&[token("t", &tools)], body.len())
    );
}

#[test]
fn each_field_has_a_budget_of_its_own_and_the_whole_message_has_none() {
    let room = FIELD_BUDGET_BYTES - LENGTH_BYTES;
    let rules = "rule ".repeat(600);
    let words = "word ".repeat(400);
    let tool = format!(r#"[{{"description":"{}"}}]"#, "look ".repeat(600));
    let body = chat(&tool, &rules, &words, "");
    let description = lp(b"description");
    let tools = [
        description.clone(),
        lp(&"look ".repeat(600).as_bytes()[..room - description.len()]),
    ]
    .concat();
    let tokens = [
        token("t", &tools),
        token("s", &lp(&rules.as_bytes()[..room])),
        token("u", &lp(&words.as_bytes()[..room])),
        token("c", &lp(words.as_bytes())),
    ];
    assert_eq!(hints(CHAT, &body), expected(&tokens, body.len()));

    // What lies past a budget changes the token of the whole message only.
    let other = chat(&tool, &rules, &format!("{words}and more"), "");
    let whole = lp(format!("{words}and more").as_bytes());
    let tokens = [&tokens[..3], &[token("c", &whole)]].concat();
    assert_eq!(hints(CHAT, &other), expected(&tokens, other.len()));
}

#[test]
fn a_frame_is_cut_to_what_remains_and_none_is_written_into_the_bytes_of_a_length() {
    let prompt = |first: usize, second: &str| {
        format!(
            r#"{{"model":"m","prompt":["{}","{second}"]}}"#,
            "a".repeat(first)
        )
    };
    // Four bytes of the budget remain behind the first frame.
    let edge = FIELD_BUDGET_BYTES - 2 * LENGTH_BYTES;
    let body = prompt(edge, "b");
    let first = lp("a".repeat(edge).as_bytes());
    let tokens = [
        token("u", &first),
        token("c", &[first.clone(), lp(b"b")].concat()),
    ];
    assert_eq!(hints(COMPLETIONS, &body), expected(&tokens, body.len()));

    // Five remain: the second frame is cut to one byte.
    let body = prompt(edge - 1, "bc");
    let first = lp("a".repeat(edge - 1).as_bytes());
    let tokens = [
        token("u", &[first.clone(), lp(b"b")].concat()),
        token("c", &[first, lp(b"bc")].concat()),
    ];
    assert_eq!(hints(COMPLETIONS, &body), expected(&tokens, body.len()));

    // The cut counts bytes, and may fall inside a character.
    let text = format!(
        "{}\u{e9}z",
        "a".repeat(FIELD_BUDGET_BYTES - LENGTH_BYTES - 1)
    );
    let body = format!(r#"{{"model":"m","prompt":"{text}"}}"#);
    let cut = &text.as_bytes()[..FIELD_BUDGET_BYTES - LENGTH_BYTES];
    assert!(std::str::from_utf8(cut).is_err());
    let tokens = [token("u", &lp(cut)), token("c", &lp(text.as_bytes()))];
    assert_eq!(hints(COMPLETIONS, &body), expected(&tokens, body.len()));
}

#[test]
fn a_responses_request_has_its_instructions_or_a_system_item_and_its_first_user_input() {
    let system = token("s", &lp(b"sys"));
    let user = [token("u", &lp(b"hello")), token("c", &lp(b"hello"))].concat();
    let cases = [
        (
            "instructions come before an item of the input",
            r#"{"instructions":"sys","input":[{"role":"developer","content":"other"},{"role":"user","content":"hello"}]}"#,
            vec![system.clone(), user.clone()],
        ),
        (
            "without instructions, the first system or developer item",
            r#"{"instructions":null,"input":[{"role":"user","content":"hello"},"text",{"role":"system","content":"sys"},{"role":"developer","content":"other"}]}"#,
            vec![system.clone(), user.clone()],
        ),
        (
            "a developer item",
            r#"{"input":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"},{"role":"user","content":"later"}]}"#,
            vec![system.clone(), user.clone()],
        ),
        (
            "an input that is a string",
            r#"{"instructions":"sys","input":"hello"}"#,
            vec![system, user.clone()],
        ),
        (
            "the members of another endpoint's request are no fields",
            r#"{"input":"hello","prompt":"other","messages":[{"role":"system","content":"sys"}]}"#,
            vec![user],
        ),
    ];
    for (case, body, tokens) in cases {
        assert_eq!(
            hints(RESPONSES, body),
            expected(&tokens, body.len()),
            "{case}"
        );
    }
}

#[test]
fn a_field_that_is_missing_or_flattens_to_nothing_has_no_token() {
    for body in [
        r#"{"model":"m"}"#,
        r#"{"prompt_cache_key":"","tools":[],"messages":[{"role":"system","content":null},{"role":"user"},{"role":"assistant","content":"a"}]}"#,
        r#"{"prompt_cache_key":7,"tools":{},"messages":"text"}"#,
        r#"{"prompt_cache_key":null,"tools":null,"messages":[[{"role":"user","content":"u"}]]}"#,
    ] {
        assert_eq!(hints(CHAT, body), expected(&[], body.len()), "{body}");
    }
    // An empty string is a frame of its own.
    let body = r#"{"messages":[{"role":"developer","content":""},{"role":"user","content":""}]}"#;
    let tokens = [
        token("s", &lp(b"")),
        token("u", &lp(b"")),
        token("c", &lp(b"")),
    ];
    assert_eq!(hints(CHAT, body), expected(&tokens, body.len()));
    // The first message of a role decides, whatever it holds.
    let body = r#"{"messages":[{"role":"user","content":null},{"role":"user","content":"u"}]}"#;
    assert_eq!(hints(CHAT, body), expected(&[], body.len()));
}

#[test]
fn only_what_makes_a_prompt_prefix_changes_a_token() {
    let tool =
        r#"[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]"#;
    let tokens = |body: &str| {
        let hints = hints(CHAT, body);
        let (tokens, _) = hints.split_once(SIZE_MEMBER).unwrap();
        tokens.to_owned()
    };
    let base = tokens(&chat(tool, "be brief", "a question", ""));
    let later =
        r#",{"role":"assistant","content":"an answer"},{"role":"user","content":"another"}"#;
    let reordered =
        r#"[{"function":{"parameters":{"type":"object"},"name":"lookup"},"type":"function"}]"#;
    let sampled = chat(tool, "be brief", "a question", "").replacen(
        r#""model":"test-model""#,
        r#""model":"another-model","temperature":0.5"#,
        1,
    );
    for (same, body) in [
        ("a later turn", chat(tool, "be brief", "a question", later)),
        (
            "members in another order",
            chat(reordered, "be brief", "a question", ""),
        ),
        ("another model and another sampling parameter", sampled),
    ] {
        assert_eq!(tokens(&body), base, "{same}");
    }
    let members = |tokens: &str| -> Vec<String> { tokens.split("; ").map(str::to_owned).collect() };
    let base = members(&base);
    assert_eq!(base.len(), 6, "v, p, t, s, u and c: {base:?}");
    for (changed, body, differs) in [
        (
            "other tools",
            chat("[1]", "be brief", "a question", ""),
            "t",
        ),
        (
            "another system message",
            chat(tool, "be thorough", "a question", ""),
            "s",
        ),
        (
            "another first user message",
            chat(tool, "be brief", "another question", ""),
            "uc",
        ),
    ] {
        let other = members(&tokens(&body));
        for (base, other) in base.iter().zip(&other) {
            let letter = &base[..1];
            assert_eq!(
                base != other,
                differs.contains(letter),
                "{changed}: {letter}"
            );
        }
    }

    // Another root secret changes every token.
    let body = chat(tool, "be brief", "a question", "");
    let other = hints_under(b"another-secret", CHAT, &body);
    for (base, other) in base.iter().zip(other.split("; ")).skip(1) {
        assert_ne!(base, other);
    }
}

#[test]
fn of_a_member_that_repeats_the_last_value_counts() {
    let twice = r#"{"tools":[{"name":"first","name":"last"}]}"#;
    let tokens = [token("t", &[lp(b"name"), lp(b"last")].concat())];
    assert_eq!(hints(CHAT, twice), expected(&tokens, twice.len()));
}

#[test]
fn a_value_that_cannot_be_read_makes_its_field_missing() {
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let body = format!(r#"{{"tools":{deep},"messages":[{{"role":"user","content":"u"}}]}}"#);
    let user = [token("u", &lp(b"u")), token("c", &lp(b"u"))];
    assert_eq!(hints(CHAT, &body), expected(&user, body.len()));
    let undecodable = r#"{"tools":["\ud800"],"messages":[{"role":"user","content":"u"}]}"#;
    assert_eq!(hints(CHAT, undecodable), expected(&user, undecodable.len()));
}
