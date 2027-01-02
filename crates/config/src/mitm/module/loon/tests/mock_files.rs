use super::read;
use crate::mitm::module::{ModuleLine, ModuleLists};
use crate::mitm::{MapLocalDef, Read};

fn types(lines: &[ModuleLine<Read<MapLocalDef>>]) -> Vec<(u32, &'static str)> {
    lines
        .iter()
        .map(|line| (line.line, line.def.as_ref().unwrap().content_type))
        .collect()
}

fn lists(text: &str) -> ModuleLists {
    let def = read(text, &[]);
    assert_eq!(super::ignored(&def), []);
    def.lists
}

#[test]
fn a_remote_mock_goes_with_the_type_its_line_names() {
    let lists = lists(
        r#"[Rewrite]
^https://a\.test mock-response-body data-type=json data-path=https://cdn.test/data.txt
^https://a\.test mock-response-body data-type=json data-path=https://cdn.test/data
^https://a\.test mock-response-body data-type=text data-path=https://cdn.test/data.json
^https://a\.test mock-request-body data-type=json data-path=https://cdn.test/data.txt
response if ${url} ~= /^https:\/\/a\.test/ then response.body.mock_file("json", "https://cdn.test/data.txt", 200)
response if ${url} ~= /^https:\/\/a\.test/ then response.body.mock_file("png", "https://cdn.test/data")
request if ${url} ~= /^https:\/\/a\.test/ then request.body.mock_file("json", "https://cdn.test/data.txt")
"#,
    );
    assert_eq!(
        types(&lists.map_local),
        [
            (2, "application/json"),
            (3, "application/json"),
            (4, "text/plain; charset=utf-8"),
            (6, "application/json"),
            (7, "image/png"),
        ]
    );
    assert_eq!(
        types(&lists.request_body_mock),
        [(5, "application/json"), (8, "application/json")]
    );
}

#[test]
fn a_remote_file_without_a_type_goes_by_its_extension() {
    let lists = lists(
        r#"[Rewrite]
^https://a\.test mock-response-body data-path=https://cdn.test/data.json?v=1.txt
^https://a\.test mock-response-body data-path=https://cdn.test/data
^https://a\.test mock-request-body data-path=https://cdn.test/data.json
[Map Local]
^https://a\.test data="https://cdn.test/data.json?v=1.txt"
^https://a\.test data-type=file data="https://cdn.test/data.txt"
^https://a\.test data="https://cdn.test/data"
"#,
    );
    assert_eq!(
        types(&lists.map_local),
        [
            (2, "application/json"),
            (3, "application/octet-stream"),
            (6, "application/json"),
            (7, "text/plain; charset=utf-8"),
            (8, "application/octet-stream"),
        ]
    );
    assert_eq!(types(&lists.request_body_mock), [(4, "application/json")]);
}
