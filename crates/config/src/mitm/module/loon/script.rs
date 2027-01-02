//! A new-syntax script line (Script/script_v2): a trigger, `script(path[, argument])`, and
//! `with` options.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::lexer::{Part, Token};
use super::{Cursor, Out, Refusal, Scope, condition, unreadable};
use crate::mitm::script::{EVENT_NETWORK_CHANGED, is_timeout};
use crate::mitm::{HeadConditionsDef, ScriptBodyMode, ScriptDef, ScriptKind};

/// `None` when the line's arguments turn it off.
pub(super) fn read(
    cursor: &mut Cursor,
    scope: &mut Scope<'_>,
) -> Result<Option<Vec<Out>>, Refusal> {
    let Some(Token::Word(trigger)) = cursor.next() else {
        return Err(unreadable("expected a trigger"));
    };
    let mut def = ScriptDef::new(String::new(), String::new(), ScriptKind::Generic);
    match trigger.as_str() {
        "request" | "response" => {
            let response = trigger == "response";
            cursor.word("if");
            let Some(matched) = condition::read(cursor, scope, response)? else {
                return Ok(None);
            };
            if !scope.captures.is_empty() {
                return Err(unreadable("a script's condition captures nothing"));
            }
            if response && !matched.url_guard {
                return Err(unreadable("a response script tests the URL on every match"));
            }
            def.kind = if response {
                ScriptKind::HttpResponse
            } else {
                ScriptKind::HttpRequest
            };
            def.pattern = Some(matched.url);
            def.conditions = HeadConditionsDef {
                request: matched.request,
                response: matched.response,
            };
        }
        "cron" => {
            def.kind = ScriptKind::Cron;
            let expression = cursor
                .next()
                .ok_or_else(|| unreadable("cron needs an expression"))?;
            def.cronexp = scope.string(&expression)?;
        }
        "network-changed" => {
            def.kind = ScriptKind::Event;
            def.event = EVENT_NETWORK_CHANGED.to_string();
        }
        "generic" => def.kind = ScriptKind::Generic,
        other => return Err(unreadable(format!("unknown trigger {other}"))),
    }
    if !cursor.word("then") || !cursor.word("script") {
        return Err(unreadable("expected then script(...)"));
    }
    cursor.expect("(")?;
    def.path = match cursor.next() {
        Some(Token::Template(parts)) => fixed(&parts)?,
        Some(Token::Raw(path)) => path,
        _ => return Err(unreadable("a script path is a fixed string")),
    };
    if def.path.is_empty() {
        return Err(unreadable("a script path is a fixed string"));
    }
    if cursor.symbol(",") {
        def.argument = Some(match cursor.next() {
            Some(Token::Object(names)) => object(scope, &names)?,
            Some(token @ (Token::Template(_) | Token::Raw(_))) => {
                Value::String(scope.string(&token)?)
            }
            _ => {
                return Err(unreadable(
                    "a script argument is a string or an object of ${name}s",
                ));
            }
        });
    }
    cursor.expect(")")?;
    let http = !def.kind.is_task();
    let mut left_out = Vec::new();
    if cursor.word("with") && !options(cursor, scope, &mut def, http, &mut left_out)? {
        return Ok(None);
    }
    if !cursor.done() {
        return Err(unreadable("unexpected text after the script"));
    }
    def.set_loon_defaults();
    let mut out = vec![Out::Script(def.named())];
    out.extend(left_out.into_iter().map(Out::Without));
    Ok(Some(out))
}

fn fixed(parts: &[Part]) -> Result<String, Refusal> {
    match parts {
        [Part::Text(text)] => Ok(text.clone()),
        _ => Err(unreadable("expected a fixed string")),
    }
}

/// `{${a}, ${b}}`: each declared argument by name, keeping its type; one with no value
/// is `null`.
fn object(scope: &Scope<'_>, names: &[String]) -> Result<Value, Refusal> {
    let mut object = Map::new();
    for name in names {
        let value = scope.arguments.typed(scope.declared(name)?)?;
        let value = value.unwrap_or(Value::Null);
        if object.insert(name.clone(), value).is_some() {
            return Err(unreadable(format!("${{{name}}} is listed twice")));
        }
    }
    Ok(Value::Object(object))
}

/// Whether an option, in either syntax's spelling, may turn the script off or ask for the body.
fn decides(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().replace('-', "_").as_str(),
        "enable" | "enabled" | "requires_body" | "binary_body_mode"
    )
}

/// The `with` options; `false` when `enable` turns the script off.
fn options(
    cursor: &mut Cursor,
    scope: &Scope<'_>,
    def: &mut ScriptDef,
    http: bool,
    left_out: &mut Vec<Refusal>,
) -> Result<bool, Refusal> {
    let mut seen = HashSet::new();
    let mut enable = true;
    loop {
        let Some(Token::Word(key)) = cursor.next() else {
            return Err(unreadable("expected an option"));
        };
        cursor.expect("=")?;
        let value = cursor
            .next()
            .ok_or_else(|| unreadable(format!("{key} needs a value")))?;
        if !seen.insert(key.clone()) {
            return Err(unreadable(format!("{key} is given twice")));
        }
        match key.as_str() {
            "enable" => enable = boolean(scope, &value, true)?,
            "debug" => {
                boolean(scope, &value, false)?;
            }
            "tag" => def.name = literal(&value)?,
            "img_url" => {
                literal(&value)?;
            }
            "timeout" => match timeout(scope, &value) {
                Ok(seconds) => def.timeout = seconds,
                Err(refusal) => left_out.push(refusal),
            },
            "requires_body" | "binary_body_mode" if http => {
                let on = match &value {
                    Token::Word(word) if word == "true" || word == "false" => word == "true",
                    _ => return Err(unreadable(format!("{key} is true or false"))),
                };
                if key == "requires_body" {
                    def.requires_body = on;
                } else {
                    def.body_mode = ScriptBodyMode::binary_if(on);
                }
            }
            _ => {
                let refusal = unreadable(format!("unknown option {key}"));
                if decides(&key) {
                    return Err(refusal);
                }
                left_out.push(refusal);
            }
        }
        if !cursor.symbol(",") {
            return Ok(enable);
        }
    }
}

/// A boolean option: `true`, `false`, or a switch argument, `fallback` when it has no
/// value (Loon's script docs, on a dynamic option with no value).
fn boolean(scope: &Scope<'_>, value: &Token, fallback: bool) -> Result<bool, Refusal> {
    match value {
        Token::Word(word) if word == "true" || word == "false" => Ok(word == "true"),
        Token::Var(name) => match scope.arguments.typed(scope.declared(name)?)? {
            Some(Value::Bool(on)) => Ok(on),
            None => Ok(fallback),
            Some(_) => Err(unreadable(format!("${{{name}}} is not a switch"))),
        },
        _ => Err(unreadable("expected true or false")),
    }
}

fn literal(value: &Token) -> Result<String, Refusal> {
    match value {
        Token::Template(parts) => fixed(parts),
        Token::Raw(text) => Ok(text.clone()),
        _ => Err(unreadable("expected a string")),
    }
}

/// Seconds, positive and finite: a number, or an argument holding one or a numeric string;
/// `None` for an argument with no value, which leaves the default.
fn timeout(scope: &Scope<'_>, value: &Token) -> Result<Option<f64>, Refusal> {
    let seconds = match value {
        Token::Number(text) => text.parse::<f64>().ok(),
        Token::Var(name) => match scope.arguments.typed(scope.declared(name)?)? {
            None => return Ok(None),
            Some(Value::Number(number)) => number.as_f64(),
            Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
            Some(_) => None,
        },
        _ => None,
    };
    seconds
        .filter(is_timeout)
        .map(Some)
        .ok_or_else(|| unreadable("timeout is a positive number of seconds"))
}
