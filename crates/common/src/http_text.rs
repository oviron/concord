/// RFC 9110 `token`, which a method and a field name are.
pub fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

/// `None` while `data` is too short to tell; `passed`, zero at first, keeps how far it got.
pub fn opens_http1(data: &[u8], passed: &mut usize) -> Option<bool> {
    const VERSION: &[u8] = b"HTTP/1.";
    data.first()?;
    if *passed == 0 {
        let method = data.split(|byte| *byte == b' ').next()?;
        if !is_token(method) {
            return Some(false);
        }
        if method.len() == data.len() {
            return None;
        }
        *passed = method.len() + 1;
    }
    let ends = |byte: &u8| *byte <= b' ' || *byte == 0x7f;
    let unread = data.get(*passed..)?;
    *passed += unread.iter().position(ends).unwrap_or(unread.len());
    let (before, rest) = data.split_at_checked(*passed)?;
    let version = match rest.split_first()? {
        (b' ', version) if !before.ends_with(b" ") => version,
        _ => return Some(false),
    };
    let version = version.get(..VERSION.len()).unwrap_or(version);
    if !VERSION.starts_with(version) {
        return Some(false);
    }
    (version == VERSION).then_some(true)
}

pub fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// A field name as Go's `net/http` writes it, `content-type` as `Content-Type`.
pub fn canonical_header(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for ch in name.chars() {
        if upper {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch.to_ascii_lowercase());
        }
        upper = ch == '-';
    }
    out
}

/// `None` where a `%` starts no escape, as Go's `url.PathUnescape` refuses it.
pub fn percent_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut idx = 0;
    while let Some(&byte) = text.get(idx) {
        if byte == b'%' {
            let digit = |at| char::from(*text.get(at)?).to_digit(16);
            out.push((digit(idx + 1)? << 4 | digit(idx + 2)?) as u8);
            idx += 3;
        } else {
            out.push(byte);
            idx += 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_names_follow_mime_rules() {
        assert_eq!(
            canonical_header("sec-websocket-protocol"),
            "Sec-Websocket-Protocol"
        );
        assert_eq!(canonical_header("USER-agent"), "User-Agent");
    }
}
