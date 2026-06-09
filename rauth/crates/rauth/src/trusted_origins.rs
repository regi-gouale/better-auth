use regex::Regex;

/// Check if a URL matches an origin pattern.
/// Supports wildcards: *, **, ?
pub fn matches_origin_pattern(url: &str, pattern: &str) -> bool {
    // Exact match
    if url == pattern {
        return true;
    }

    // Convert wildcard pattern to regex
    let regex_str = wildcard_to_regex(pattern);
    if let Ok(re) = Regex::new(&regex_str) {
        re.is_match(url)
    } else {
        false
    }
}

fn wildcard_to_regex(pattern: &str) -> String {
    let mut result = String::from("^");
    let mut chars = pattern.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '*' => {
                if chars.peek() == Some(&'*') {
                    chars.next();
                    result.push_str(".*");
                } else {
                    result.push_str("[^/]*");
                }
            }
            '?' => result.push('.'),
            '.' | '+' | '^' | '$' | '{' | '}' | '|' | '(' | ')' | '[' | ']' | '\\' => {
                result.push('\\');
                result.push(c);
            }
            _ => result.push(c),
        }
    }

    result.push('$');
    result
}

/// Check if a request origin is in the trusted origins list.
pub fn is_trusted_origin(origin: &str, trusted: &[String]) -> bool {
    trusted.iter().any(|pattern| matches_origin_pattern(origin, pattern))
}
