//! One path for all spellings of it.
//!
//! `/%61dmin`, `/./admin`, `/x/../admin` and `//admin` can all mean `/admin` to a
//! backend. If routing took them for other paths, a client could choose a route
//! without the filters of the one for `/admin`.

use std::borrow::Cow;

/// The path that authorization servers and the backend get: unreserved
/// characters are decoded and dot segments resolved (RFC 3986 §6.2.2). All else
/// stays as the client sent it, because it can matter to a backend: a doubled
/// slash in the key of an object, or `%2B` instead of `+`.
pub fn forwarded_path(path: &str) -> Cow<'_, str> {
    let decoded = decode(path, is_unreserved, false);
    if has_dot_segment(&decoded) {
        Cow::Owned(resolve_dots(&decoded))
    } else {
        decoded
    }
}

/// Whether `path` has nothing that [`matching_path`] or [`with_decoded_slashes`]
/// changes: no percent sign, no backslash and no doubled slash. This is one pass
/// without branches, because every request takes it.
pub fn is_plain(path: &str) -> bool {
    let bytes = path.as_bytes();
    let special = |byte: u8| (byte == b'%') | (byte == b'\\');
    let next = bytes.iter().skip(1);
    let found = bytes.iter().zip(next).fold(false, |found, (&byte, &next)| {
        found | special(byte) | ((byte == b'/') & (next == b'/'))
    });
    !found && !bytes.last().is_some_and(|&byte| special(byte))
}

/// The form of a path that routes are matched with, for the path of a request
/// (after [`forwarded_path`]) and that of a route. Every character that may
/// stand in a path is decoded, and repeated slashes count as one.
pub fn matching_path(path: &str) -> Cow<'_, str> {
    let decoded = decode(path, is_path_character, true);
    if decoded.contains("//") {
        Cow::Owned(join_slashes(&decoded))
    } else {
        decoded
    }
}

/// The path for a backend that takes `%2F`, `%5C` and `\` for slashes, if
/// `matching` (from [`matching_path`]) has any. It can have dot segments. What
/// they stand for depends on what the backend decodes and does first.
pub fn with_decoded_slashes(matching: &str) -> Option<String> {
    const SLASHES: [&str; 3] = ["%2F", "%5C", "\\"];
    SLASHES
        .iter()
        .any(|slash| matching.contains(slash))
        .then(|| {
            let decoded = SLASHES
                .iter()
                .fold(matching.to_string(), |path, slash| path.replace(slash, "/"));
            join_slashes(&decoded)
        })
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// What RFC 3986 calls `pchar`, without the percent sign.
fn is_path_character(byte: u8) -> bool {
    is_unreserved(byte) || b"!$&'()*+,;=:@".contains(&byte)
}

/// Decode the percent-encoded characters that `plain` accepts, and write the
/// other ones with uppercase digits if `uppercase` is set.
fn decode(path: &str, plain: impl Fn(u8) -> bool, uppercase: bool) -> Cow<'_, str> {
    if !path.contains('%') {
        return Cow::Borrowed(path);
    }
    let mut decoded = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(at) = rest.find('%') {
        decoded.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some((triplet, byte)) = rest
            .get(..3)
            .and_then(|triplet| Some((triplet, u8::from_str_radix(&triplet[1..], 16).ok()?)))
        else {
            decoded.push('%');
            rest = &rest[1..];
            continue;
        };
        if plain(byte) {
            decoded.push(char::from(byte));
        } else if uppercase {
            decoded.push_str(&triplet.to_ascii_uppercase());
        } else {
            decoded.push_str(triplet);
        }
        rest = &rest[3..];
    }
    decoded.push_str(rest);
    Cow::Owned(decoded)
}

pub fn has_dot_segment(path: &str) -> bool {
    path.contains("/.") && path.split('/').any(|segment| matches!(segment, "." | ".."))
}

/// Resolve `.` and `..` (RFC 3986 §5.2.4). All other segments stay, also the
/// empty ones.
fn resolve_dots(path: &str) -> String {
    let mut resolved = String::with_capacity(path.len());
    let mut segments = path.strip_prefix('/').unwrap_or(path).split('/').peekable();
    while let Some(segment) = segments.next() {
        match segment {
            "." => {}
            ".." => resolved.truncate(resolved.rfind('/').unwrap_or(0)),
            _ => {
                resolved.push('/');
                resolved.push_str(segment);
                continue;
            }
        }
        // The path of a directory keeps its slash.
        if segments.peek().is_none() {
            resolved.push('/');
        }
    }
    resolved
}

fn join_slashes(path: &str) -> String {
    let mut joined = String::with_capacity(path.len());
    for character in path.chars() {
        if character != '/' || !joined.ends_with('/') {
            joined.push(character);
        }
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_spellings_of_a_path_match_as_one() {
        for (sent, forwarded, matching) in [
            // As sent.
            ("/", "/", "/"),
            ("/admin/users", "/admin/users", "/admin/users"),
            ("/admin/", "/admin/", "/admin/"),
            (
                "/.well-known/x.y/..z/...",
                "/.well-known/x.y/..z/...",
                "/.well-known/x.y/..z/...",
            ),
            // Unreserved characters.
            ("/%61dmin/%7Euser%2d1", "/admin/~user-1", "/admin/~user-1"),
            // Dot segments, also encoded ones.
            ("/./admin", "/admin", "/admin"),
            ("/public/../admin", "/admin", "/admin"),
            ("/public/%2e%2E/admin", "/admin", "/admin"),
            ("/../../admin", "/admin", "/admin"),
            ("/admin/x/..", "/admin/", "/admin/"),
            ("/admin/.", "/admin/", "/admin/"),
            ("/..", "/", "/"),
            // Other empty segments are not touched.
            ("/objects/a//b/./c", "/objects/a//b/c", "/objects/a/b/c"),
            ("/objects/a//b/../c//", "/objects/a//c//", "/objects/a/c/"),
            ("/public/..//admin", "//admin", "/admin"),
            ("/public//../admin", "/public/admin", "/public/admin"),
            ("/a//..", "/a/", "/a/"),
            ("//..", "/", "/"),
            // Repeated slashes are kept for the backend.
            ("//admin//users//", "//admin//users//", "/admin/users/"),
            ("//", "//", "/"),
            // So are characters with a meaning of their own.
            (
                "/v1/items%3adelete",
                "/v1/items%3adelete",
                "/v1/items:delete",
            ),
            ("/a%2Bb%40c", "/a%2Bb%40c", "/a+b@c"),
            // No character of a path as such.
            (
                "/caf%c3%a9/a%20b%25",
                "/caf%c3%a9/a%20b%25",
                "/caf%C3%A9/a%20b%25",
            ),
            ("/a%2fb%5cc", "/a%2fb%5cc", "/a%2Fb%5Cc"),
            // Decoded once only.
            ("/%2561dmin", "/%2561dmin", "/%2561dmin"),
            // Not an encoded character.
            ("/a%", "/a%", "/a%"),
            ("/a%2", "/a%2", "/a%2"),
            ("/a%zz%61", "/a%zza", "/a%zza"),
            ("/a%é", "/a%é", "/a%é"),
            ("/a%+1", "/a%+1", "/a%+1"),
        ] {
            assert_eq!(forwarded_path(sent), forwarded, "{sent}");
            assert_eq!(matching_path(forwarded), matching, "{sent}");
            // Both forms are final.
            assert_eq!(forwarded_path(forwarded), forwarded, "{sent}");
            assert_eq!(matching_path(matching), matching, "{sent}");
        }
    }

    #[test]
    fn a_usual_path_is_not_copied() {
        for path in ["/", "/api/v1/users", "/.well-known/x", "/a.b/c;d=1:e@f"] {
            assert!(matches!(forwarded_path(path), Cow::Borrowed(_)), "{path}");
            assert!(matches!(matching_path(path), Cow::Borrowed(_)), "{path}");
        }
    }

    #[test]
    fn a_plain_path_has_one_reading() {
        let long = format!("/{}", "a".repeat(40));
        for special in ["%", "%61", "%2F", "\\", "//"] {
            for at in 0..=long.len() {
                let path = format!("{}{special}{}", &long[..at], &long[at..]);
                assert!(!is_plain(&path), "{path}");
            }
        }
        for path in ["", "/", "/a/b/", "/./a/../b", "/é/a.b;c=1", &long] {
            assert!(is_plain(path), "{path}");
            assert_eq!(matching_path(path), path);
            assert_eq!(with_decoded_slashes(path), None);
        }
    }

    #[test]
    fn encoded_slashes_have_a_second_reading() {
        for (path, want) in [
            ("/a/b", None),
            ("/a%20b", None),
            ("/projects/group%2Fname", Some("/projects/group/name")),
            ("/%2Fadmin", Some("/admin")),
            ("/a%5Cb\\c", Some("/a/b/c")),
            ("/a%2F.b%2F..c", Some("/a/.b/..c")),
        ] {
            let decoded = with_decoded_slashes(path);
            assert_eq!(decoded.as_deref(), want, "{path}");
            assert!(
                !decoded.is_some_and(|path| has_dot_segment(&path)),
                "{path}"
            );
        }
        // Does the last one mean `/admin` or `/public/admin`?
        for path in [
            "/public/..%2Fadmin",
            "/public%2F..%2Fadmin",
            "/public%5C..%5Cadmin",
            "/public\\..\\admin",
            "/a%2F.",
            "/public%2F%2F..%2Fadmin",
        ] {
            let decoded = with_decoded_slashes(path);
            assert!(decoded.is_some_and(|path| has_dot_segment(&path)), "{path}");
        }
    }
}
