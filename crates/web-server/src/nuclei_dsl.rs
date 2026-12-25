//! The expression language of Nuclei templates: `{{...}}` interpolation and `dsl` matchers.
use base64::Engine;
use md5::{Digest, Md5};
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Val {
    Num(f64),
    Str(Arc<str>),
    Bool(bool),
}
impl Val {
    pub(crate) fn str(value: impl AsRef<str>) -> Self {
        Val::Str(Arc::from(value.as_ref()))
    }
    pub(crate) fn text(&self) -> String {
        match self {
            Val::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => format!("{}", *n as i64),
            Val::Num(n) => n.to_string(),
            Val::Str(s) => s.to_string(),
            Val::Bool(b) => b.to_string(),
        }
    }
    fn number(&self) -> Option<f64> {
        match self {
            Val::Num(n) => Some(*n),
            Val::Str(s) => s.trim().parse().ok(),
            Val::Bool(_) => None,
        }
    }
    pub(crate) fn truthy(&self) -> bool {
        matches!(self, Val::Bool(true))
    }
}
pub(crate) type Vars = HashMap<String, Val>;

#[derive(Clone, Debug)]
pub(crate) enum Expr {
    Lit(Val),
    Var(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
}

const OPERATORS: &[&str] = &["||", "&&", "==", "!=", "=~", "!~", "<=", ">=", "<", ">", "+", "-", "*", "/", "%"];
/// name, minimum and maximum number of arguments
const FUNCTIONS: &[(&str, usize, usize)] = &[
    ("contains", 2, 2),
    ("contains_all", 2, 50),
    ("contains_any", 2, 50),
    ("starts_with", 2, 50),
    ("ends_with", 2, 50),
    ("regex", 2, 2),
    ("len", 1, 1),
    ("to_lower", 1, 1),
    ("tolower", 1, 1),
    ("to_upper", 1, 1),
    ("toupper", 1, 1),
    ("trim", 2, 2),
    ("trim_space", 1, 1),
    ("trimspace", 1, 1),
    ("trim_left", 2, 2),
    ("trim_right", 2, 2),
    ("trim_prefix", 2, 2),
    ("trim_suffix", 2, 2),
    ("replace", 3, 3),
    ("replace_regex", 3, 3),
    ("concat", 1, 50),
    ("join", 2, 50),
    ("reverse", 1, 1),
    ("repeat", 2, 2),
    ("md5", 1, 1),
    ("sha1", 1, 1),
    ("sha256", 1, 1),
    ("mmh3", 1, 1),
    ("base64", 1, 1),
    ("base64_py", 1, 1),
    ("base64_decode", 1, 1),
    ("hex_encode", 1, 1),
    ("hex_decode", 1, 1),
    ("url_encode", 1, 1),
    ("url_decode", 1, 1),
    ("html_escape", 1, 1),
    ("html_unescape", 1, 1),
    ("rand_base", 1, 2),
    ("rand_char", 0, 1),
    ("rand_text_alpha", 1, 2),
    ("rand_text_alphanumeric", 1, 2),
    ("rand_text_numeric", 1, 2),
    ("rand_int", 0, 2),
    ("to_number", 1, 1),
    ("to_string", 1, 1),
    ("unix_time", 0, 1),
    ("compare_versions", 2, 10),
];

struct Parser<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
}
impl<'a> Parser<'a> {
    fn rest(&mut self) -> &'a str {
        let rest = self.text[self.at..].trim_start();
        self.at = self.text.len() - rest.len();
        rest
    }
    fn operator(&mut self) -> Option<&'static str> {
        let rest = self.rest();
        OPERATORS.iter().find(|op| rest.starts_with(**op)).copied()
    }
    fn binary(&mut self, min: u8) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > 60 {
            return Err("expression is nested too deeply".into());
        }
        let mut left = self.unary()?;
        while let Some(op) = self.operator() {
            let level = match op {
                "||" => 1,
                "&&" => 2,
                "+" | "-" => 4,
                "*" | "/" | "%" => 5,
                _ => 3,
            };
            if level < min {
                break;
            }
            self.at += op.len();
            let right = self.binary(level + 1)?;
            left = Expr::Bin(op, Box::new(left), Box::new(right));
        }
        self.depth -= 1;
        Ok(left)
    }
    fn unary(&mut self) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > 60 {
            return Err("expression is nested too deeply".into());
        }
        let rest = self.rest();
        let first = rest.chars().next().ok_or("expression ends early")?;
        let expr = match first {
            '!' => {
                self.at += 1;
                Expr::Not(Box::new(self.unary()?))
            }
            '-' => {
                self.at += 1;
                Expr::Neg(Box::new(self.unary()?))
            }
            '(' => {
                self.at += 1;
                let inner = self.binary(1)?;
                self.expect(')')?;
                inner
            }
            '"' | '\'' | '`' => self.string(first)?,
            c if c.is_ascii_digit() => {
                let len = rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len());
                self.at += len;
                Expr::Lit(Val::Num(rest[..len].parse().map_err(|_| format!("invalid number {}", &rest[..len]))?))
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let len = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
                let name = &rest[..len];
                self.at += len;
                if self.rest().starts_with('(') {
                    self.at += 1;
                    let mut args = Vec::new();
                    if !self.rest().starts_with(')') {
                        loop {
                            args.push(self.binary(1)?);
                            if !self.rest().starts_with(',') {
                                break;
                            }
                            self.at += 1;
                        }
                    }
                    self.expect(')')?;
                    let (_, min, max) = FUNCTIONS.iter().find(|(n, _, _)| *n == name).ok_or_else(|| format!("unsupported function {name}()"))?;
                    if !(*min..=*max).contains(&args.len()) {
                        return Err(format!("{name}() has the wrong number of arguments"));
                    }
                    Expr::Call(name.into(), args)
                } else {
                    match name {
                        "true" => Expr::Lit(Val::Bool(true)),
                        "false" => Expr::Lit(Val::Bool(false)),
                        _ => Expr::Var(name.into()),
                    }
                }
            }
            c => return Err(format!("unexpected '{c}' in expression")),
        };
        self.depth -= 1;
        Ok(expr)
    }
    fn expect(&mut self, wanted: char) -> Result<(), String> {
        if !self.rest().starts_with(wanted) {
            return Err(format!("expected '{wanted}' in expression"));
        }
        self.at += 1;
        Ok(())
    }
    fn string(&mut self, quote: char) -> Result<Expr, String> {
        let mut out = String::new();
        let rest = &self.text[self.at + 1..];
        let mut chars = rest.char_indices();
        while let Some((index, c)) = chars.next() {
            if c == quote {
                self.at += 1 + index + 1;
                return Ok(Expr::Lit(Val::str(out)));
            }
            if c != '\\' || quote == '`' {
                out.push(c);
                continue;
            }
            match chars.next().map(|(_, c)| c) {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('x') => {
                    let hex: String = chars.by_ref().take(2).map(|(_, c)| c).collect();
                    out.push(u8::from_str_radix(&hex, 16).map_err(|_| "invalid \\x escape")? as char);
                }
                Some(c) if c == quote || c == '\\' => out.push(c),
                // Regular expressions are often written with single backslashes.
                Some(c) => {
                    out.push('\\');
                    out.push(c);
                }
                None => break,
            }
        }
        Err("unterminated string in expression".into())
    }
}

pub(crate) fn parse(text: &str) -> Result<Expr, String> {
    let mut parser = Parser { text, at: 0, depth: 0 };
    let expr = parser.binary(1)?;
    let rest = parser.rest();
    if !rest.is_empty() {
        return Err(format!("unexpected text in expression: {}", rest.chars().take(30).collect::<String>()));
    }
    Ok(expr)
}

pub(crate) fn eval(expr: &Expr, vars: &Vars) -> Result<Val, String> {
    Ok(match expr {
        Expr::Lit(value) => value.clone(),
        Expr::Var(name) => vars.get(name).cloned().ok_or_else(|| format!("unknown variable {name}"))?,
        Expr::Not(inner) => Val::Bool(!eval(inner, vars)?.truthy()),
        Expr::Neg(inner) => Val::Num(-eval(inner, vars)?.number().ok_or("expected a number")?),
        Expr::Bin("&&", a, b) => Val::Bool(eval(a, vars)?.truthy() && eval(b, vars)?.truthy()),
        Expr::Bin("||", a, b) => Val::Bool(eval(a, vars)?.truthy() || eval(b, vars)?.truthy()),
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval(a, vars)?, eval(b, vars)?);
            let numbers = a.number().zip(b.number());
            match *op {
                "==" | "!=" => {
                    let equal = match numbers {
                        Some((x, y)) => x == y,
                        None => a.text() == b.text(),
                    };
                    Val::Bool(equal == (*op == "=="))
                }
                "=~" | "!~" => Val::Bool(regex(&b.text())?.is_match(a.text().as_bytes()) == (*op == "=~")),
                "+" if matches!(a, Val::Str(_)) || matches!(b, Val::Str(_)) => Val::str(a.text() + &b.text()),
                _ => {
                    let (x, y) = numbers.ok_or_else(|| format!("'{op}' expects numbers"))?;
                    match *op {
                        "<" => Val::Bool(x < y),
                        ">" => Val::Bool(x > y),
                        "<=" => Val::Bool(x <= y),
                        ">=" => Val::Bool(x >= y),
                        "+" => Val::Num(x + y),
                        "-" => Val::Num(x - y),
                        "*" => Val::Num(x * y),
                        "/" if y != 0.0 => Val::Num(x / y),
                        "%" if y != 0.0 => Val::Num(x % y),
                        _ => return Err("division by zero".into()),
                    }
                }
            }
        }
        Expr::Call(name, args) => call(name, &args.iter().map(|a| eval(a, vars)).collect::<Result<Vec<_>, _>>()?)?,
    })
}

pub(crate) fn regex(pattern: &str) -> Result<regex_automata::meta::Regex, String> {
    regex_automata::meta::Builder::new()
        .configure(regex_automata::meta::Config::new().nfa_size_limit(Some(5_000_000)))
        .build(pattern)
        .map_err(|_| format!("invalid or oversized regex: {}", pattern.chars().take(120).collect::<String>()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err("invalid hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "invalid hex".to_string()))
        .collect()
}
fn mmh3(data: &[u8]) -> i32 {
    let mix = |k: u32| k.wrapping_mul(0xcc9e2d51).rotate_left(15).wrapping_mul(0x1b873593);
    let mut h = 0u32;
    let chunks = data.chunks_exact(4);
    let tail = chunks.remainder();
    for chunk in chunks {
        h = (h ^ mix(u32::from_le_bytes(chunk.try_into().unwrap())))
            .rotate_left(13)
            .wrapping_mul(5)
            .wrapping_add(0xe6546b64);
    }
    if !tail.is_empty() {
        h ^= mix(tail.iter().rev().fold(0, |k, b| (k << 8) | *b as u32));
    }
    h ^= data.len() as u32;
    h = (h ^ (h >> 16)).wrapping_mul(0x85ebca6b);
    h = (h ^ (h >> 13)).wrapping_mul(0xc2b2ae35);
    (h ^ (h >> 16)) as i32
}
fn random(count: usize, alphabet: &[u8]) -> String {
    let mut out = String::new();
    while out.len() < count.min(10_000) {
        out.extend(uuid::Uuid::new_v4().as_bytes()[..6].iter().map(|b| alphabet[*b as usize % alphabet.len()] as char));
    }
    out.truncate(count.min(10_000));
    out
}
const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
pub(crate) fn random_text(count: usize) -> String {
    random(count, ALNUM)
}

fn call(name: &str, args: &[Val]) -> Result<Val, String> {
    let text = |i: usize| args.get(i).map(Val::text).unwrap_or_default();
    let count = |i: usize| {
        args.get(i)
            .and_then(Val::number)
            .filter(|n| *n >= 0.0 && *n <= 100_000.0)
            .map(|n| n as usize)
            .ok_or_else(|| format!("{name}() expects a number"))
    };
    let alphabet = |default: &[u8]| match text(1) {
        chars if !chars.is_empty() && chars.is_ascii() => chars.into_bytes(),
        _ => default.to_vec(),
    };
    let rest = || (1..args.len()).map(text);
    let engine = base64::engine::general_purpose::STANDARD;
    let out = match name {
        "contains" => return Ok(Val::Bool(text(0).contains(&text(1)))),
        "contains_all" => return Ok(Val::Bool(rest().all(|v| text(0).contains(&v)))),
        "contains_any" => return Ok(Val::Bool(rest().any(|v| text(0).contains(&v)))),
        "starts_with" => return Ok(Val::Bool(rest().any(|v| text(0).starts_with(&v)))),
        "ends_with" => return Ok(Val::Bool(rest().any(|v| text(0).ends_with(&v)))),
        "regex" => return Ok(Val::Bool(regex(&text(0))?.is_match(text(1).as_bytes()))),
        "len" => return Ok(Val::Num(text(0).len() as f64)),
        "mmh3" => mmh3(text(0).as_bytes()).to_string(),
        "to_number" => return Ok(Val::Num(args[0].number().ok_or("to_number() expects a number")?)),
        "unix_time" => return Ok(Val::Num(chrono::Utc::now().timestamp() as f64 + args.first().and_then(Val::number).unwrap_or(0.0))),
        "rand_int" => {
            let min = args.first().and_then(Val::number).unwrap_or(0.0) as i64;
            let max = (args.get(1).and_then(Val::number).unwrap_or(2_147_483_647.0) as i64).max(min.saturating_add(1));
            let raw = u64::from_le_bytes(uuid::Uuid::new_v4().as_bytes()[8..].try_into().unwrap()) >> 8;
            return Ok(Val::Num((min + (raw % (max - min) as u64) as i64) as f64));
        }
        "compare_versions" => {
            let version = |s: &str| {
                s.trim()
                    .trim_start_matches('v')
                    .split(['.', '-', '+'])
                    .map(|p| p.parse::<u64>().unwrap_or(0))
                    .chain(std::iter::repeat(0))
                    .take(6)
                    .collect::<Vec<_>>()
            };
            let current = version(&text(0));
            for constraint in rest() {
                let constraint = constraint.trim().to_string();
                let split = constraint.find(|c: char| !"<>=! ".contains(c)).unwrap_or(constraint.len());
                let (op, wanted) = (constraint[..split].trim(), version(&constraint[split..]));
                let holds = match op {
                    "<" => current < wanted,
                    "<=" => current <= wanted,
                    ">" => current > wanted,
                    ">=" => current >= wanted,
                    "!=" => current != wanted,
                    "" | "=" | "==" => current == wanted,
                    _ => return Err(format!("invalid version constraint {constraint}")),
                };
                if !holds {
                    return Ok(Val::Bool(false));
                }
            }
            return Ok(Val::Bool(true));
        }
        "to_lower" | "tolower" => text(0).to_lowercase(),
        "to_upper" | "toupper" => text(0).to_uppercase(),
        "trim" => text(0).trim_matches(|c| text(1).contains(c)).into(),
        "trim_left" => text(0).trim_start_matches(|c| text(1).contains(c)).into(),
        "trim_right" => text(0).trim_end_matches(|c| text(1).contains(c)).into(),
        "trim_space" | "trimspace" => text(0).trim().into(),
        "trim_prefix" => text(0).strip_prefix(&text(1)).map(String::from).unwrap_or_else(|| text(0)),
        "trim_suffix" => text(0).strip_suffix(&text(1)).map(String::from).unwrap_or_else(|| text(0)),
        "replace" => text(0).replace(&text(1), &text(2)),
        "replace_regex" => {
            let (source, re) = (text(0), regex(&text(1))?);
            let mut out = String::new();
            let mut last = 0;
            for m in re.find_iter(source.as_bytes()) {
                out.push_str(&source[last..m.start()]);
                out.push_str(&text(2));
                last = m.end();
            }
            out + &source[last..]
        }
        "concat" => args.iter().map(Val::text).collect(),
        "join" => rest().collect::<Vec<_>>().join(&text(0)),
        "reverse" => text(0).chars().rev().collect(),
        "repeat" => {
            let (value, times) = (text(0), count(1)?);
            if value.len().saturating_mul(times) > 1_000_000 {
                return Err("repeat() result is too large".into());
            }
            value.repeat(times)
        }
        "md5" => hex(&Md5::digest(text(0).as_bytes())),
        "sha1" => hex(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, text(0).as_bytes()).as_ref()),
        "sha256" => hex(ring::digest::digest(&ring::digest::SHA256, text(0).as_bytes()).as_ref()),
        "base64" => engine.encode(text(0)),
        // Python's encodebytes: a newline after every 76 characters and at the end.
        "base64_py" => engine.encode(text(0)).as_bytes().chunks(76).map(|c| format!("{}\n", String::from_utf8_lossy(c))).collect(),
        "base64_decode" => String::from_utf8_lossy(&engine.decode(text(0).trim()).map_err(|_| "invalid base64")?).into_owned(),
        "hex_encode" => hex(text(0).as_bytes()),
        "hex_decode" => String::from_utf8_lossy(&unhex(&text(0))?).into_owned(),
        "url_encode" => text(0)
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect(),
        "url_decode" => {
            let source = text(0).replace('+', " ");
            let bytes = source.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                let decoded = (bytes[i] == b'%').then(|| source.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
                out.push(decoded.unwrap_or(bytes[i]));
                i += if decoded.is_some() { 3 } else { 1 };
            }
            String::from_utf8_lossy(&out).into_owned()
        }
        "html_escape" => text(0)
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;"),
        "html_unescape" => text(0)
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&#34;", "\"")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&"),
        "rand_base" | "rand_text_alphanumeric" => random(count(0)?, &alphabet(ALNUM)),
        "rand_text_alpha" => random(count(0)?, &alphabet(ALPHA)),
        "rand_text_numeric" => random(count(0)?, &alphabet(b"0123456789")),
        "rand_char" => random(1, if args.is_empty() { ALPHA.to_vec() } else { text(0).into_bytes() }.as_slice()),
        "to_string" => text(0),
        _ => return Err(format!("unsupported function {name}()")),
    };
    Ok(Val::str(out))
}

/// End of the `{{` expression that starts `text`, ignoring braces inside quoted strings.
fn closing(text: &str) -> Option<usize> {
    let mut quote = None;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match (quote, bytes[i]) {
            (Some(_), b'\\') => i += 1,
            (Some(q), c) if c == q => quote = None,
            (None, b'"' | b'\'') => quote = Some(bytes[i]),
            (None, b'}') if bytes.get(i + 1) == Some(&b'}') => return Some(i),
            _ => {}
        }
        i += 1;
    }
    text.find("}}")
}

/// Replace every `{{variable}}` and `{{expression}}`. With `strict`, an unresolved one is an error.
pub(crate) fn interpolate(text: &str, vars: &Vars, strict: bool) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let inner = &rest[start + 2..];
        let Some(end) = closing(inner) else {
            out.push_str("{{");
            rest = inner;
            continue;
        };
        let name = inner[..end].trim();
        let value = match vars.get(name) {
            Some(value) => Ok(value.clone()),
            None => parse(name).and_then(|expr| eval(&expr, vars)),
        };
        match value {
            Ok(value) => out.push_str(&value.text()),
            Err(error) if strict => return Err(format!("cannot resolve {{{{{}}}}}: {error}", name.chars().take(80).collect::<String>())),
            Err(_) => out.push_str(&rest[start..start + 2 + end + 2]),
        }
        rest = &inner[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(text: &str) -> String {
        let vars = Vars::from([
            ("status_code".into(), Val::Num(200.0)),
            ("body".into(), Val::str("Hello root:x:0:0:")),
            ("a".into(), Val::str("x")),
        ]);
        eval(&parse(text).unwrap(), &vars).unwrap().text()
    }
    #[test]
    fn evaluates_operators_with_nuclei_precedence() {
        for (text, wanted) in [
            ("status_code == 200 && contains(body, 'root:')", "true"),
            ("status_code==500 || !contains(tolower(body), \"zzz\")", "true"),
            ("1 + 2 * 3 == 7", "true"),
            ("10 - 3 - 2", "5"),
            ("(1+2)*3", "9"),
            ("body =~ 'root:.*:0:0:'", "true"),
            ("regex('root:\\d', body)", "false"),
            ("len(a) < 2 && status_code != 404", "true"),
            ("'1' + a", "1x"),
        ] {
            assert_eq!(run(text), wanted, "{text}");
        }
        assert!(parse("contains(body").is_err());
        assert!(parse("system('id')").unwrap_err().contains("unsupported function"));
        assert!(parse(&"(".repeat(10_000)).is_err());
        assert!(eval(&parse("missing == 1").unwrap(), &Vars::new()).is_err());
    }
    #[test]
    fn helper_functions_match_known_values() {
        for (text, wanted) in [
            ("md5('abc')", "900150983cd24fb0d6963f7d28e17f72"),
            ("sha1('abc')", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            ("mmh3('hello')", "613153351"),
            ("base64('ab')", "YWI="),
            ("base64_py('ab')", "YWI=\n"),
            ("hex_decode(hex_encode('hi'))", "hi"),
            ("url_encode('a b/c')", "a%20b%2Fc"),
            ("url_decode('a%20b%2Fc')", "a b/c"),
            ("replace_regex('a1b22','[0-9]+','-')", "a-b-"),
            ("compare_versions('1.2.10', '>= 1.2.3', '< 2.0')", "true"),
            ("compare_versions('v3.0', '< 2.0')", "false"),
        ] {
            assert_eq!(run(text), wanted, "{text}");
        }
    }
    #[test]
    fn interpolates_variables_and_expressions() {
        let vars = Vars::from([("interactsh-url".into(), Val::str("cb.test/1")), ("n".into(), Val::Num(7.0))]);
        assert_eq!(interpolate("http://{{interactsh-url}}/{{n}}{{ n + 1 }}", &vars, true).unwrap(), "http://cb.test/1/78");
        assert_eq!(interpolate("{{concat('}}', n)}}", &vars, true).unwrap(), "}}7");
        assert!(interpolate("{{nope}}", &vars, true).is_err());
        assert_eq!(interpolate("{{nope}} {{", &vars, false).unwrap(), "{{nope}} {{");
    }
}
