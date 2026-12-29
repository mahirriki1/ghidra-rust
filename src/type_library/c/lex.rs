//! No macro expansion, include search, conditional evaluation or command
//! execution. The only state carried by a token is declarative packing.
use super::{Header, MAX_TOKEN_BYTES, Site, Warnings};
use crate::type_store::Packing;

const MAX_PACK_DEPTH: usize = 32;
const MAX_DIRECTIVE: usize = 1024;

#[derive(Clone, Copy, Debug)]
pub(super) struct Token<'a> {
    pub text: &'a str,
    pub site: Site,
    pub pack: Packing,
}

pub(super) fn identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[derive(Default)]
enum Guard<'a> {
    #[default]
    None,
    ExpectDefine(&'a str),
    Inside,
    Closed,
}

struct Directives<'a> {
    header: &'a Header,
    guard: Guard<'a>,
    pack: Packing,
    stack: Vec<Packing>,
}

impl<'a> Directives<'a> {
    fn parse(
        &mut self,
        line: &'a str,
        site: Site,
        at_start: bool,
        warnings: &mut Warnings,
    ) -> Result<(), String> {
        if line.len() > MAX_DIRECTIVE {
            return Err("Preprocessor line is too long".into());
        }
        let text = line.split("//").next().unwrap().trim();
        let text = match text.split_once("/*") {
            Some((start, comment))
                if comment.ends_with("*/") && !comment[..comment.len() - 2].contains("*/") =>
            {
                start.trim_end()
            }
            Some(_) => {
                return Err(
                    "Only trailing single-line comments are supported on directives".into(),
                );
            }
            None => text,
        };
        let text = text.strip_prefix('#').expect("directive").trim_start();
        let n = text
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
            .count();
        let (op, tail) = text.split_at(n);
        let tail = tail.trim();
        if let Guard::ExpectDefine(name) = self.guard {
            let mut parts = tail.split_ascii_whitespace();
            if op != "define"
                || parts.next() != Some(name)
                || !matches!(parts.next(), None | Some("1"))
                || parts.next().is_some()
            {
                return Err("Expected a matching #define for the outer include guard".into());
            }
            self.guard = Guard::Inside;
            return Ok(());
        }
        match op {
            "ifndef"
                if at_start
                    && matches!(self.guard, Guard::None)
                    && identifier(tail)
                    && tail.len() <= MAX_TOKEN_BYTES =>
            {
                self.guard = Guard::ExpectDefine(tail)
            }
            "endif" if matches!(self.guard, Guard::Inside) && tail.is_empty() => {
                self.guard = Guard::Closed
            }
            "if" | "ifdef" | "ifndef" | "endif" | "else" | "elif" => {
                return Err("Conditional compilation is unsupported. Supply the chosen declarations, without conditional directives".into());
            }
            "include" => {
                warnings.add(site, &self.header.name, "Ignored #include. Only explicitly selected headers and project types are available.");
            }
            "pragma" if tail == "once" => (),
            "pragma" if tail.starts_with("pack") => self.packing(tail)?,
            "define" | "undef" => return Err(
                "Macros are not expanded. Replace macros with literal values or enum constants."
                    .into(),
            ),
            _ => {
                return Err(format!(
                    "Unsupported directive #{}. Preprocessing is disabled.",
                    op.chars().take(48).collect::<String>()
                ));
            }
        }
        Ok(())
    }

    fn packing(&mut self, text: &str) -> Result<(), String> {
        fn value(text: &str) -> Result<Packing, String> {
            match text {
                "1" => Ok(Packing::Value(1)),
                "2" => Ok(Packing::Value(2)),
                "4" => Ok(Packing::Value(4)),
                "8" => Ok(Packing::Value(8)),
                "16" => Ok(Packing::Value(16)),
                _ => Err("Expected #pragma pack with 1, 2, 4, 8 or 16".into()),
            }
        }
        let args = text[4..]
            .trim_start()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or("Malformed #pragma pack")?
            .trim();
        if args == "pop" {
            self.pack = self.stack.pop().ok_or("Unmatched #pragma pack(pop)")?;
        } else if let Some(rest) = args.strip_prefix("push") {
            if self.stack.len() >= MAX_PACK_DEPTH {
                return Err("Too many nested #pragma pack pushes".into());
            }
            self.stack.push(self.pack);
            if !rest.is_empty() {
                let argument = rest
                    .trim_start()
                    .strip_prefix(',')
                    .ok_or("Malformed #pragma pack(push, n)")?;
                self.pack = value(argument.trim())?;
            }
        } else {
            self.pack = if args.is_empty() {
                Packing::Default
            } else {
                value(args)?
            };
        }
        Ok(())
    }
}

pub(super) fn lex<'a>(
    header: &'a Header,
    file: usize,
    remaining: &mut usize,
    warnings: &mut Warnings,
    map: Option<(&[Header], &[Site])>,
) -> Result<Vec<Token<'a>>, String> {
    let mut tokens = Vec::<Token<'a>>::new();
    let mut directives = Directives {
        header,
        guard: Guard::None,
        pack: Packing::Default,
        stack: Vec::new(),
    };
    let mut block = None;
    let mut nesting = 0usize;
    let mut site = Site {
        file,
        line: 1,
        column: 1,
    };
    let text = header.text.strip_prefix('\u{feff}').unwrap_or(&header.text);
    for (line_no, line) in text.lines().enumerate() {
        let filename = if let Some((headers, lines)) = map {
            site = *lines
                .get(line_no)
                .ok_or("Missing preprocessing source line")?;
            &headers[site.file].name
        } else {
            site.line = line_no as u32 + 1;
            &header.name
        };
        site.column = 1;
        if line.as_bytes().contains(&0) || line.ends_with('\\') {
            return Err(site.error(
                filename,
                "Embedded NULs and line continuations are unsupported",
            ));
        }
        let mut i = 0;
        let mut first = true;
        while i < line.len() {
            site.column = i as u32 + 1;
            let rest = &line[i..];
            let fail = |reason: &str| site.error(filename, reason);
            if block.is_some() {
                let Some(end) = rest.find("*/") else { break };
                block = None;
                i += end + 2;
                continue;
            }
            let byte = rest.as_bytes()[0];
            if byte.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if rest.starts_with("//") {
                break;
            }
            if rest.starts_with("/*") {
                block = Some(site);
                i += 2;
                continue;
            }
            if matches!(directives.guard, Guard::Closed) {
                return Err(fail("The outer include guard must cover the complete file"));
            }
            if byte == b'#' && first {
                if nesting != 0 || tokens.last().is_some_and(|t| t.text != ";") {
                    return Err(fail("Directives inside a declaration are unsupported"));
                }
                directives
                    .parse(rest, site, tokens.is_empty(), warnings)
                    .map_err(|s| fail(&s))?;
                break;
            }
            if matches!(directives.guard, Guard::ExpectDefine(_)) {
                return Err(fail("Missing #define for the outer include guard"));
            }
            first = false;
            let width = if byte.is_ascii_alphanumeric() || byte == b'_' {
                rest.bytes()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                    .count()
            } else if rest.starts_with("...") {
                3
            } else if rest.starts_with("<<") || rest.starts_with(">>") {
                2
            } else if ["++", "--", "&&", "||"]
                .iter()
                .any(|op| rest.starts_with(op))
            {
                return Err(fail(
                    "Increment, decrement and logical operators are unsupported",
                ));
            } else if byte == b'\''
                && rest.as_bytes().get(2) == Some(&b'\'')
                && rest.as_bytes()[1].is_ascii_graphic()
                && rest.as_bytes()[1] != b'\\'
            {
                3
            } else if b"{}()[];,=:*+-/%|&^~".contains(&byte) {
                1
            } else {
                return Err(fail(
                    "Unsupported C token. Use declarations without strings, macros, or C++ syntax.",
                ));
            };
            if width > MAX_TOKEN_BYTES {
                return Err(fail("C identifier or literal is too long"));
            }
            *remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| fail("C header token limit exceeded"))?;
            match byte {
                b'(' | b'{' | b'[' => nesting += 1,
                b')' | b'}' | b']' => nesting = nesting.saturating_sub(1),
                _ => (),
            }
            tokens.push(Token {
                text: &rest[..width],
                site,
                pack: directives.pack,
            });
            i += width;
        }
        site.column = line.len() as u32 + 1;
    }
    let filename = map.map_or(&header.name, |(headers, _)| &headers[site.file].name);
    if let Some(start) = block {
        return Err(start.error(&header.name, "Unterminated comment"));
    }
    if !matches!(directives.guard, Guard::None | Guard::Closed) {
        return Err(site.error(filename, "Unterminated include guard"));
    }
    if !directives.stack.is_empty() {
        return Err(site.error(filename, "Missing #pragma pack(pop) before end of header"));
    }
    tokens.push(Token {
        text: "",
        site,
        pack: directives.pack,
    });
    Ok(tokens)
}
