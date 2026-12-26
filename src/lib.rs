//! An operator's rules for the commands an agent runs, in the shape Claude
//! Code's permission rules have: `allow`, `ask` and `deny` lists of command
//! patterns, `*` standing in for any text (spaces included). Checked deny,
//! then ask, then allow; the first list with a match decides, however
//! specific another list's rule is.
//!
//! A command is taken apart at `&&`, `||`, `;`, `|`, `|&`, `&` and line
//! breaks, wrappers that run their argument (`timeout 30`, `nice`, `nohup`,
//! `sudo`, …) are taken off, and each part is matched on its own: a deny or
//! ask rule matching any part decides, an allow rule must cover every part
//! (a read included). A command allow rules
//! cannot see through — a substitution, a subshell, a write by redirection,
//! a quote left open, a comment, a here-document, `$'…'`, an expansion that
//! does more than name a variable, white space only some shells split at — is
//! never allowed by a rule; deny and ask rules still look inside it.
//!
//! Where a quote ends is the shell's own to say, so the rules are asked for the
//! [`Shell`] the command is given to.
//!
//! Deny and ask rules also see a command with `env`, `timeout`, `stdbuf`, the
//! keyword before it (`then rm …`) and the like taken off, and a program named
//! by its path by its name
//! (`/bin/rm` meets `rm *`). Otherwise rules match the text written, not the
//! program run: `rm *` in `deny` does not stop `sh -c 'rm …'`. They state
//! what to ask about and what never to do, and are not a boundary around a
//! program.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};


pub const MAX_RULES: usize = 256;
pub const MAX_RULE_LEN: usize = 512;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRules {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub ask: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

/// The shell a command is given to, whose reading of quotes and operators says
/// where its parts end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shell {
    /// `sh`, bash, zsh, fish and their kin.
    Posix,
    /// PowerShell or cmd.exe: which one a Windows machine answers with is its
    /// setting, so a command is allowed only as both read it.
    Windows,
    /// Unknown target shell: deny/ask checks both POSIX and Windows readings,
    /// and allow rules pass only when both POSIX and Windows parse the command
    /// cleanly into the exact same parts.
    Any,
}

impl Shell {
    /// The one of the machine this runs on.
    pub const HOST: Shell = if cfg!(windows) { Shell::Windows } else { Shell::Posix };
}

/// What the rules say about a command; the rule that said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleVerdict {
    Deny(String),
    Ask(String),
    /// Every part is covered: by these rules, or as a known read.
    Allow(String),
    /// No rule speaks to it.
    None,
}

impl CommandRules {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.ask.is_empty() && self.deny.is_empty()
    }

    /// Why the rules cannot be stored, naming the list and the rule.
    pub fn check(&self) -> Result<(), String> {
        for (list, rules) in [("allow", &self.allow), ("ask", &self.ask), ("deny", &self.deny)] {
            if rules.len() > MAX_RULES {
                return Err(format!("{list}: at most {MAX_RULES} rules"));
            }
            for r in rules {
                let p = pattern_of(r);
                if p.is_empty() || r.len() > MAX_RULE_LEN || r.chars().any(char::is_control) {
                    return Err(format!("{list}: invalid rule `{r}`"));
                }
                // An allow rule that starts with a wildcard allows any
                // program: say so rather than store it.
                if list == "allow" && p.starts_with('*') {
                    return Err(format!("allow: `{r}` would allow any command; name the command first"));
                }
            }
        }
        Ok(())
    }

    /// What the rules say about [command], given to [shell].
    pub fn verdict(&self, command: &str, shell: Shell) -> RuleVerdict {
        let wide = candidates(command, shell);
        if let Some(r) = first_match(&self.deny, &wide, shell) {
            return RuleVerdict::Deny(r);
        }
        if let Some(r) = first_match(&self.ask, &wide, shell) {
            return RuleVerdict::Ask(r);
        }
        if self.allow.is_empty() {
            return RuleVerdict::None;
        }
        let Some(parts) = parts(command, shell) else { return RuleVerdict::None };
        let mut by = None;
        for part in &parts {
            let p = unwrapped(part, shell);
            match self.allow.iter().find(|r| matches(&pattern_of(r), &p)) {
                Some(r) => by = by.or_else(|| Some(r.clone())),
                None => return RuleVerdict::None,
            }
        }
        match by {
            Some(r) => RuleVerdict::Allow(r),
            None => RuleVerdict::None,
        }
    }
}

/// The allow rule an "always allow" offers for [command], in the shape
/// Claude Code offers: its first two words then ` *` (`systemctl restart *`)
/// when more follows a plain second word, otherwise word for word, wrappers
/// (`sudo`) left off. `None` when one rule cannot allow it: a substitution or
/// a write redirect, or more than one part.
pub fn suggest(command: &str, shell: Shell) -> Option<String> {
    let parts = parts(command, shell)?;
    let [part] = parts.as_slice() else { return None };
    let part = unwrapped(part, shell);
    let words: Vec<&str> = part.split_whitespace().collect();
    let plain = |w: &str| !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:@+".contains(c)) && !w.starts_with('-');
    let wide = match words.as_slice() {
        [first, second, _, ..] if plain(first) && plain(second) => Some(format!("{first} {second} *")),
        _ => None,
    };
    let rules = |r: &String| CommandRules { allow: vec![r.clone()], ..Default::default() };
    [wide, Some(collapse(&part))]
        .into_iter()
        .flatten()
        .find(|r| rules(r).check().is_ok() && matches!(rules(r).verdict(command, shell), RuleVerdict::Allow(_)))
}

/// [part] as an allow rule is held against it. `sudo`, `TZ=UTC` and the rest
/// run nothing by themselves only where the shell is known to be POSIX.
fn unwrapped(part: &str, shell: Shell) -> String {
    match shell {
        Shell::Posix => strip_wrappers(part, false),
        Shell::Windows | Shell::Any => part.to_string(),
    }
}

/// The first of the deny or ask [rules] one of [candidates] meets. A Windows
/// shell knows no case in a program's name, and so neither do they (and
/// [`Shell::Any`] stays case-insensitive so Windows denies are never bypassed).
fn first_match(rules: &[String], candidates: &[String], shell: Shell) -> Option<String> {
    let fold_case = matches!(shell, Shell::Windows | Shell::Any);
    let cased = |s: &str| if fold_case { s.to_lowercase() } else { s.to_string() };
    let candidates: Vec<String> = candidates.iter().map(|c| cased(c)).collect();
    rules.iter().find(|r| {
        let p = cased(&pattern_of(r));
        candidates.iter().any(|c| matches(&p, c))
    }).cloned()
}

/// A rule's pattern: `Bash(…)` and `run_command(…)` are taken off, a
/// trailing `:*` is ` *`, runs of white space are one space.
pub fn pattern_of(rule: &str) -> String {
    let mut r = rule.trim();
    for prefix in ["Bash(", "run_command("] {
        if let Some(inner) = r.strip_prefix(prefix).and_then(|x| x.strip_suffix(')')) {
            r = inner.trim();
        }
    }
    let r = match r.strip_suffix(":*") {
        Some(head) => format!("{head} *"),
        None => r.to_string(),
    };
    collapse(&r)
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether [pattern] matches all of [command]. `*` is any text; a trailing
/// ` *` that is the only wildcard also matches the bare command.
pub fn matches(pattern: &str, command: &str) -> bool {
    let command = collapse(command);
    let wildcards = pattern.matches('*').count();
    if wildcards == 1
        && let Some(head) = pattern.strip_suffix(" *")
        && command == head
    {
        return true;
    }
    glob(pattern, &command)
}

/// [text] against [pattern] whole, `*` being any text (none included): the
/// text before the first `*` leads, the text after the last ends it, and the
/// pieces between appear in order, each as early as it can. No regex, which
/// would be compiled for every rule and every part of every command.
fn glob(pattern: &str, text: &str) -> bool {
    let mut pieces = pattern.split('*');
    let first = pieces.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else { return false };
    let pieces: Vec<&str> = pieces.collect();
    let Some((last, middle)) = pieces.split_last() else { return rest.is_empty() };
    for piece in middle {
        let Some(at) = rest.find(piece) else { return false };
        rest = &rest[at + piece.len()..];
    }
    rest.ends_with(last)
}

/// Every command [command] runs when [shell] is given it, each as it is
/// written, or `None` when they do not show all it does: one that cannot be
/// taken apart ([`subcommands`]), runs or expands something out of sight,
/// writes by redirection, or is read differently from one shell to the next.
pub fn parts(command: &str, shell: Shell) -> Option<Vec<String>> {
    if shell == Shell::Any {
        let posix = parts(command, Shell::Posix)?;
        let win = parts(command, Shell::Windows)?;
        return (posix == win).then_some(posix);
    }
    let command = &line_ends(command, shell);
    if command.contains(is_odd_space) {
        return None;
    }
    match shell {
        Shell::Posix if hides(command) || writes(command) => None,
        Shell::Posix => subcommands(command),
        Shell::Windows => windows_parts(command),
        Shell::Any => unreachable!(),
    }
}

/// [command] with its lines ended by a line feed alone, where the shell takes
/// a carriage return before it for a part of the end. A POSIX shell does not:
/// `uniq a ␍␊` writes a file of that name.
fn line_ends(command: &str, shell: Shell) -> Cow<'_, str> {
    match shell {
        Shell::Windows if command.contains("\r\n") => command.replace("\r\n", "\n").into(),
        _ => command.into(),
    }
}

/// A character that separates words in one shell and belongs to them in
/// another: `TZ=x␌df touch y` is `touch` to a POSIX shell, `df` to one that
/// splits at a form feed.
fn is_odd_space(c: char) -> bool {
    !matches!(c, ' ' | '\t' | '\n') && (c.is_whitespace() || c.is_control())
}

/// [command] as every shell reads its white space: one text, or two when some
/// of it parts words in one shell and belongs to them in another. What a
/// command may do is the worse of the two.
pub fn readings(command: &str, shell: Shell) -> Vec<String> {
    let command = line_ends(command, shell);
    if !command.contains(is_odd_space) {
        return vec![command.into_owned()];
    }
    let parted = command.replace('\r', "\n").replace(is_odd_space, " ");
    vec![parted, command.replace(is_odd_space, "_")]
}

/// Whether something runs, or is put together, that the text does not show as
/// a command: a substitution, and any expansion but a variable's name
/// (`${x@P}` and `$[x]` evaluate what is in `x`, `${ x; }` runs it). Looked for
/// with the quotes taken out: `printf -v 'a[$''(x)]'` puts one together for a
/// builtin that evaluates it.
fn hides(command: &str) -> bool {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{[A-Za-z0-9_]+\}").unwrap());
    let bare: String = command.chars().filter(|c| !matches!(c, '\'' | '"' | '\\')).collect();
    let left = NAMED.replace_all(&bare, "\x00");
    ["$(", "${", "$[", "`", "<("].iter().any(|s| left.contains(s))
}

/// Whether a redirection writes, in a command that is not looked at closer: any
/// `>`, but for the redirections that write no file.
fn writes(command: &str) -> bool {
    if !command.contains('>') {
        return false;
    }
    // To `/dev/null`, and a descriptor copied to another (`2>&1`). Each to its
    // end, or it is the start of a name (`>&1x` writes `1x`, and so does the
    // carriage return of a line's end); what follows is looked at too
    // (`2>&1>/tmp/x`).
    // Replacing one match at a time with a NUL sentinel handles adjacent
    // redirections (`2>&1>/dev/null`, `2>&1>>/dev/null`) without splitting `>>`
    // or gluing surrounding tokens (`>2>&1 /dev/null`, `>/dev/null2>&1`).
    static HARMLESS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"([0-9]*(?:>>?[ \t]*/dev/null|>&[ \t]*(?:[0-9]+|-)))(?:[ \t\n;|&<>]|$)").unwrap());
    let mut left = command.to_string();
    while let Some(m) = HARMLESS.captures(&left).and_then(|c| c.get(1)) {
        left.replace_range(m.range(), "\x00");
    }
    left.contains('>')
}

/// [parts] for PowerShell and cmd.exe at once: a quote in one is a plain
/// character or an escape in the other, so a quoted text may hold nothing
/// either would act on. A `\` escapes nothing in both.
fn windows_parts(command: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    // `(op_char, count)` while an operator (`|` / `&`) is awaiting its right-hand command;
    // count == 1 allows an immediately adjacent identical char (`&&` / `||`), count == 2 does not.
    let mut pending_op: Option<(char, u8)> = None;
    for c in command.chars() {
        match c {
            // An escape, a variable's text put in before cmd.exe reads the
            // line (`%VAR%` or delayed `!VAR!`), a block, a redirection, a
            // comment, typographic dashes (PowerShell reads them as `-`), and
            // typographic quotes (PowerShell reads them as quotes).
            '`' | '^' | '%' | '!' | '(' | ')' | '{' | '}' | '<' | '>' | '#' | '\u{2013}'..='\u{2015}' | '\u{2018}'..='\u{201e}' => {
                return None;
            }
            ';' | '|' | '&' | '\n' | '\r' => {
                if quote.is_some() {
                    return None;
                }
                let part = cur.trim();
                if !part.is_empty() {
                    out.push(part.to_string());
                    pending_op = matches!(c, '|' | '&').then_some((c, 1));
                } else if matches!(c, '|' | '&') {
                    match pending_op {
                        Some((op, 1)) if op == c => pending_op = Some((op, 2)),
                        _ => return None,
                    }
                } else if pending_op.is_some() {
                    // `;` or newline right after `|`, `&`, `||`, or `&&` is invalid.
                    return None;
                }
                cur.clear();
                continue;
            }
            '"' if quote == Some('\'') => return None,
            '\'' | '"' if quote.is_none() => quote = Some(c),
            _ if quote == Some(c) => quote = None,
            _ => {}
        }
        if c.is_whitespace() {
            if let Some((op, 1)) = pending_op {
                // Whitespace breaks `&&` / `||`, so a later `&` / `|` cannot merge.
                pending_op = Some((op, 2));
            }
        } else {
            pending_op = None;
        }
        cur.push(c);
    }
    if quote.is_some() || pending_op.is_some() {
        return None;
    }
    let part = cur.trim();
    if !part.is_empty() {
        out.push(part.to_string());
    }
    (!out.is_empty()).then_some(out)
}

/// The commands in [command], quotes respected; `None` when it cannot be
/// taken apart: a quote left open, a subshell, a group, an operator with
/// nothing after it, and what the shells read differently or as no command at
/// all, where a quote could hide the lines after it: a comment, a
/// here-document, `$'…'`, a `'` after a backslash.
pub fn subcommands(command: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = command.chars().peekable();
    let mut quote: Option<char> = None;
    let mut pending_operator = false;
    // The character before, where it stands for itself: neither quoted nor
    // escaped.
    let mut before: Option<char> = None;
    while let Some(c) = chars.next() {
        let last = before.replace(c);
        if let Some(q) = quote {
            cur.push(c);
            before = None;
            // Where fish reads the quote as escaped, and others as the end.
            if c == '\\' && q == '\'' && chars.peek() == Some(&'\'') {
                return None;
            }
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                // Backslash-newline is a line continuation inside double quotes too,
                // which can splice `$(` across lines.
                if matches!(chars.peek(), Some('\n' | '\r')) {
                    return None;
                }
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            continue;
        }
        match c {
            '\'' if last == Some('$') => return None,
            '\'' | '"' => {
                quote = Some(c);
                cur.push(c);
            }
            '\\' => {
                // Backslash-newline is removed before lexing, so it can splice
                // `#`, `<<`, `$(`, etc. across lines.
                if matches!(chars.peek(), Some('\n' | '\r')) {
                    return None;
                }
                cur.push(c);
                before = None;
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '(' | ')' | '{' | '}' => return None,
            // After an escaped space too: fish then ends a quote in the word with
            // the line, and runs the next.
            '#' if cur.is_empty() || cur.ends_with(char::is_whitespace) || matches!(last, Some('<' | '>' | '&')) => return None,
            // A whole run at once: `<<<` gives a text, `<<` starts a
            // here-document, also after a `<` that is escaped (`\<<<EOF`).
            '<' => {
                let mut run = 1;
                cur.push(c);
                while chars.next_if_eq(&'<').is_some() {
                    cur.push('<');
                    run += 1;
                }
                if !matches!(run, 1 | 3) {
                    return None;
                }
            }
            ';' | '\n' | '\r' | '|' | '&' => {
                // `2>&1`, `>&2`: a redirection, not an operator.
                if c == '&' && matches!(last, Some('>' | '<')) {
                    cur.push(c);
                    continue;
                }
                if matches!(c, '|' | '&') && chars.peek() == Some(&c) {
                    chars.next();
                }
                if c == '|' && chars.peek() == Some(&'&') {
                    chars.next();
                }
                let part = cur.trim().to_string();
                if part.is_empty() && matches!(c, '|' | '&') {
                    return None;
                }
                if !part.is_empty() {
                    out.push(part);
                }
                cur.clear();
                pending_operator = !matches!(c, ';' | '\n' | '\r');
                continue;
            }
            _ => cur.push(c),
        }
        if !c.is_whitespace() {
            pending_operator = false;
        }
    }
    if quote.is_some() || pending_operator {
        return None;
    }
    let part = cur.trim().to_string();
    if !part.is_empty() {
        out.push(part);
    }
    (!out.is_empty()).then_some(out)
}

/// Whether byte at [idx] is preceded by an odd number of backslashes.
fn is_backslash_escaped(bytes: &[u8], idx: usize) -> bool {
    let mut count = 0usize;
    let mut k = idx;
    while k > 0 && bytes[k - 1] == b'\\' {
        count += 1;
        k -= 1;
    }
    count % 2 == 1
}

/// Split [command] at every shell operator and bracket, ignoring quotes,
/// while keeping unescaped descriptor redirections (`2>&1`, `0<&0`,
/// `&>/dev/null`) intact so leading-redirection stripping still exposes the
/// command that follows.
pub fn wide_parts(command: &str) -> Vec<&str> {
    let bytes = command.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let sep_len = match bytes[i] {
            b';' | b'\r' | b'\n' | b'(' | b')' | b'{' | b'}' | b'`' => 1,
            b'$' if bytes.get(i + 1) == Some(&b'(') => 2,
            b'|' => {
                if matches!(bytes.get(i + 1), Some(b'|' | b'&')) { 2 } else { 1 }
            }
            b'&' => {
                let prev_unescaped_redir = i
                    .checked_sub(1)
                    .is_some_and(|p| matches!(bytes[p], b'>' | b'<') && !is_backslash_escaped(bytes, p));
                let next = bytes.get(i + 1).copied();
                // Keep unescaped `>&`, `<&`, and `&>` / `&>>` attached as redirections;
                // an escaped `\>&` runs the trailing command in bash, so split at `&`.
                if prev_unescaped_redir || (next == Some(b'>') && !is_backslash_escaped(bytes, i)) {
                    0
                } else if next == Some(b'&') {
                    2
                } else {
                    1
                }
            }
            _ => 0,
        };
        if sep_len > 0 {
            out.push(&command[start..i]);
            i += sep_len;
            start = i;
        } else {
            i += command[i..].chars().next().map_or(1, char::len_utf8);
        }
    }
    out.push(&command[start..]);
    out
}

/// Extract the first shell word (with matching outer quotes removed) and the
/// trimmed remainder of [s], handling spaces inside quotes (e.g.
/// `"C:\Program Files\Git\usr\bin\rm.exe" -rf /`).
pub fn first_word_and_rest(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start_matches(is_blank);
    if trimmed.is_empty() {
        return None;
    }
    let mut chars = trimmed.char_indices().peekable();
    let mut quote: Option<char> = None;
    let mut end = trimmed.len();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' && chars.peek().is_some_and(|&(_, n)| matches!(n, '"' | '\\')) {
                chars.next();
            }
        } else if is_blank(c) {
            end = i;
            break;
        } else if matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if c == '\\' {
            chars.next();
        }
    }
    let raw = &trimmed[..end];
    let unquoted = strip_matching_quotes(raw).to_owned();
    let rest = trimmed[end..].trim_start_matches(is_blank);
    Some((unquoted, rest))
}

fn strip_matching_quotes(w: &str) -> &str {
    w.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| w.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(w)
}

/// The programs [command] runs, in order and each once: the first word of
/// every part once assignments and wrappers are off, by its name where a
/// path names it, and `sudo` where a part runs through it. No argument, no
/// value: what a log may keep of a command that can hold a secret.
///
/// A command [subcommands] cannot take apart, or one with a substitution, is
/// split at every operator and bracket instead, quotes ignored, and a word that cannot name a program (a
/// quote, an expansion) is left out. What runs inside `sh -c '…'`, a script
/// or `eval` is not seen: those are `sh`, `bash`, `eval`.
pub fn programs(command: &str) -> Vec<String> {
    programs_for(command, Shell::Posix)
}

/// Like [`programs`], resolving executable basenames according to [shell]
/// (e.g. stripping `\` paths and `.exe`/`.cmd`/`.bat`/`.com` on Windows).
pub fn programs_for(command: &str, shell: Shell) -> Vec<String> {
    let mut out = Vec::new();
    for reading in readings(command, shell) {
        programs_of(&reading, shell, &mut out);
    }
    out
}

fn programs_of(command: &str, shell: Shell, out: &mut Vec<String>) {
    // A substitution runs a program wherever it is written, quotes included.
    let substitutes = ["$(", "`", "<(", ">("].iter().any(|s| command.contains(s));
    let parts = subcommands(command)
        .filter(|_| !substitutes)
        .unwrap_or_else(|| wide_parts(command).into_iter().map(str::to_string).collect());
    let name = |w: &str| {
        let w = program_name(strip_matching_quotes(w), shell);
        let ok = !w.is_empty()
            && !w.starts_with('-')
            && w.chars().all(|c| c.is_ascii_alphanumeric() || "-_.+@:".contains(c));
        ok.then(|| w.to_owned())
    };
    for part in parts {
        let (words, _) = split_words(&part);
        let assigned = |w: &&str| w.split_once('=').is_some_and(|(n, _)| is_env_name(n));
        let sudo = words
            .iter()
            .find(|w| !assigned(w))
            .is_some_and(|w| {
                let unq = strip_matching_quotes(w);
                unq.rsplit('/').next().unwrap_or(unq) == "sudo"
            });
        let bare = strip_wrappers(&part, true);
        let program = split_words(&bare).0.first().copied().and_then(name);
        for found in [sudo.then(|| "sudo".to_owned()), program].into_iter().flatten() {
            if !out.contains(&found) {
                out.push(found);
            }
        }
    }
}

/// Every text a deny or ask rule should be held against: the parts, the
/// parts of what is inside a substitution or subshell, without and with
/// their wrappers, and the whole line; for every way its white space is read.
fn candidates(command: &str, shell: Shell) -> Vec<String> {
    let shells: &[Shell] = match shell {
        Shell::Any => &[Shell::Posix, Shell::Windows],
        s => std::slice::from_ref(match s {
            Shell::Posix => &Shell::Posix,
            Shell::Windows => &Shell::Windows,
            Shell::Any => unreachable!(),
        }),
    };
    let mut out: Vec<String> = shells
        .iter()
        .flat_map(|&s| readings(command, s).into_iter().flat_map(move |r| candidates_of(&r, s)))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn candidates_of(command: &str, shell: Shell) -> Vec<String> {
    let mut out = vec![collapse(command)];
    for part in wide_parts(command)
        .into_iter()
        .chain(subcommands(command).unwrap_or_default().iter().map(String::as_str))
    {
        let p = collapse(part);
        if p.is_empty() {
            continue;
        }
        let bare = collapse(&strip_wrappers(part, true));
        // A program named by its path or quoted path, by its name too:
        // `/bin/rm` and `"C:\Windows\System32\reg.exe"` meet `rm *` / `reg *`.
        // Only more texts to check; allow rules never see these.
        if let Some((first, rest)) = first_word_and_rest(&bare) {
            let name = program_name(&first, shell);
            if !name.is_empty() && (name != first || bare.starts_with(['"', '\''])) {
                out.push(collapse(&format!("{name} {rest}")));
            }
        }
        out.push(p);
        out.push(bare);
    }
    out
}

/// The program [word] runs, its path left off; on Windows (or [`Shell::Any`]),
/// what marks it a program too (`C:\Windows\System32\reg.exe` is `reg`).
pub fn program_name(word: &str, shell: Shell) -> &str {
    match shell {
        Shell::Posix => word.rsplit('/').next().unwrap_or(word),
        Shell::Windows | Shell::Any => {
            let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
            match name.rsplit_once('.') {
                Some((stem, end)) if ["exe", "com", "cmd", "bat"].iter().any(|e| end.eq_ignore_ascii_case(e)) => stem,
                _ => name,
            }
        }
    }
}

fn is_env_name(name: &str) -> bool {
    !name.is_empty()
        && !name.as_bytes()[0].is_ascii_digit()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What a shell's words end at. Any other white space belongs to the word it is
/// in (see [`is_odd_space`]).
fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// Split a command into shell words, keeping quoted spans and backslash-escaped
/// characters inside the same word. Also reports whether a quote was left open.
fn split_words(s: &str) -> (Vec<&str>, bool) {
    let mut words = Vec::new();
    let mut chars = s.char_indices().peekable();
    let mut unclosed = false;
    while let Some(&(start, c)) = chars.peek() {
        if is_blank(c) {
            chars.next();
            continue;
        }
        let mut quote: Option<char> = None;
        let mut end = s.len();
        while let Some((i, c)) = chars.next() {
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    chars.next();
                }
            } else if is_blank(c) {
                end = i;
                break;
            } else if matches!(c, '\'' | '"') {
                quote = Some(c);
            } else if c == '\\' {
                chars.next();
            }
        }
        if quote.is_some() {
            unclosed = true;
        }
        words.push(&s[start..end]);
    }
    (words, unclosed)
}

/// Environment assignments a rule may look past when it allows: they change
/// how a command speaks, not what it does.
const SAFE_ENV: &[&str] = &["LANG", "LANGUAGE", "TZ", "NO_COLOR", "TERM", "COLUMNS", "LINES", "DEBIAN_FRONTEND"];

/// Those that name a command to show the output with: none, or `cat`.
const PAGERS: &[&str] = &["PAGER", "SYSTEMD_PAGER"];

/// How many leading words a POSIX redirection at the start of a simple command
/// occupies (`</dev/null` -> 1, `< /dev/null` -> 2, `<< EOF` -> 2, `<<- EOF` -> 2,
/// `2>&1` -> 1, `2> out` -> 2).
fn leading_redirection_words(word: &str) -> usize {
    let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let after_op = if let Some(r) = rest.strip_prefix("<<<").or_else(|| rest.strip_prefix("<<-")).or_else(|| rest.strip_prefix("&>>")) {
        r
    } else if let Some(r) = rest
        .strip_prefix("&>")
        .or_else(|| rest.strip_prefix(">>"))
        .or_else(|| rest.strip_prefix("<<"))
        .or_else(|| rest.strip_prefix(">|"))
        .or_else(|| rest.strip_prefix("<>"))
        .or_else(|| rest.strip_prefix(">&"))
        .or_else(|| rest.strip_prefix("<&"))
    {
        r
    } else if let Some(r) = rest.strip_prefix('>').or_else(|| rest.strip_prefix('<')) {
        r
    } else {
        return 0;
    };
    if after_op.is_empty() { 2 } else { 1 }
}

/// Whether [w] is a valid GNU `timeout` duration (`5`, `30s`, `.5`, `+5`, `inf`).
fn is_timeout_duration(w: &str) -> bool {
    let lower = w.to_ascii_lowercase();
    if lower == "inf" || lower == "infinity" {
        return true;
    }
    let s = w.strip_prefix('+').unwrap_or(w);
    let bytes = s.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_digit)
        || (bytes.first() == Some(&b'.') && bytes.get(1).is_some_and(u8::is_ascii_digit))
}

/// Whether a short flag cluster (e.g. `-nu`) ends with an option letter that
/// takes a separate next-word argument (excluding `--` long flags).
fn short_flag_takes_next(w: &str, value_letters: &str) -> bool {
    w.starts_with('-')
        && !w.starts_with("--")
        && w.len() >= 2
        && w.chars().last().is_some_and(|c| value_letters.contains(c))
        && w[1..w.len() - 1].chars().all(|c| c.is_ascii_alphanumeric() && !value_letters.contains(c))
}

/// Whether [w] matches a GNU-style long option (or unambiguous abbreviation
/// starting with `min_pfx` that is a prefix of `full`) taking a separate next
/// word as its argument (so no-arg options like `--preserve-groups` or
/// `--reset-timestamp` are never mistaken for argument-taking flags).
fn matches_long_arg(w: &str, specs: &[(&str, &str)]) -> bool {
    !w.contains('=') && specs.iter().any(|(min_pfx, full)| w.starts_with(min_pfx) && full.starts_with(w))
}

/// [part] without what only runs it: `sudo`, `timeout 30`, `time`, `nice
/// -n 5`, `nohup`, `stdbuf -oL`, `command`, `builtin`, `noglob`, and leading
/// assignments (those of [`SAFE_ENV`], `LC_*`, and a pager that is `cat`).
///
/// [any_env] for a text that is only checked, never allowed: every assignment
/// and leading redirection goes, and so do `env`, `xargs`, path-qualified
/// wrappers (`/usr/bin/sudo`), the options of `sudo` and `exec`, and the
/// shell's keyword before a command (`do`, `then`, `!`, `coproc`).
pub fn strip_wrappers(part: &str, any_env: bool) -> String {
    let (mut words, unclosed) = split_words(part);
    if !any_env && unclosed {
        return words.join(" ");
    }
    while let Some(first) = words.first().copied() {
        let cmd_word = if any_env {
            let unq = strip_matching_quotes(first);
            unq.rsplit('/').next().unwrap_or(unq)
        } else {
            first
        };
        let took = if any_env && leading_redirection_words(first) > 0 {
            leading_redirection_words(first)
        } else if let Some((name, value)) = first.split_once('=')
            && is_env_name(name)
        {
            let plain = PAGERS.contains(&name) && matches!(value, "" | "cat" | "''" | "\"\"" | "'cat'" | "\"cat\"");
            if any_env || plain || SAFE_ENV.contains(&name) || name.starts_with("LC_") { 1 } else { 0 }
        } else {
            match cmd_word {
                // Its options too where more texts are checked (deny, ask):
                // `sudo -u root rm`, `sudo -nu root rm`, `sudo --user root rm`, `sudo -R / rm`.
                "sudo" if any_env => {
                    const SUDO_LONG_ARGS: &[(&str, &str)] = &[
                        ("--u", "--user"),
                        ("--g", "--group"),
                        ("--ho", "--host"),
                        ("--pro", "--prompt"),
                        ("--cl", "--close-from"),
                        ("--chd", "--chdir"),
                        ("--chr", "--chroot"),
                        ("--ro", "--role"),
                        ("--t", "--type"),
                        ("--co", "--command-timeout"),
                        ("--o", "--other-user"),
                    ];
                    let mut n = 1;
                    while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                        if *w == "--" {
                            n += 1;
                            break;
                        }
                        n += if matches_long_arg(w, SUDO_LONG_ARGS) || short_flag_takes_next(w, "ughpCDRrtTU") { 2 } else { 1 };
                    }
                    n
                }
                "command" => {
                    if any_env {
                        let mut n = 1;
                        let mut lookup = false;
                        while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                            if *w == "--" {
                                n += 1;
                                break;
                            }
                            if w.contains(['v', 'V']) {
                                lookup = true;
                                break;
                            }
                            n += 1;
                        }
                        if lookup { 0 } else { n }
                    } else if words.get(1).is_some_and(|w| w.starts_with('-')) {
                        0
                    } else {
                        1
                    }
                }
                "time" if any_env => {
                    let mut n = 1;
                    while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                        if *w == "--" {
                            n += 1;
                            break;
                        }
                        n += 1;
                    }
                    n
                }
                "sudo" | "time" | "nohup" | "builtin" | "noglob" => 1,
                "exec" if any_env => {
                    let mut n = 1;
                    while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                        if *w == "--" {
                            n += 1;
                            break;
                        }
                        let takes_arg = *w == "-a"
                            || (w.len() > 2
                                && w.ends_with('a')
                                && w[1..w.len() - 1].chars().all(|c| c == 'c' || c == 'l'));
                        n += if takes_arg { 2 } else { 1 };
                    }
                    n
                }
                "coproc" if any_env => {
                    // Bash accepts `coproc NAME <compound>` (e.g. `coproc p while …`);
                    // for a simple command the word right after `coproc` is the command.
                    if words.len() > 3
                        && words.get(1).is_some_and(|w| is_env_name(w))
                        && words.get(2).is_some_and(|w| matches!(*w, "if" | "while" | "until"))
                    {
                        2
                    } else {
                        1
                    }
                }
                "do" | "then" | "else" | "elif" | "if" | "while" | "until" | "!" if any_env => 1,
                // Never strip `xargs` in allowlist mode: stdin supplies extra
                // arguments that the allow pattern never saw. Under `any_env`,
                // note `--replace`, `--eof`, and `--max-lines` take optional
                // `=val` only and NEVER consume the next word.
                "xargs" if any_env => {
                    const XARGS_LONG_ARGS: &[(&str, &str)] = &[
                        ("--ar", "--arg-file"),
                        ("--del", "--delimiter"),
                        ("--max-a", "--max-args"),
                        ("--max-p", "--max-procs"),
                        ("--max-c", "--max-chars"),
                        ("--pr", "--process-slot-var"),
                    ];
                    let mut n = 1;
                    while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                        if *w == "--" {
                            n += 1;
                            break;
                        }
                        n += if matches_long_arg(w, XARGS_LONG_ARGS) || short_flag_takes_next(w, "adEIJLnPRsS") { 2 } else { 1 };
                    }
                    if words.get(n).is_some() { n } else { 0 }
                }
                // Only where more texts are checked (deny, ask): `env` may
                // set anything.
                "env" if any_env => {
                    const ENV_LONG_ARGS: &[(&str, &str)] = &[("--un", "--unset"), ("--ch", "--chdir")];
                    let mut n = 1;
                    while let Some(w) = words.get(n) {
                        if *w == "--" {
                            n += 1;
                            break;
                        } else if matches_long_arg(w, ENV_LONG_ARGS) || short_flag_takes_next(w, "uC") {
                            n += 2;
                        } else if w.starts_with('-') || w.contains('=') {
                            n += 1;
                        } else {
                            break;
                        }
                    }
                    n
                }
                "timeout" => {
                    const TIMEOUT_LONG_ARGS: &[(&str, &str)] = &[("--s", "--signal"), ("--k", "--kill-after")];
                    let mut n = 1;
                    while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                        if *w == "--" {
                            n += 1;
                            break;
                        }
                        // `-s KILL`, `-k 5`, `--s KILL`, `--sig KILL`, `--k 5`, `--kill-after 5`
                        // (without `=`, which carries the value in the same word).
                        n += if matches_long_arg(w, TIMEOUT_LONG_ARGS) || short_flag_takes_next(w, "sk") { 2 } else { 1 };
                    }
                    if words.get(n).is_some_and(|w| is_timeout_duration(w)) { n + 1 } else { 0 }
                }
                "nice" => {
                    const NICE_LONG_ARGS: &[(&str, &str)] = &[("--a", "--adjustment")];
                    let mut n = 1;
                    while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                        if *w == "--" {
                            n += 1;
                            break;
                        }
                        let takes_arg = *w == "-n" || matches_long_arg(w, NICE_LONG_ARGS);
                        n += if takes_arg { 2 } else { 1 };
                    }
                    n
                }
                "stdbuf" => {
                    const STDBUF_LONG_ARGS: &[(&str, &str)] = &[
                        ("--i", "--input"),
                        ("--o", "--output"),
                        ("--e", "--error"),
                    ];
                    let mut n = 1;
                    while let Some(w) = words.get(n).filter(|w| w.starts_with('-')) {
                        if *w == "--" {
                            n += 1;
                            break;
                        }
                        // `-o L`, `--o L`, `--output L`, as well as `-oL` / `--output=L`.
                        n += if matches_long_arg(w, STDBUF_LONG_ARGS) || short_flag_takes_next(w, "ioe") { 2 } else { 1 };
                    }
                    n
                }
                _ => 0,
            }
        };
        if took == 0 || took > words.len() {
            break;
        }
        words.drain(..took);
    }
    words.join(" ")
}

#[cfg(test)]
mod tests {
    use super::Shell::{Posix, Windows};
    use super::*;

    #[test]
    fn a_command_is_named_by_its_programs_and_nothing_it_was_given() {
        assert_eq!(programs("set -e\ndocker compose pull\ndocker compose up -d"), ["set", "docker"]);
        assert_eq!(programs("PASSWORD=x mysql -u root -px db < dump.sql"), ["mysql"]);
        assert_eq!(programs("PASSWORD='a b' sudo -u www rm -rf /srv/cache"), ["sudo", "rm"]);
        assert_eq!(programs("sudo -u www rm -rf /srv/cache"), ["sudo", "rm"]);
        assert_eq!(programs("/opt/tools/bin/backup --key k && timeout 30 curl -s x"), ["backup", "curl"]);
        // Not taken apart by quotes: split at every bracket instead.
        assert_eq!(programs("(cd /srv && make) | tee log"), ["cd", "make", "tee"]);
        assert_eq!(programs("echo \"$(cat /etc/shadow)\""), ["echo", "cat"]);
        assert_eq!(programs("sh -c 'rm -rf /'"), ["sh"]);
        assert_eq!(programs("for d in a b; do rm -rf $d; done"), ["for", "rm", "done"]);
        assert!(programs("   ").is_empty());
    }

    #[test]
    fn a_glob_matches_the_whole_command_and_nothing_special_but_the_star() {
        assert!(matches("git * --force", "git push origin --force"));
        assert!(matches("a*b*c", "axxbyyc"));
        assert!(!matches("a*b*c", "acb"));
        assert!(!matches("a*a", "a"));
        assert!(matches("a*a", "aa"));
        // What a regex would read as syntax is text here.
        assert!(matches("ls (x).[ch]*", "ls (x).[ch] -l"));
        assert!(!matches("ls (x).[ch]*", "ls x.c"));
        assert!(matches("uptime", "  uptime  "));
        assert!(!matches("uptime", "uptime -p"));
    }

    #[test]
    fn always_allow_offers_one_rule_that_covers_the_change() {
        assert_eq!(suggest("sudo systemctl restart nginx", Posix).as_deref(), Some("systemctl restart *"));
        assert_eq!(suggest("apt-get install -y htop", Posix).as_deref(), Some("apt-get install *"));
        // A flag second, or two words: word for word.
        assert_eq!(suggest("apt-get -y install htop", Posix).as_deref(), Some("apt-get -y install htop"));
        assert_eq!(suggest("systemctl daemon-reload", Posix).as_deref(), Some("systemctl daemon-reload"));
        assert_eq!(suggest("ls /", Posix).as_deref(), Some("ls /"));
        // What one allow rule could never cover: a read in a chain needs a
        // rule too.
        assert_eq!(suggest("cat /etc/nginx/nginx.conf && systemctl reload nginx", Posix), None);
        assert_eq!(suggest("echo $(id) > /tmp/x", Posix), None);
        assert_eq!(suggest("touch a && rm b", Posix), None);
    }

    fn rules(allow: &[&str], ask: &[&str], deny: &[&str]) -> CommandRules {
        let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
        CommandRules { allow: v(allow), ask: v(ask), deny: v(deny) }
    }

    #[test]
    fn patterns_match_as_claude_code_rules_do() {
        assert!(matches("npm run build", "npm run build"));
        assert!(!matches("npm run build", "npm run build --watch"));
        assert!(matches("npm run *", "npm run test --watch"));
        assert!(matches("npm run *", "npm run"));
        assert!(!matches("npm run *", "npm install"));
        assert!(matches("git log * main", "git log --oneline main"));
        assert!(!matches("git log * main", "git log main"));
        assert!(matches("ls *", "ls -la"));
        assert!(!matches("ls *", "lsof"));
        assert!(matches("ls*", "lsof"));
        assert!(!matches("* --help *", "npm --help"));
        assert_eq!(pattern_of("Bash(ls:*)"), "ls *");
        assert_eq!(pattern_of("run_command( systemctl   status * )"), "systemctl status *");
    }

    #[test]
    fn commands_are_taken_apart_and_wrappers_taken_off() {
        assert_eq!(subcommands("a && b || c; d | e |& f").unwrap(), ["a", "b", "c", "d", "e", "f"]);
        assert_eq!(subcommands("grep 'a;b' f 2>&1 | head").unwrap(), ["grep 'a;b' f 2>&1", "head"]);
        assert_eq!(subcommands("npm test &&"), None);
        assert_eq!(subcommands("(cd /tmp; ls)"), None);
        assert_eq!(subcommands("echo 'open"), None);
        assert_eq!(strip_wrappers("timeout 30 nice -n 5 npm test", false), "npm test");
        assert_eq!(strip_wrappers("sudo DEBIAN_FRONTEND=noninteractive apt-get install x", false), "apt-get install x");
        assert_eq!(strip_wrappers("FOO=1 rm x", false), "FOO=1 rm x");
        assert_eq!(strip_wrappers("FOO=1 rm x", true), "rm x");
        assert_eq!(strip_wrappers("command -v ls", false), "command -v ls");
        assert_eq!(strip_wrappers("PAGER='cat /tmp/evil", false), "PAGER='cat /tmp/evil");
        assert_eq!(strip_wrappers("LANG='x /tmp/evil", false), "LANG='x /tmp/evil");
    }

    #[test]
    fn deny_then_ask_then_allow() {
        let r = rules(&["aws *"], &["aws s3 rm *"], &["aws iam *"]);
        assert_eq!(r.verdict("aws iam list-users", Posix), RuleVerdict::Deny("aws iam *".into()));
        assert_eq!(r.verdict("aws s3 rm s3://b/x", Posix), RuleVerdict::Ask("aws s3 rm *".into()));
        assert_eq!(r.verdict("aws s3 ls", Posix), RuleVerdict::Allow("aws *".into()));
        assert_eq!(r.verdict("gcloud x", Posix), RuleVerdict::None);
    }

    #[test]
    fn deny_and_ask_look_into_every_part() {
        let r = rules(&[], &["git clean *"], &["rm *"]);
        assert_eq!(r.verdict("cd /tmp && git clean -f", Posix), RuleVerdict::Ask("git clean *".into()));
        assert_eq!(r.verdict("echo \"$(git clean -f)\"", Posix), RuleVerdict::Ask("git clean *".into()));
        assert_eq!(r.verdict("FOO=bar rm -rf tmp/", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("timeout 5 rm x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("sudo rm x", Posix), RuleVerdict::Deny("rm *".into()));
        // What runs rm under another name, for deny and ask.
        assert_eq!(r.verdict("env rm x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("env -i FOO=1 rm x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("timeout -s KILL 5 rm x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("stdbuf -o L rm x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("/bin/rm -rf x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("sudo -n rm x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("sudo -u root rm x", Posix), RuleVerdict::Deny("rm *".into()));
        assert_eq!(r.verdict("cd / && /usr/bin/git clean -fd", Posix), RuleVerdict::Ask("git clean *".into()));
        // After a keyword of the shell, quoted env assignments, or exec/coproc forms.
        for c in [
            "for d in a; do rm -rf $d; done",
            "if true; then rm x; fi",
            "if false\nthen :\nelse rm x\nfi",
            "while rm x; do :; done",
            "! rm x",
            "exec rm x",
            "exec -a foo rm -rf /",
            "exec -c rm -rf /",
            "exec -l rm -rf /",
            "exec -cl -a foo rm -rf /",
            "exec -ca foo rm -rf /",
            "exec -afoo rm -rf /",
            "exec -a 'foo bar' -- rm -rf /",
            "exec -- rm -rf /",
            "coproc rm -rf /",
            "coproc p { rm -rf /; }",
            "coproc p (rm -rf /)",
            "coproc p while rm -rf /; do :; done",
            "coproc p if rm -rf /; then :; fi",
            "coproc p until rm -rf /; do :; done",
            r#"LANG="a ls '" rm -rf /srv"#,
            "FOO='a b' rm -rf /srv",
            r"FOO=a\ b rm -rf /srv",
            r"FOO=a\  rm -rf /srv",
            r#"env FOO="a b" rm -rf /srv"#,
            "env -- rm -rf /srv",
            r#"sudo -p "Enter password: " rm -rf /srv"#,
            "sudo -u root -- rm -rf /srv",
        ] {
            assert_eq!(r.verdict(c, Posix), RuleVerdict::Deny("rm *".into()), "{c}");
        }
        // Never more for allow: a path or env is not what the rule names.
        let a = rules(&["rm *"], &[], &[]);
        assert_eq!(a.verdict("/bin/rm x", Posix), RuleVerdict::None);
        assert_eq!(a.verdict("env FOO=1 rm x", Posix), RuleVerdict::None);
        assert_eq!(a.verdict("sudo -u root rm x", Posix), RuleVerdict::None);
    }

    #[test]
    fn allow_must_cover_every_part_it_can_see() {
        let r = rules(&["systemctl restart *"], &[], &[]);
        assert_eq!(r.verdict("systemctl restart nginx", Posix), RuleVerdict::Allow("systemctl restart *".into()));
        // A read beside it needs a rule as well.
        assert_eq!(r.verdict("systemctl restart nginx && systemctl status nginx", Posix), RuleVerdict::None);
        assert_eq!(r.verdict("systemctl restart nginx && touch /x", Posix), RuleVerdict::None);
        assert_eq!(r.verdict("systemctl restart $(cat /x)", Posix), RuleVerdict::None);
        assert_eq!(r.verdict("systemctl restart nginx > /etc/x", Posix), RuleVerdict::None);
        assert_eq!(r.verdict("systemctl restart nginx 2>/dev/null", Posix), RuleVerdict::Allow("systemctl restart *".into()));
        // A write after a copied descriptor is still a write.
        let e = rules(&["echo *"], &[], &[]);
        assert_eq!(e.verdict("echo ok 2>&1", Posix), RuleVerdict::Allow("echo *".into()));
        assert_eq!(e.verdict("echo ok 2>&1>/tmp/important", Posix), RuleVerdict::None);
        assert_eq!(e.verdict("echo ok &>/tmp/x", Posix), RuleVerdict::None);
        assert_eq!(e.verdict("echo ok >&/tmp/x", Posix), RuleVerdict::None);
        assert_eq!(r.verdict("FOO=1 systemctl restart nginx", Posix), RuleVerdict::None);
        assert_eq!(r.verdict("ls", Posix), RuleVerdict::None);
    }

    #[test]
    fn nothing_hides_behind_a_rule_that_allows() {
        let r = rules(&["df *", "echo *", "cat *"], &[], &[]);
        for c in [
            // In a comment, a quote is no quote.
            "df -h # '\nrm -rf /srv\n#'",
            "df -h #'\nrm -rf /srv\n#'",
            "df -h;#'\nrm -rf /srv\n#'",
            "df -h\\ #'\nrm -rf /srv\n#'",
            // Escaped where bash reads it, and not where dash does.
            r"df $'\'' ; rm -rf /srv #'",
            r"echo '\'' ; rm -rf /srv #'",
            // Nor in a here-document.
            "cat <<EOF\ncat '\nEOF\nrm -rf /srv\ncat '",
            "cat <<-'EOF'\ncat \"\n\tEOF\nrm -rf /srv\ncat \"",
            // Line continuations can splice comments, here-documents, or `$(`.
            "df -h \\\n#'\ntouch /tmp/pwned\n#'",
            "df -h \\\r\n#'\ntouch /tmp/pwned\n#'",
            "cat <\\\n<EOF\ncat '\nEOF\ntouch /tmp/pwned\ncat '",
            "echo \"$\\\n(touch /tmp/pwned)\"",
            "echo \"$\\\r\n(touch /tmp/pwned)\"",
            // Writes.
            "echo '* * * * * root id '#12>/etc/cron.d/x",
            "echo x 12>/etc/x",
            "echo x >&1x",
            "echo x 2>&1\r\n",
            "echo x >/dev/null\r\ndf -h",
            "echo x >&-x",
            "echo x >/dev/null.d/x",
            "echo x >| /etc/x",
            "echo x <> /etc/x",
            "echo x 2>&1>/tmp/out",
            "echo x 2>&1>/dev/null>/tmp/out",
            "echo x 2>&1>/dev/null.d/x",
            "echo x >/dev/null2>&1",
            "echo x >2>&1 /dev/null",
            "echo x > 2>&1 /dev/null",
            "echo x >&-2>/dev/null",
            // A `>` that is an argument, then the background.
            r"echo \>&2to3 -w x.py",
            // Quoted/escaped env assignments and wrapper args must not smuggle commands.
            "PAGER='rm -rf /srv' cat x",
            "PAGER='cat cat /etc/hosts' /tmp/evil",
            "PAGER=' cat /etc/hosts' /tmp/evil",
            "PAGER=\"'cat'\" cat /etc/hosts",
            "LANG='x df -h' /tmp/evil",
            "LANG=\"x df -h\" /tmp/evil",
            r"LC_ALL=x\ df\ -h /tmp/evil",
            "nice -n '5 df -h' /tmp/evil",
            "stdbuf -o 'L df -h' /tmp/evil",
            "timeout 30' df -h' /tmp/evil",
            // A here-document after a `<` that is escaped or quoted.
            "echo \\<<<EOF\necho '\nEOF\nrm -rf /srv\necho '",
            "echo ''<<EOF\necho '\nEOF\nrm -rf /srv\necho '",
            "cat <<<<EOF\ncat '\nEOF\nrm -rf /srv\ncat '",
            // White space a POSIX shell keeps in the word: `rm` is what runs.
            "TZ=x\u{c}df rm -rf /srv",
            "TZ=x\u{b}df rm -rf /srv",
            "TZ=x\u{a0}df rm -rf /srv",
            "TZ=x\u{2028}df rm -rf /srv",
            "TZ=x\rdf rm -rf /srv",
            "df -h\r\ndf -i\r\n",
            // What an expansion puts together, evaluates or runs.
            r#"df "${x:=\$}" "${y:=${x}(rm -rf /srv)}" "${y@P}""#,
            r#"df "${y:=a[\$""(rm -rf /srv)]}" "$[y]""#,
            r#"df "${y:=a[\$""(rm -rf /srv)]}" "${z[y]}""#,
            "df \"${ rm -rf /srv; }\"",
            "df \"${| rm -rf /srv; }\"",
            "echo 'a[$''(rm -rf /srv)]'",
        ] {
            assert_eq!(r.verdict(c, Posix), RuleVerdict::None, "{c}");
        }
        for c in [
            "echo a#b c",
            "echo '# x'",
            r"echo 'it'\''s' 'a\b'",
            r"echo \# x",
            "cat <<<text",
            "echo x 2>&1 >/dev/null",
            "echo x 2>&1>/dev/null",
            "echo x >&2>/dev/null",
            "echo x >/dev/null>&2",
            "echo x 2>&1>>/dev/null",
            "echo x >/dev/null>/dev/null",
            "echo x >/dev/null 2>&1",
            "echo x 2>/dev/null | cat -",
            "echo x >&2",
            "echo x >& 2",
            "PAGER=cat cat x",
            "PAGER= cat x",
            "PAGER='cat' cat x",
            "PAGER=\"cat\" cat x",
            "PAGER='' cat x",
            "PAGER=\"\" cat x",
            "LANG='en_US.UTF-8' df -h",
            "LANG=\"C.UTF-8\" df -h",
            "df -h \\\t",
            "echo \"${HOME}/x\" \"$HOME\" '$1'",
            "echo \"say \\\"hi\\\"\" 'a|b;c'",
            "cat 0<<<text",
        ] {
            assert!(matches!(r.verdict(c, Posix), RuleVerdict::Allow(_)), "{c}");
        }
    }

    #[test]
    fn a_rule_that_allows_anything_is_refused() {
        assert!(rules(&["*"], &[], &[]).check().is_err());
        assert!(rules(&["* --version"], &[], &[]).check().is_err());
        assert!(rules(&[], &[], &["*"]).check().is_ok());
        assert!(rules(&[""], &[], &[]).check().is_err());
    }

    #[test]
    fn a_denied_program_is_found_however_white_space_is_read() {
        let r = rules(&["df *"], &[], &["rm *"]);
        for c in ["TZ=x\u{c}df rm -rf /srv", "TZ=x\u{a0}df rm -rf /srv", "TZ=x\rdf rm x", "df -h\u{c}; rm x", "rm\u{a0}x", "echo x\rrm x", "df -h\r\nrm x\r\n"] {
            assert_eq!(r.verdict(c, Posix), RuleVerdict::Deny("rm *".into()), "{c:?}");
        }
        assert_eq!(programs("TZ=x\u{c}df rm -rf /srv"), ["df", "rm"]);
    }

    #[test]
    fn a_windows_command_is_allowed_only_as_both_its_shells_read_it() {
        let r = rules(&["echo *", "dir *", "Get-Service *"], &[], &["del *", "Remove-Item *", "reg *"]);
        for c in [
            // PowerShell has no `\\` escape: the text ends at the second quote.
            "echo \"\\\" ; rd C:\\srv #\"",
            "echo \"\\\" ; rd C:\\srv ; \"",
            // cmd.exe has no `'` quote, and `^` takes a `\"` its meaning.
            "echo ' & rd C:\\srv\\x & '",
            "echo ^\" & rd C:\\srv & ^\"",
            "echo \"a & rd C:\\srv\"",
            "echo '\"' ; rd x ; '\"'",
            // The typographic quotes end a text in PowerShell.
            "echo \"\u{201d}; rd x; \u{201c}\"",
            "echo %X%",
            "echo $(rd x)",
            "echo (rd x)",
            "echo x > C:\\y",
            "echo x`; rd y",
            "echo x; rd y",
            "echo x | rd",
            "& rd x",
            "echo x &",
            "echo\u{a0}x",
            "TZ=x dir y",
        ] {
            assert_eq!(r.verdict(c, Windows), RuleVerdict::None, "{c}");
        }
        for c in [
            r"dir C:\srv",
            r#"dir "C:\Program Files\""#,
            r"dir 'C:\Program Files\' | echo x",
            r#"echo "it's" $env:TEMP"#,
            "Get-Service -Name 'a b'; dir x\r\necho y && echo z",
        ] {
            assert!(matches!(r.verdict(c, Windows), RuleVerdict::Allow(_)), "{c}");
        }
        for c in ["DEL x", "remove-item x", r"C:\Windows\System32\REG.exe delete HKLM\x", "echo x & Del y"] {
            assert!(matches!(r.verdict(c, Windows), RuleVerdict::Deny(_)), "{c}");
        }
        assert_eq!(suggest("Restart-Service -Name nginx", Windows).as_deref(), Some("Restart-Service -Name nginx"));
        assert_eq!(suggest("echo \"\\\" ; rd x #\"", Windows), None);
    }

    #[test]
    fn unknown_shell_and_wrapper_hardening_block_evasions() {
        // M1: xargs must never be stripped in allowlist mode, while deny still catches it.
        let allow_cat = rules(&["echo *", "cat /var/log/*", "systemctl restart nginx"], &[], &["rm *"]);
        assert_eq!(allow_cat.verdict("xargs cat /var/log/app.log <<< /etc/shadow", Posix), RuleVerdict::None);
        assert_eq!(allow_cat.verdict("echo /etc/shadow | xargs cat /var/log/app.log", Posix), RuleVerdict::None);
        assert_eq!(allow_cat.verdict("echo sshd | xargs systemctl restart nginx", Posix), RuleVerdict::None);
        assert_eq!(allow_cat.verdict("xargs -0 rm -rf", Posix), RuleVerdict::Deny("rm *".into()));

        // M2: leading redirections (including heredocs and comments), long/combined
        // wrapper flags, path-qualified wrappers, and quoted paths must not evade deny.
        let deny_rm = rules(&[], &[], &["rm *"]);
        for c in [
            "</dev/null rm -rf /",
            ">/dev/null rm -rf /",
            "< /dev/null rm -rf /",
            "2>&1 rm -rf /",
            "true; 2>&1 rm -rf / #",
            "true; 0<&0 rm -rf / #",
            "<< EOF rm -rf /\nEOF",
            "<<- EOF rm -rf /\nEOF",
            "sudo --user root rm -rf /",
            "sudo --us root rm -rf /",
            "sudo --preserve-groups rm -rf /",
            "sudo --preserve-env rm -rf /",
            "sudo --reset-timestamp rm -rf /",
            "sudo -nu root rm -rf /",
            "sudo -R / rm -rf /",
            "sudo --chroot / rm -rf /",
            "echo \\>&rm -rf / # comment",
            "/usr/bin/sudo rm -rf /",
            "/usr/bin/env rm -rf /",
            "env -iu FOO rm -rf /",
            "env -iC / rm -rf /",
            "env --un FOO rm -rf /",
            "timeout --sig KILL 5 rm -rf /",
            "timeout --s KILL 5 rm -rf /",
            "timeout .5 rm -rf /",
            "timeout +5 rm -rf /",
            "timeout inf rm -rf /",
            "/usr/bin/timeout 5 rm -rf /",
            "nice --adjustment 5 rm -rf /",
            "nice --a 5 rm -rf /",
            "nice -n 5 -- rm -rf /",
            "nice -n 1 -n 2 rm -rf /",
            "stdbuf --output L rm -rf /",
            "stdbuf --o L rm -rf /",
            "command -p rm -rf /",
            "command -- rm -rf /",
            "time -p rm -rf /",
            "echo / | xargs --replace rm -rf {}",
            "echo / | xargs --max-a 1 rm -rf",
            "\"/bin/rm\" -rf /",
            "'rm' -rf /",
        ] {
            assert_eq!(deny_rm.verdict(c, Posix), RuleVerdict::Deny("rm *".into()), "{c}");
        }

        // C3: Shell::Any enforces Posix ∩ Windows for allow and Posix ∪ Windows for deny.
        let any_rules = rules(&["echo *", "cat *"], &[], &["del *", "reg *", "rm *"]);
        for c in [
            "echo \"\\\" ; rd C:\\srv #\"",
            "echo ' & rd C:\\srv & '",
            "echo $'\\'' ; touch /tmp/x #'",
            "echo $[1+1]",
            "echo x\r\necho y",
            "echo !PATH!",
            "echo \u{2013}flag",
            "echo x | ; & echo y",
            "echo x &&& echo y",
            "echo x & & echo y",
        ] {
            assert_eq!(any_rules.verdict(c, Shell::Any), RuleVerdict::None, "{c}");
        }
        assert!(matches!(any_rules.verdict("echo hi", Shell::Any), RuleVerdict::Allow(_)));
        assert!(matches!(any_rules.verdict(r"C:\Windows\System32\REG.exe delete HKLM\x", Shell::Any), RuleVerdict::Deny(_)));
        assert!(matches!(any_rules.verdict(r#""C:\Windows\System32\reg.exe" delete HKLM\x"#, Shell::Any), RuleVerdict::Deny(_)));
        assert!(matches!(any_rules.verdict(r#""C:\Program Files\Git\usr\bin\rm.exe" -rf /"#, Shell::Any), RuleVerdict::Deny(_)));
        assert!(matches!(any_rules.verdict("DEL x", Shell::Any), RuleVerdict::Deny(_)));
        assert!(matches!(any_rules.verdict("</dev/null rm -rf /", Shell::Any), RuleVerdict::Deny(_)));

        // m3: programs_for resolves Windows backslash paths, extensions, and path-qualified sudo.
        assert_eq!(programs_for(r"C:\Windows\System32\REG.exe delete HKLM\x", Windows), ["REG"]);
        assert_eq!(programs("/usr/bin/sudo rm x"), ["sudo", "rm"]);
        assert_eq!(programs("/usr/bin/sudo -l"), ["sudo"]);
    }
}
