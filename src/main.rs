// upaudit — offline Solana account & program safety auditor.
//
// Reads a JSON snapshot of accounts (schema in README.md), applies a fixed,
// documented rule set, and prints findings sorted by severity. No network,
// no wallet, no chain access: it audits an export, never a live account.
//
// Rules (constants are Solana protocol values, cited in README.md):
//   R1 CRITICAL executable account whose owner is not a BPF loader
//   R2 HIGH     upgradeable program's ProgramData still has an upgrade authority
//   R3 HIGH     token mint still has a mint authority (supply can grow)
//   R4 HIGH     account lamports below the rent-exempt minimum for its data size
//   R5 MEDIUM   token mint still has a freeze authority
//   R6 MEDIUM   system-program-owned account carrying non-zero data length
//   R7 MEDIUM   upgradeable-loader program with no linked ProgramData entry
//
// Exit code: 1 when any finding is at or above --fail-on (default HIGH), else 0.
// Exit code 2 on unreadable or malformed input. Never panics on bad input.

use std::env;
use std::fs;
use std::process::ExitCode;

// ---------- minimal JSON parser (objects, arrays, strings, numbers, bool, null) ----------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) if *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Parser { bytes: s.as_bytes(), pos: 0 }
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }
    fn parse(&mut self) -> Result<Json, String> {
        let v = self.value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing bytes at offset {}", self.pos));
        }
        Ok(v)
    }
    fn value(&mut self) -> Result<Json, String> {
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    let key = match self.value()? {
                        Json::Str(s) => s,
                        _ => return Err(format!("object key must be a string at offset {}", self.pos)),
                    };
                    if self.peek() != Some(b':') {
                        return Err(format!("expected ':' at offset {}", self.pos));
                    }
                    self.pos += 1;
                    let val = self.value()?;
                    pairs.push((key, val));
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Obj(pairs));
                        }
                        _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value()?);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
                    }
                }
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err(format!("unexpected byte at offset {}", self.pos)),
        }
    }
    fn literal(&mut self, word: &str, val: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(val)
        } else {
            Err(format!("bad literal at offset {}", self.pos))
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
        {
            self.pos += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "bad number".to_string())?;
        text.parse::<f64>().map(Json::Num).map_err(|_| format!("bad number '{text}'"))
    }
    fn string(&mut self) -> Result<String, String> {
        // assumes current byte is the opening quote
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or("unterminated string")?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'u' => {
                            let hex = self.bytes.get(self.pos..self.pos + 4).ok_or("bad \\u escape")?;
                            let hex = std::str::from_utf8(hex).map_err(|_| "bad \\u escape".to_string())?;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape".to_string())?;
                            self.pos += 4;
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err(format!("bad escape at offset {}", self.pos)),
                    }
                }
                _ => {
                    // copy one UTF-8 char verbatim
                    let rest = &self.bytes[self.pos - 1..];
                    let ch_len = utf8_len(rest[0]);
                    let s = std::str::from_utf8(&rest[..ch_len.min(rest.len())])
                        .map_err(|_| "invalid utf-8 in string".to_string())?;
                    out.push_str(s);
                    self.pos += ch_len - 1;
                }
            }
        }
    }
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 { 1 } else if first >> 5 == 0b110 { 2 } else if first >> 4 == 0b1110 { 3 } else { 4 }
}

// ---------- audit ----------

const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
const BPF_LOADER: &str = "BPFLoader1111111111111111111111111111111111";
const BPF_LOADER_2: &str = "BPFLoader2111111111111111111111111111111111";
const BPF_LOADER_UPGRADEABLE: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const LOADERS: [&str; 3] = [BPF_LOADER, BPF_LOADER_2, BPF_LOADER_UPGRADEABLE];

// Rent: 3_480 lamports per byte-year, 2.0 years exemption threshold,
// 128 bytes of account header storage overhead (Solana rent defaults).
fn rent_exempt_minimum(data_len: u64) -> u64 {
    (data_len + 128) * 3_480 * 2
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Medium = 1,
    High = 2,
    Critical = 3,
}

impl Severity {
    fn name(&self) -> &'static str {
        match self {
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
    fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_uppercase().as_str() {
            "MEDIUM" => Some(Severity::Medium),
            "HIGH" => Some(Severity::High),
            "CRITICAL" => Some(Severity::Critical),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Finding {
    severity: Severity,
    rule: &'static str,
    pubkey: String,
    detail: String,
}

fn audit(accounts: &[Json]) -> Vec<Finding> {
    let mut findings = Vec::new();
    // pubkeys of ProgramData entries present in the snapshot, for R7 linkage
    let programdata_keys: Vec<String> = accounts
        .iter()
        .filter(|a| a.get("kind").and_then(|k| k.as_str()) == Some("programdata"))
        .filter_map(|a| a.get("pubkey").and_then(|p| p.as_str()).map(|s| s.to_string()))
        .collect();

    for a in accounts {
        let pubkey = a.get("pubkey").and_then(|p| p.as_str()).unwrap_or("<missing pubkey>").to_string();
        let owner = a.get("owner").and_then(|o| o.as_str()).unwrap_or("");
        let kind = a.get("kind").and_then(|k| k.as_str()).unwrap_or("plain");
        let lamports = a.get("lamports").and_then(|l| l.as_u64()).unwrap_or(0);
        let data_len = a.get("data_len").and_then(|d| d.as_u64()).unwrap_or(0);
        let executable = a.get("executable").and_then(|e| e.as_bool()).unwrap_or(false);

        // R1: executable but not loader-owned
        if executable && !LOADERS.contains(&owner) {
            findings.push(Finding {
                severity: Severity::Critical,
                rule: "R1_EXECUTABLE_OWNER_NOT_LOADER",
                pubkey: pubkey.clone(),
                detail: format!("executable account owned by '{owner}', which is not a BPF loader"),
            });
        }
        // R2: upgrade authority still set on ProgramData
        if kind == "programdata" {
            if let Some(auth) = a.get("upgrade_authority") {
                if !auth.is_null() {
                    findings.push(Finding {
                        severity: Severity::High,
                        rule: "R2_UPGRADE_AUTHORITY_SET",
                        pubkey: pubkey.clone(),
                        detail: format!(
                            "upgrade authority is '{}'; the program can be replaced by that single key",
                            auth.as_str().unwrap_or("<non-string>")
                        ),
                    });
                }
            }
        }
        // R3 / R5: mint authorities
        if kind == "mint" {
            if let Some(auth) = a.get("mint_authority") {
                if !auth.is_null() {
                    findings.push(Finding {
                        severity: Severity::High,
                        rule: "R3_MINT_AUTHORITY_SET",
                        pubkey: pubkey.clone(),
                        detail: "mint authority is set; supply can still be increased".to_string(),
                    });
                }
            }
            if let Some(auth) = a.get("freeze_authority") {
                if !auth.is_null() {
                    findings.push(Finding {
                        severity: Severity::Medium,
                        rule: "R5_FREEZE_AUTHORITY_SET",
                        pubkey: pubkey.clone(),
                        detail: "freeze authority is set; holder accounts can be frozen".to_string(),
                    });
                }
            }
        }
        // R4: rent-exempt minimum (skip zero-lamport / nonexistent-style entries with no data and no lamports)
        let minimum = rent_exempt_minimum(data_len);
        if lamports < minimum && !(lamports == 0 && data_len == 0) {
            findings.push(Finding {
                severity: Severity::High,
                rule: "R4_BELOW_RENT_EXEMPT_MINIMUM",
                pubkey: pubkey.clone(),
                detail: format!("{lamports} lamports is below the rent-exempt minimum {minimum} for {data_len} data bytes"),
            });
        }
        // R6: system-owned with data
        if owner == SYSTEM_PROGRAM && data_len > 0 {
            findings.push(Finding {
                severity: Severity::Medium,
                rule: "R6_SYSTEM_OWNER_WITH_DATA",
                pubkey: pubkey.clone(),
                detail: format!("system-program-owned account carries {data_len} data bytes"),
            });
        }
        // R7: upgradeable program whose ProgramData entry is absent from the snapshot
        if kind == "program" && owner == BPF_LOADER_UPGRADEABLE {
            let linked = a
                .get("programdata")
                .and_then(|p| p.as_str())
                .map(|pd| programdata_keys.iter().any(|k| k == pd))
                .unwrap_or(false);
            if !linked {
                findings.push(Finding {
                    severity: Severity::Medium,
                    rule: "R7_PROGRAMDATA_NOT_IN_SNAPSHOT",
                    pubkey: pubkey.clone(),
                    detail: "upgradeable program has no linked ProgramData entry in this snapshot; upgrade authority could not be checked (R2 blind)".to_string(),
                });
            }
        }
    }
    findings.sort_by(|x, y| y.severity.cmp(&x.severity).then_with(|| x.pubkey.cmp(&y.pubkey)));
    findings
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn run() -> (String, i32) {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut path: Option<String> = None;
    let mut fail_on = Severity::High;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--fail-on" => {
                i += 1;
                match args.get(i).and_then(|s| Severity::parse(s)) {
                    Some(s) => fail_on = s,
                    None => return ("error: --fail-on needs MEDIUM, HIGH or CRITICAL".to_string(), 2),
                }
            }
            "-h" | "--help" => {
                return ("usage: upaudit <snapshot.json> [--json] [--fail-on MEDIUM|HIGH|CRITICAL]".to_string(), 0);
            }
            other if !other.starts_with('-') && path.is_none() => path = Some(other.to_string()),
            other => return (format!("error: unexpected argument '{other}'"), 2),
        }
        i += 1;
    }
    let path = match path {
        Some(p) => p,
        None => return ("error: no snapshot file given (see --help)".to_string(), 2),
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => return (format!("error: cannot read '{path}': {e}"), 2),
    };
    let parsed = match Parser::new(&text).parse() {
        Ok(v) => v,
        Err(e) => return (format!("error: malformed JSON in '{path}': {e}"), 2),
    };
    let accounts = match &parsed {
        Json::Obj(_) => match parsed.get("accounts") {
            Some(Json::Arr(items)) => items.clone(),
            _ => return ("error: top-level object must carry an \"accounts\" array".to_string(), 2),
        },
        Json::Arr(items) => items.clone(),
        _ => return ("error: snapshot must be a JSON array or an object with an \"accounts\" array".to_string(), 2),
    };
    let findings = audit(&accounts);
    let worst = findings.iter().map(|f| f.severity).max();
    let code = if worst.map(|w| w >= fail_on).unwrap_or(false) { 1 } else { 0 };

    if json_out {
        let mut out = String::from("{\"findings\":[");
        for (idx, f) in findings.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"severity\":\"{}\",\"rule\":\"{}\",\"pubkey\":\"{}\",\"detail\":\"{}\"}}",
                f.severity.name(),
                f.rule,
                json_escape(&f.pubkey),
                json_escape(&f.detail)
            ));
        }
        out.push_str(&format!("],\"accounts\":{},\"findings_count\":{}}}", accounts.len(), findings.len()));
        return (out, code);
    }

    let mut out = String::new();
    for f in &findings {
        out.push_str(&format!("[{}] {} {} — {}\n", f.severity.name(), f.rule, f.pubkey, f.detail));
    }
    out.push_str(&format!("{} account(s), {} finding(s)\n", accounts.len(), findings.len()));
    (out, code)
}

fn main() -> ExitCode {
    let (out, code) = run();
    if code == 2 {
        eprintln!("{out}");
    } else {
        print!("{out}");
        if !out.ends_with('\n') {
            println!();
        }
    }
    ExitCode::from(code as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(text: &str) -> Vec<Json> {
        match Parser::new(text).parse().unwrap() {
            Json::Arr(items) => items,
            other => panic!("expected array, got {other:?}"),
        }
    }

    #[test]
    fn rent_formula_matches_known_values() {
        // 0 data bytes: 128 * 6960 = 890_880 lamports (the well-known minimum balance)
        assert_eq!(rent_exempt_minimum(0), 890_880);
        // 82-byte mint: 210 * 6960 = 1_461_600
        assert_eq!(rent_exempt_minimum(82), 1_461_600);
        // 165-byte token account: 293 * 6960 = 2_039_280
        assert_eq!(rent_exempt_minimum(165), 2_039_280);
    }

    #[test]
    fn clean_snapshot_has_no_findings() {
        let accounts = snap(r#"[
          {"pubkey":"P1","owner":"BPFLoaderUpgradeab1e11111111111111111111111","lamports":2000000,"data_len":36,"executable":true,"kind":"program","programdata":"D1"},
          {"pubkey":"D1","owner":"BPFLoaderUpgradeab1e11111111111111111111111","lamports":3000000,"data_len":200,"executable":false,"kind":"programdata","upgrade_authority":null},
          {"pubkey":"M1","owner":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA","lamports":1461600,"data_len":82,"executable":false,"kind":"mint","mint_authority":null,"freeze_authority":null}
        ]"#);
        assert!(audit(&accounts).is_empty());
    }

    #[test]
    fn upgrade_authority_set_is_high() {
        let accounts = snap(r#"[
          {"pubkey":"D1","owner":"BPFLoaderUpgradeab1e11111111111111111111111","lamports":3000000,"data_len":200,"executable":false,"kind":"programdata","upgrade_authority":"SomeKey1111111111111111111111111111111111"}
        ]"#);
        let f = audit(&accounts);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, "R2_UPGRADE_AUTHORITY_SET");
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn executable_with_wrong_owner_is_critical() {
        let accounts = snap(r#"[
          {"pubkey":"X1","owner":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA","lamports":5000000,"data_len":10,"executable":true,"kind":"plain"}
        ]"#);
        let f = audit(&accounts);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn below_rent_is_flagged_and_boundary_is_exact() {
        // 82-byte mint one lamport short of the minimum
        let accounts = snap(r#"[
          {"pubkey":"M1","owner":"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA","lamports":1461599,"data_len":82,"executable":false,"kind":"mint","mint_authority":null,"freeze_authority":null}
        ]"#);
        let f = audit(&accounts);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, "R4_BELOW_RENT_EXEMPT_MINIMUM");
    }

    #[test]
    fn unlinked_programdata_is_a_blind_spot_finding() {
        let accounts = snap(r#"[
          {"pubkey":"P1","owner":"BPFLoaderUpgradeab1e11111111111111111111111","lamports":2000000,"data_len":36,"executable":true,"kind":"program","programdata":"D_MISSING"}
        ]"#);
        let f = audit(&accounts);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, "R7_PROGRAMDATA_NOT_IN_SNAPSHOT");
    }

    #[test]
    fn parser_rejects_trailing_garbage() {
        assert!(Parser::new("[1] extra").parse().is_err());
        assert!(Parser::new("{bad}").parse().is_err());
        assert!(Parser::new("").parse().is_err());
    }

    #[test]
    fn empty_snapshot_is_clean() {
        assert!(audit(&snap("[]")).is_empty());
    }
}
