//! RFC-4180 CSV parser & auto-detector for importing account logins from
//! Chrome, Edge, Bitwarden, and 1Password CSV exports.

use crate::model::NewAccount;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvSourceFormat {
    ChromeOrEdge,
    Bitwarden,
    OnePassword,
    Generic,
}

impl CsvSourceFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::ChromeOrEdge => "Chrome / Edge CSV",
            Self::Bitwarden => "Bitwarden CSV",
            Self::OnePassword => "1Password CSV",
            Self::Generic => "Generic CSV",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CsvImportResult {
    pub format: CsvSourceFormat,
    pub accounts: Vec<NewAccount>,
    pub skipped_rows: usize,
}

/// Parses a CSV export from Chrome, Edge, Bitwarden, 1Password, or generic `name,url,username,password` CSV.
pub fn parse_accounts_csv(csv_text: &str) -> CsvImportResult {
    let rows = parse_rfc4180_csv(csv_text);
    let Some(header_row) = rows.first() else {
        return CsvImportResult {
            format: CsvSourceFormat::Generic,
            accounts: Vec::new(),
            skipped_rows: 0,
        };
    };

    let headers: Vec<String> = header_row
        .iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
        .collect();

    let find_col = |names: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| names.iter().any(|n| h == n))
    };

    let format = if find_col(&["login_username", "login_password"]).is_some() {
        CsvSourceFormat::Bitwarden
    } else if find_col(&["title", "otpauth"]).is_some() || find_col(&["title", "website"]).is_some()
    {
        CsvSourceFormat::OnePassword
    } else if find_col(&["name", "url", "username", "password"]).is_some() {
        CsvSourceFormat::ChromeOrEdge
    } else {
        CsvSourceFormat::Generic
    };

    let col_service = find_col(&["name", "title", "service", "site"]);
    let col_url = find_col(&["url", "login_uri", "website", "uri"]);
    let col_user = find_col(&["username", "login_username", "email", "user", "login"]);
    let col_pass = find_col(&["password", "login_password", "pass"]);
    let col_totp = find_col(&["login_totp", "otpauth", "totp", "2fa"]);
    let col_notes = find_col(&["note", "notes", "comment"]);
    let col_folder = find_col(&["folder", "tags", "category"]);
    let col_type = find_col(&["type"]);

    let mut accounts = Vec::new();
    let mut skipped_rows = 0usize;

    for row in rows.iter().skip(1) {
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        // In Bitwarden exports, skip non-login items (e.g. secure notes / cards).
        if let Some(ti) = col_type {
            if let Some(t) = row.get(ti) {
                let tl = t.trim().to_ascii_lowercase();
                if !tl.is_empty() && tl != "login" {
                    skipped_rows += 1;
                    continue;
                }
            }
        }

        let get = |idx: Option<usize>| -> String {
            idx.and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };

        let url = get(col_url);
        let mut service = get(col_service);
        if service.is_empty() && !url.is_empty() {
            service = url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or(&url)
                .to_string();
        }
        let username = get(col_user);
        let password = get(col_pass);
        let totp_secret = get(col_totp);
        let notes = get(col_notes);
        let folder = get(col_folder);

        if service.is_empty() || (username.is_empty() && password.is_empty()) {
            skipped_rows += 1;
            continue;
        }

        let mut tags = vec!["imported".to_string()];
        if !folder.is_empty() {
            for part in folder.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    tags.push(t.to_string());
                }
            }
        }

        accounts.push(NewAccount {
            service,
            username,
            password,
            url,
            totp_secret,
            notes,
            tags,
        });
    }

    CsvImportResult {
        format,
        accounts,
        skipped_rows,
    }
}

/// Minimal RFC-4180 compliant CSV parser supporting quoted fields, escaped `""`, and embedded newlines.
fn parse_rfc4180_csv(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut current_row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                }
                other => field.push(other),
            }
        }
    }

    if !field.is_empty() || !current_row.is_empty() {
        current_row.push(field);
        rows.push(current_row);
    }

    rows
}
