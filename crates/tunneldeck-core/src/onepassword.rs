//! Reading an item from `op item get --format json`.
//!
//! One call returns every field a connection needs, so a connection costs a
//! single approval in the 1Password app.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::secret::Secret;

#[derive(Debug, thiserror::Error)]
pub enum ItemError {
    // serde_json's message can quote the input, which holds secrets
    #[error("1Password returned something that is not an item (line {line}, column {column})")]
    Json { line: usize, column: usize },
}

#[derive(Debug, Deserialize)]
struct RawItem {
    #[serde(default)]
    title: String,
    #[serde(default)]
    fields: Vec<RawField>,
}

#[derive(Debug, Deserialize)]
struct RawField {
    #[serde(default)]
    id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    value: Option<Secret>,
    /// `OTP` for a one-time password field.
    #[serde(default, rename = "type")]
    kind: Option<String>,
    /// The code of the moment the item was read, in such a field.
    #[serde(default)]
    totp: Option<Secret>,
}

/// The fields of an item, by label and id.
#[derive(Debug)]
pub struct Item {
    pub title: String,
    fields: Vec<RawField>,
}

impl Item {
    pub fn parse(json: &str) -> Result<Self, ItemError> {
        let raw: RawItem = serde_json::from_str(json)
            .map_err(|e| ItemError::Json { line: e.line(), column: e.column() })?;
        Ok(Self { title: raw.title, fields: raw.fields })
    }

    /// The same, for a profile kept on this computer: its fields, by name.
    pub fn from_fields(title: impl Into<String>, fields: impl IntoIterator<Item = (String, Secret)>) -> Self {
        let fields = fields
            .into_iter()
            .map(|(name, value)| {
                let label = Some(name.clone());
                RawField { label, id: name, value: Some(value), kind: None, totp: None }
            })
            .collect();
        Self { title: title.into(), fields }
    }

    /// The first non-empty field with this label or, failing that, this id.
    pub fn get(&self, name: &str) -> Option<&Secret> {
        let filled = |f: &&RawField| f.value.as_ref().is_some_and(|v| !v.expose().trim().is_empty());
        self.fields
            .iter()
            .filter(filled)
            .find(|f| f.label.as_deref() == Some(name))
            .or_else(|| self.fields.iter().filter(filled).find(|f| f.id == name))
            .and_then(|f| f.value.as_ref())
    }

    /// Looks a canonical field up through the profile's aliases first
    /// (`{"port": "porta"}` reads the item's `porta`).
    pub fn resolve(&self, field: &str, aliases: &BTreeMap<String, String>) -> Option<&Secret> {
        aliases.get(field).and_then(|alias| self.get(alias)).or_else(|| self.get(field))
    }

    /// The authenticator's code of the moment the item was read, when the
    /// item has a one-time password field: the same call brought it. It is
    /// good for the half minute it was made for, so it is used at once.
    pub fn one_time_code(&self) -> Option<&Secret> {
        let code = |c: &&Secret| (6..=8).contains(&c.expose().len()) && c.expose().bytes().all(|b| b.is_ascii_digit());
        self.fields.iter().filter(|f| f.kind.as_deref() == Some("OTP")).filter_map(|f| f.totp.as_ref()).find(code)
    }

    /// Labels of the filled fields, for diagnostics. Never the values.
    pub fn filled_labels(&self) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|f| f.value.as_ref().is_some_and(|v| !v.is_empty()))
            .map(|f| f.label.as_deref().filter(|l| !l.is_empty()).unwrap_or(&f.id))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ITEM: &str = r#"{
      "id": "abc", "title": "VPN Example", "vault": {"id": "v", "name": "Work"},
      "fields": [
        {"id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "alice"},
        {"id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "s3cret"},
        {"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain"},
        {"id": "x1", "type": "STRING", "label": "porta", "value": "10443"},
        {"id": "x2", "type": "STRING", "label": "routes", "value": " "},
        {"id": "routes", "type": "STRING", "label": "other", "value": "10.0.0.0/8"}
      ]
    }"#;

    #[test]
    fn from_fields_reads_like_an_item() {
        let item = Item::from_fields(
            "Acme",
            [("username".to_owned(), Secret::new("alice")), ("routes".to_owned(), Secret::new(" "))],
        );
        assert_eq!(item.title, "Acme");
        assert_eq!(item.get("username").unwrap().expose(), "alice");
        assert!(item.get("routes").is_none());
        assert_eq!(item.filled_labels(), ["username", "routes"]);
    }

    #[test]
    fn label_first_then_id_and_empty_is_absent() {
        let item = Item::parse(ITEM).unwrap();
        assert_eq!(item.title, "VPN Example");
        assert_eq!(item.get("username").unwrap().expose(), "alice");
        assert!(item.get("notesPlain").is_none());
        // "routes" as a label is blank, so the id wins
        assert_eq!(item.get("routes").unwrap().expose(), "10.0.0.0/8");
    }

    #[test]
    fn aliases() {
        let item = Item::parse(ITEM).unwrap();
        let aliases = BTreeMap::from([
            ("port".to_owned(), "porta".to_owned()),
            ("username".to_owned(), "missing".to_owned()),
        ]);
        assert_eq!(item.resolve("port", &aliases).unwrap().expose(), "10443");
        assert!(item.resolve("port", &BTreeMap::new()).is_none());
        assert_eq!(item.resolve("username", &aliases).unwrap().expose(), "alice");
    }

    #[test]
    fn reads_the_code_of_a_one_time_password_field() {
        assert!(Item::parse(ITEM).unwrap().one_time_code().is_none());
        let with = |field: &str| {
            let json = format!(r#"{{"title": "VPN", "fields": [{{"id": "password", "value": "s3cret"}}, {field}]}}"#);
            Item::parse(&json).unwrap().one_time_code().map(|c| c.expose().to_owned())
        };
        let otp = r#"{"id": "TOTP_1", "type": "OTP", "label": "one-time password",
            "value": "otpauth://totp/x?secret=ABC", "totp": "#;
        assert_eq!(with(&format!("{otp}\"012345\"}}")).as_deref(), Some("012345"));
        // only what a code looks like, and only from such a field
        assert_eq!(with(&format!("{otp}\"12 34\"}}")), None);
        assert_eq!(with(r#"{"id": "TOTP_1", "type": "OTP", "value": "otpauth://totp/x?secret=ABC"}"#), None);
        let plain = r#"{"id": "x", "type": "STRING", "label": "totp", "value": "123456", "totp": "123456"}"#;
        assert_eq!(with(plain), None);
        // and neither it nor what makes it is printed
        let json = format!(r#"{{"title": "VPN", "fields": [{otp}"012345"}}]}}"#);
        let printed = format!("{:?}", Item::parse(&json).unwrap());
        assert!(!printed.contains("012345") && !printed.contains("ABC"), "{printed}");
    }

    #[test]
    fn nothing_secret_is_printed() {
        let item = Item::parse(ITEM).unwrap();
        assert!(!format!("{item:?}").contains("s3cret"));
        assert!(item.filled_labels().contains(&"password"));
        let err = Item::parse(r#"{"fields": [{"value": 12345}]}"#).unwrap_err().to_string();
        assert!(!err.contains("12345"), "{err}");
    }
}
