//! The common look of the private pages. They load nothing from another site, and no script reads a secret.

use crate::cards::{Brand, MESSAGES};
use crate::json::{self, Value};
use crate::page_html::escape;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

const STYLE: &str = include_str!("../../assets/portal/style.css");
const SHELL: &str = include_str!("../../assets/portal/page.html");

/// The one script of the pages. Its card check has the rules and messages of the broker's own check.
static SCRIPT: LazyLock<String> = LazyLock::new(|| {
    let table = |rows: Vec<(&str, Value)>| {
        json::spaced_sorted(&rows.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
    };
    let brands = |of: fn(Brand) -> &'static [usize]| {
        table(Brand::ALL.map(|brand| (brand.name(), Value::from(of(brand)))).to_vec())
    };
    include_str!("../../assets/portal/script.js")
        .replace("__MESSAGES__", &table(MESSAGES.map(|(name, text)| (name, Value::from(text))).to_vec()))
        .replace("__LENGTHS__", &brands(Brand::lengths))
        .replace("__CSC__", &brands(Brand::code_lengths))
});

static SCRIPT_HASH: LazyLock<String> =
    LazyLock::new(|| format!("'sha256-{}'", STANDARD.encode(Sha256::digest(SCRIPT.as_bytes()))));

/// The policy allows only the script of the pages. The QR import also loads its own two scripts from this origin.
pub fn content_security_policy(import_page: bool) -> String {
    let (own, images) = if import_page { ("'self' ", "; img-src 'self' blob:") } else { ("", "") };
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; connect-src 'self'; \
         frame-ancestors 'none'; base-uri 'none'; script-src {own}{}{images}",
        *SCRIPT_HASH
    )
}

/// Put `body`, which is ready markup, into the page. `broker` is the name of the broker, for a page that a valid
/// link opened: a page that anyone can reach does not name the computer.
pub fn render(title: &str, body: &str, broker: Option<&str>) -> String {
    let broker = broker.filter(|name| !name.is_empty()).map(|name| {
        format!(r#"<div class="portal-broker">akdbx on <strong><bdi>{}</bdi></strong></div>"#, escape(name))
    });
    let (title, broker) = (escape(title), broker.unwrap_or_default());
    let mut page = String::with_capacity(SHELL.len() + STYLE.len() + SCRIPT.len() + body.len() + 256);
    let mut rest = SHELL;
    // One pass over the shell: a marker in a title or body is text.
    while let Some((before, (name, after))) =
        rest.split_once('{').and_then(|(before, after)| Some((before, after.split_once('}')?)))
    {
        page.push_str(before);
        page.push_str(match name {
            "title" => &title,
            "style" => STYLE,
            "broker" => &broker,
            "body" => body,
            _ => &SCRIPT,
        });
        rest = after;
    }
    page.push_str(rest);
    page
}

/// One input with its label. A secret input has a button that shows its text.
pub struct Field<'a> {
    pub label: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub autocomplete: &'a str,
    pub maxlength: Option<usize>,
    pub required: bool,
    pub autofocus: bool,
    /// False for an input that only the page's script reads.
    pub submitted: bool,
    /// Text in the input at the start, never for a secret one.
    pub value: Option<&'a str>,
    pub inputmode: Option<&'a str>,
    /// Ready markup below the input.
    pub note: &'a str,
    /// The IDs of the elements that describe the input.
    pub describedby: Option<&'a str>,
    pub quiet: bool,
}

impl<'a> Field<'a> {
    pub fn secret(label: &'a str, name: &'a str) -> Self {
        Field {
            label,
            name,
            kind: "password",
            autocomplete: "off",
            maxlength: None,
            required: true,
            autofocus: false,
            submitted: true,
            value: None,
            inputmode: None,
            note: "",
            describedby: None,
            quiet: false,
        }
    }

    pub fn text(label: &'a str, name: &'a str) -> Self {
        Field { kind: "text", ..Field::secret(label, name) }
    }

    pub fn html(&self) -> String {
        const TOGGLE: &str = concat!(
            r#"<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">"#,
            r#"<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/>"#,
            r#"<circle cx="12" cy="12" r="3"/>"#,
            r#"<path class="eye-slash" d="m3 3 18 18"/></svg></button></div>"#
        );
        let is_secret = self.kind == "password";
        let (name, label) = (escape(self.name), escape(self.label));
        let mut input = format!(r#"<input id="{name}""#);
        let mut add = |attribute: &str, value: Option<&str>| {
            if let Some(value) = value {
                input.push_str(&format!(r#" {attribute}="{}""#, escape(value)));
            }
        };
        add("name", self.submitted.then_some(self.name));
        add("type", Some(self.kind));
        add("autocomplete", Some(self.autocomplete));
        add("maxlength", self.maxlength.map(|limit| limit.to_string()).as_deref());
        add("value", self.value.filter(|_| !is_secret));
        add("inputmode", self.inputmode);
        add("aria-describedby", self.describedby);
        input.push_str(if self.required { " required" } else { "" });
        input.push_str(if self.autofocus { " autofocus>" } else { ">" });
        if is_secret {
            // The name of the button stays the same; `aria-pressed` tells whether the text shows.
            input = format!(
                r#"<div class="secret-control">{input}<button type="button" class="password-toggle" data-password-toggle aria-controls="{name}" aria-label="{}" aria-pressed="false">{TOGGLE}"#,
                escape(&format!("Show {}", self.label.to_lowercase()))
            );
        }
        let quiet = if self.quiet { " field-quiet" } else { "" };
        format!(r#"<div class="field{quiet}"><label for="{name}">{label}</label>{input}{}</div>"#, self.note)
    }
}

/// The master password input.
pub(crate) fn password_field(autofocus: bool, required: bool) -> String {
    let field = Field::secret("Master password", "password");
    Field { autocomplete: "current-password", autofocus, required, ..field }.html()
}

/// The button of a form. While the form is sent it shows `busy` and a bar.
pub(crate) fn submit_button(label: &str, busy: &str) -> String {
    let (label, busy_label) = (escape(label), escape(busy));
    let progress = escape(busy.trim_end_matches('…'));
    format!(
        r#"<button type="submit" class="portal-submit" data-idle-label="{label}" data-busy-label="{busy_label}"><span class="button-label">{label}</span><span class="portal-progress" role="progressbar" aria-label="{progress}" hidden></span></button>"#
    )
}

/// The line that a rejected attempt puts above its form.
pub(crate) fn error_line(error: &str) -> String {
    if error.is_empty() {
        return String::new();
    }
    format!(r#"<p class="error" role="alert">{}</p>"#, escape(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shell_has_the_policy_of_its_script() {
        let page = render("A & B", "<p>{title}</p>", None);
        assert!(page.contains("<title>AKDBX: A &amp; B</title>"));
        assert!(page.contains(r#"<h1 id="portal-title">A &amp; B</h1>"#) && page.contains("<p>{title}</p>"));
        assert!(!page.contains("portal-broker\"") && !page.contains("__MESSAGES__"));
        let script = page.split_once("<script>").unwrap().1.split_once("</script>").unwrap().0;
        let hash = STANDARD.encode(Sha256::digest(script));
        assert!(content_security_policy(false).ends_with(&format!("script-src 'sha256-{hash}'")));
        let import = content_security_policy(true);
        assert!(import.ends_with(&format!("script-src 'self' 'sha256-{hash}'; img-src 'self' blob:")));
        let named = render("x", "", Some("<Ann>"));
        assert!(named.contains("akdbx on <strong><bdi>&lt;Ann&gt;</bdi></strong>"));
    }

    #[test]
    fn a_secret_input_is_never_filled() {
        let secret =
            Field { value: Some("typed"), maxlength: Some(4), ..Field::secret("Card number", "number") };
        let html = secret.html();
        assert!(!html.contains("typed") && html.contains(r#"aria-label="Show card number""#));
        assert!(html.contains(
            r#"<input id="number" name="number" type="password" autocomplete="off" maxlength="4" required>"#
        ));
        let text = Field { value: Some("\"a\""), required: false, ..Field::text("Title", "title") };
        assert!(text.html().contains(r#"value="&quot;a&quot;">"#));
    }
}
