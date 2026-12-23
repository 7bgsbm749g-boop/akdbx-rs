//! Questions with defaults at a terminal; the default, without asking, otherwise.

use super::End;
use crate::text::strip;

pub struct Prompter<'a> {
    pub interactive: bool,
    /// Write text for the person.
    pub out: &'a dyn Fn(&str),
    /// Read one line. `None` at the end of the input.
    pub ask: &'a dyn Fn() -> Option<String>,
}

impl Prompter<'_> {
    pub fn say(&self, text: &str) {
        (self.out)(&format!("{text}\n"));
    }

    fn answer(&self, prompt: &str) -> Result<String, End> {
        (self.out)(prompt);
        (self.ask)().map(|answer| strip(&answer).to_owned()).ok_or(End::Stopped)
    }

    pub fn text(&self, question: &str, default: Option<&str>) -> Result<Option<String>, End> {
        let default = default.map(str::to_owned);
        if !self.interactive {
            return Ok(default);
        }
        let shown = default.as_deref().filter(|text| !text.is_empty());
        let shown = shown.map_or_else(String::new, |text| format!(" [{text}]"));
        let answer = self.answer(&format!("{question}{shown}: "))?;
        Ok(if answer.is_empty() { default } else { Some(answer) })
    }

    pub fn confirm(&self, question: &str, default: bool) -> Result<bool, End> {
        if !self.interactive {
            return Ok(default);
        }
        loop {
            let choices = if default { "Y/n" } else { "y/N" };
            match self.answer(&format!("{question} [{choices}] "))?.to_lowercase().as_str() {
                "" => return Ok(default),
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                _ => self.say("Answer y or n."),
            }
        }
    }

    /// Choose one key of `options`, which are keys with the line that explains them.
    pub fn choose(&self, question: &str, options: &[(&str, &str)], default: &str) -> Result<String, End> {
        if !self.interactive {
            return Ok(default.to_owned());
        }
        for (index, (_, line)) in options.iter().enumerate() {
            self.say(&format!("  {}. {line}", index + 1));
        }
        let place = options.iter().position(|(key, _)| *key == default).map_or(1, |index| index + 1);
        loop {
            let answer = self.answer(&format!("{question} [{place}] "))?.to_lowercase();
            if answer.is_empty() {
                return Ok(default.to_owned());
            }
            let digits = answer.bytes().all(|byte| byte.is_ascii_digit());
            let number = digits.then(|| answer.parse::<usize>().ok()).flatten();
            let chosen = number.and_then(|number| options.get(number.checked_sub(1)?));
            if let Some((key, _)) = chosen.or_else(|| options.iter().find(|(key, _)| *key == answer)) {
                return Ok((*key).to_owned());
            }
            self.say(&format!("Answer a number from 1 to {}.", options.len()));
        }
    }
}
