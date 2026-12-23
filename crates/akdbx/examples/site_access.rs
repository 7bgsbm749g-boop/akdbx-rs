//! Read site-access questions in JSON, one per line, and print each answer.

use akdbx::json::{Value, json, spaced};
use akdbx::site_access::*;
use chrono::NaiveDate;
use std::io::{BufRead, BufWriter, Write, stdin, stdout};

fn result(answer: Result<Value, RecordError>) -> Value {
    answer.unwrap_or_else(|error| json!({"error": error.to_string()}))
}

fn answer(question: &Value) -> Value {
    let default = || Some(&question[2]).filter(|value| !value.is_null());
    match question[0].as_str().expect("a name") {
        "schema" => schema_description(),
        "site" => {
            let site = question[1].as_str().expect("a site");
            json!([result(normalize_site(site).map(Value::from)), result(public_site(site).map(Value::from))])
        }
        "record" => {
            let today = NaiveDate::from_ymd_opt(2026, 7, 28);
            let schemas: Vec<i64> =
                question[2].as_array().expect("a list").iter().filter_map(Value::as_i64).collect();
            result(validate_record(&question[1], today, &schemas))
        }
        "setup" => result(validate_setup(&question[1], question[2] == true)),
        "compare" => {
            let (setup, base) = (&question[1], default());
            let compared = compare(setup, base.unwrap_or(&Value::Null));
            let layers = layers_added(setup, base);
            json!([
                compared.changes,
                compared.not_compared,
                layers,
                skips_no_devtools(setup, base),
                layer_cost(&layers),
                lowers_security(setup, base),
                setup_key(setup),
                canonical_json(&environment(setup)),
            ])
        }
        "key" => json!([
            result(unb64::<32>(&question[1]).map(|key| b64(&key).into())),
            result(unb64::<64>(&question[1]).map(|key| b64(&key).into())),
        ]),
        name => panic!("unknown question {name}"),
    }
}

fn main() {
    let mut output = BufWriter::new(stdout().lock());
    for line in stdin().lock().lines() {
        let question: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        writeln!(output, "{}", spaced(&answer(&question))).expect("written");
    }
}
