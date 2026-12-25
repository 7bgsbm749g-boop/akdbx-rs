//! Merge and check synthetic vaults, and print every result as text.
//! `tools/merge_interop.py` compares them with another implementation.
//!
//! Each line of the input names one case: a JSON array of files (target, source and a third vault), the
//! password and the folder for encrypted results. A line with `texts` checks the time and number readers.

use akdbx::admission::{self, GROUP_VERIFIERS};
use akdbx::json::{self, Value, json};
use akdbx::selection::{self, Refusal};
use akdbx::{group_selection, merge, native_merge, persistence, versions};
use akdbx_kdbx::Vault;
use std::io::{BufRead, Write};
use std::{fs, io};

fn answer<T>(result: Result<T, Refusal>, value: impl FnOnce(T) -> Value) -> Value {
    match result {
        Ok(result) => value(result),
        Err(error) => json!({"error": error.message(), "diagnostics": error.diagnostics_json()}),
    }
}

fn passed(result: Result<(), Refusal>) -> Value {
    answer(result, |()| json!("ok"))
}

/// Everything of a vault that a merge can change.
fn contents(vault: &Vault) -> Value {
    let binaries: Vec<Value> = vault
        .inner_binaries()
        .enumerate()
        .map(|(number, data)| json!([vault.is_protected_binary(number), versions::sha256_hex(data)]))
        .collect();
    let (major, minor) = vault.version();
    json!({
        "xml": String::from_utf8_lossy(&vault.doc().to_bytes()),
        "binaries": binaries,
        "version": [major, minor],
    })
}

fn checks(candidate: &Vault, originals: &[&Vault], cached: bool) -> Value {
    let trusted = versions::archives(originals[0], None).ok().filter(|_| cached);
    let admissions: Vec<Value> = GROUP_VERIFIERS
        .into_iter()
        .map(|groups| {
            let known = trusted.as_ref().map(|ledger| (originals[0], ledger));
            admission::verify(candidate, originals, known, groups)
        })
        .map(|result| answer(result, |admitted| json!([admitted.retained_capsules, admitted.capsules.len()])))
        .collect();
    let preserved = |capture: bool| {
        answer(
            versions::collect(originals, capture)
                .and_then(|ledger| versions::verify(candidate, &ledger))
                .map_err(Refusal::from),
            |()| json!("ok"),
        )
    };
    json!({
        "history": passed(merge::verify_history(candidate, originals, false)),
        "history with deletions": passed(merge::verify_history(candidate, originals, true)),
        "recycle bins": passed(versions::verify_recycle_bins(candidate, originals).map_err(Refusal::from)),
        "selection": passed(selection::verify(candidate, originals, false)),
        "merged selection": passed(selection::verify(candidate, originals, true)),
        "groups": passed(group_selection::verify(candidate, originals)),
        "admissions": admissions,
        "capsules": [preserved(false), preserved(true)],
        "counts": merge::counts(candidate),
    })
}

fn case(line: &Value) -> Option<Value> {
    let password = line["password"].as_str()?;
    let vaults: Vec<Vault> = line["files"]
        .as_array()?
        .iter()
        .map(|file| {
            let data = fs::read(file.as_str().expect("a path")).expect("input");
            persistence::open_encrypted(&data, Some(password), None).expect("open")
        })
        .collect();
    let [target, source, third] = &vaults[..] else { return None };
    let mut merged = target.clone();
    let changed = native_merge::merge(&mut merged, source);
    let failed = changed.is_err();
    let engine = answer(changed, |changed| json!(changed));
    let mut result = json!({
        "valid": vaults.iter().map(|vault| native_merge::validate(vault).is_ok()).collect::<Vec<_>>(),
        "ambiguity": [
            passed(merge::check_ambiguity(&[target, source], false)),
            passed(merge::check_ambiguity(&[target, source, third], true)),
        ],
        "engine": engine,
    });
    let stage = line["stage"].as_u64()?;
    let (stage, cached) = (stage % 5, stage >= 5);
    match stage {
        0 => result["unmerged"] = checks(source, &[target, third], cached),
        1 => result["same"] = checks(target, &[target], cached),
        _ => {}
    }
    if failed {
        return Some(result);
    }
    result["merged"] = contents(&merged);
    if stage == 4 {
        result["checks"] = checks(&merged, &[target, source], cached);
    }
    let mut second = merged.clone();
    let again = native_merge::merge(&mut second, source);
    result["again"] = answer(again, |changed| json!([changed, contents(&second)]));
    let originals = [target, source, third];
    let mut synchronized = merged.clone();
    let deletions = merge::synchronize_deletions(&mut synchronized, &originals);
    let refused = deletions.is_err();
    result["deletions"] = answer(deletions, |changed| json!(changed));
    if refused {
        return Some(result);
    }
    result["synchronized"] = contents(&synchronized);
    if stage == 2 {
        result["synchronized checks"] = checks(&synchronized, &[target, source], cached);
    }
    let preserved =
        versions::collect(&originals, true).and_then(|ledger| versions::ensure(&mut synchronized, &ledger));
    result["preserved"] = answer(preserved.map_err(Refusal::from), |changed| json!(changed));
    if stage == 3 {
        result["preserved checks"] = checks(&synchronized, &[target, source], cached);
    }
    result["saved"] = match persistence::serialize_encrypted(&mut synchronized) {
        Ok(data) => {
            fs::write(line["output"].as_str()?, data).expect("output");
            json!("ok")
        }
        Err(error) => json!({"error": error.public()}),
    };
    Some(result)
}

fn texts(line: &Value) -> Option<Value> {
    let read = |text: &Value| {
        let text = text.as_str()?;
        Some(json!([
            versions::time_text(text, 3),
            versions::time_text(text, 4),
            native_merge::mail_date(text).map(|time| time.timestamp()),
            selection::integer(text),
        ]))
    };
    Some(line["texts"].as_array()?.iter().map(|text| read(text).unwrap_or_default()).collect())
}

fn main() {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let result = if line.get("texts").is_some() { texts(&line) } else { case(&line) };
        writeln!(output, "{}", json::compact_sorted(&result.expect("a complete case"))).expect("output");
        output.flush().expect("output");
    }
}
