//! Run the helper modules on synthetic files and values from standard input, one JSON object per line. Bytes are
//! base64 text. `tools/helper_modules_interop.py` gives another implementation the same work.

#[cfg(unix)]
mod helper {
    use akdbx::browser_import::{self, ImportError};
    use akdbx::clock::Clock;
    use akdbx::firefox_signing::{self as signing, https};
    use akdbx::json::{self, Value, json};
    use akdbx::leveldb_raw::{self, LevelDbError};
    use akdbx::profile_reset::{self, ResetError, ResetOptions};
    use akdbx::sink_helper;
    use base64::prelude::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::fmt::Display;
    use std::io::{BufRead, Write};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zeroize::Zeroizing;

    fn text<'a>(call: &'a Value, key: &str) -> &'a str {
        call[key].as_str().unwrap_or_default()
    }

    fn optional(value: &Value) -> Option<String> {
        value.as_str().map(str::to_owned)
    }

    fn path(call: &Value, key: &str) -> PathBuf {
        PathBuf::from(text(call, key))
    }

    fn bytes(value: &Value) -> Vec<u8> {
        BASE64_STANDARD.decode(value.as_str().expect("base64 text")).expect("base64 text")
    }

    fn shown(data: &[u8]) -> Value {
        json!(BASE64_STANDARD.encode(data))
    }

    fn texts(value: &Value) -> Vec<String> {
        value.as_array().map(|items| items.iter().filter_map(optional).collect()).unwrap_or_default()
    }

    fn failed(error: impl Display) -> Value {
        json!({"error": error.to_string()})
    }

    fn answer<T, E: Display>(result: Result<T, E>, show: impl FnOnce(T) -> Value) -> Value {
        result.map_or_else(failed, show)
    }

    fn records(call: &Value) -> Value {
        let mut found = Vec::new();
        let result = leveldb_raw::visit_file(&path(call, "path"), &mut |record| {
            let sequence = record.seq.to_string();
            found.push(json!([shown(&record.user_key), shown(&record.value), sequence, record.live]));
        });
        json!({"records": found, "error": result.err().map(|error| error.to_string())})
    }

    fn store(call: &Value) -> Value {
        let folder = path(call, "path");
        let manifest = answer(leveldb_raw::read_manifest(&folder), |manifest| {
            let files: Vec<_> = manifest.files.iter().map(u128::to_string).collect();
            json!([
                manifest.comparator,
                manifest.log_number.to_string(),
                manifest.prev_log_number.to_string(),
                manifest.next_file.to_string(),
                manifest.last_sequence.to_string(),
                files,
            ])
        });
        let items = answer(leveldb_raw::live_items(&folder), |items| {
            items.iter().map(|(key, value)| json!([shown(key), shown(value)])).collect()
        });
        json!({"manifest": manifest, "items": items})
    }

    fn write_store(call: &Value) -> Result<u64, LevelDbError> {
        let items = call["items"].as_array().expect("items");
        let items: Vec<_> = items.iter().map(|item| (bytes(&item[0]), bytes(&item[1]))).collect();
        let batch = call["batch"].as_u64().expect("a size") as usize;
        let items = items.iter().map(|(key, value)| (key.as_slice(), value.as_slice()));
        leveldb_raw::write_fresh(&path(call, "path"), items, text(call, "comparator"), batch)
    }

    fn reset(call: &Value) -> Value {
        let options = ResetOptions {
            sites: texts(&call["sites"]),
            vendors: call["vendors"].is_array().then(|| texts(&call["vendors"])),
            extra_folders: texts(&call["extras"]).into_iter().map(PathBuf::from).collect(),
            profile_directory: optional(&call["folder"]),
            dry_run: call["dry_run"] == true,
            force_unlocked: false,
        };
        let mut lines = Vec::new();
        let mut emit = |record: &Value| lines.push(json::spaced(record));
        let profile = path(call, "path");
        let report = if call["scan"] == true {
            profile_reset::scan_profile(&profile, &options, &mut emit)
        } else {
            profile_reset::reset_profile(&profile, &options, &mut emit)
        };
        let report = match report {
            Ok(report) => Value::Object(report.json()),
            Err(ResetError::Invalid(message)) => json!({"error": message}),
            Err(ResetError::Io { error, .. }) => json!({"error": profile_reset::os_error_name(&error)}),
            Err(ResetError::Damaged) => json!({"error": "IndexError"}),
        };
        json!({"lines": lines, "report": report})
    }

    fn sink(call: &Value) -> Value {
        answer(sink_helper::validate_sink(text(call, "name"), &call["value"]), |sink| {
            let mut result = json!({"digest": sink_helper::sink_digest(&sink)});
            if let Some(value) = call["write"].as_str() {
                let host = sink_helper::Host::system();
                result["written"] = answer(host.write_sink(&sink, value, || {}), |changed| json!(changed));
            }
            result
        })
    }

    fn sink_config(call: &Value) -> Value {
        let trusted = [call["uid"].as_u64().expect("an ID") as u32];
        answer(sink_helper::load_config(text(call, "path"), &trusted), |config| {
            let sinks: Vec<_> =
                config.sinks.iter().map(|sink| json!([sink.name, sink_helper::sink_digest(sink)])).collect();
            json!([sinks, config.helper_socket, config.broker_uids])
        })
    }

    fn build(call: &Value) -> signing::Build {
        let files = call["files"].as_object().expect("files");
        let files: BTreeMap<_, _> = files.iter().map(|(name, data)| (name.clone(), bytes(data))).collect();
        signing::Build { version: text(call, "version").into(), files, xpi: bytes(&call["xpi"]) }
    }

    /// A whole signing run against scripted answers. The clock moves only when the run sleeps.
    fn sign(call: &Value) -> Value {
        let requests = RefCell::new(Vec::new());
        let next = Cell::new(0);
        let clock = Arc::new(AtomicU64::new(0));
        let read = clock.clone();
        let runner = |request: &https::Request, timeout: f64| {
            let sent: Value = serde_json::from_str(&request.json()).expect("a request");
            requests.borrow_mut().push(json!([sent, timeout]));
            let response = &call["responses"][next.replace(next.get() + 1)];
            Some(https::Response {
                status: response["status"].as_i64()?,
                location: optional(&response["location"]),
                body: bytes(&response["body"]),
            })
        };
        let setup = signing::Setup {
            api_base: text(call, "api_base"),
            ca_file: None,
            runner: &runner,
            sleep: &|seconds| {
                requests.borrow_mut().push(json!(["sleep", seconds]));
                clock.fetch_add((seconds * 1000.0) as u64, Ordering::Relaxed);
            },
            clock: Clock::new(move || read.load(Ordering::Relaxed) as f64 / 1000.0),
            wall_clock: Clock::new(|| 1_700_000_000.75),
            source: &|build| match call["source_error"].as_str() {
                Some(error) => Err(error.into()),
                None => Ok([b"source of ", build.version.as_bytes()].concat()),
            },
        };
        let options = signing::Options {
            output: path(call, "output"),
            timeout: call["timeout"].as_f64().expect("a timeout"),
        };
        let key = signing::ApiKey {
            issuer: Zeroizing::new(text(call, "issuer").into()),
            secret: Zeroizing::new(text(call, "secret").into()),
        };
        let (status, result) = signing::run(&options, &key, "signed.xpi", &build(call), &setup);
        json!({"status": status, "result": json::spaced(&result), "requests": requests.into_inner()})
    }

    fn request(call: &Value) -> Value {
        let body = call["body"].is_string().then(|| https::Body {
            data: bytes(&call["body"]),
            content_type: text(call, "content_type").into(),
        });
        let request = https::Request {
            method: text(call, "method").into(),
            url: text(call, "url").into(),
            timeout: call["timeout"].as_f64().expect("a timeout"),
            body,
            ca_file: optional(&call["ca_file"]).map(PathBuf::from),
            token: optional(&call["token"]).map(Zeroizing::new),
        };
        https::perform(&request).map_or(Value::Null, |response| {
            json!([response.status, response.location, shown(&response.body)])
        })
    }

    fn browser(call: &Value) -> browser_import::Browser {
        match text(call, "browser") {
            "firefox" => browser_import::Browser::Firefox,
            _ => browser_import::Browser::Chromium,
        }
    }

    fn trusted(call: &Value) -> Option<browser_import::Trusted> {
        let trusted = &call["trusted"];
        trusted.is_object().then(|| browser_import::Trusted {
            broker_uid: trusted["uid"].as_u64().expect("an ID") as u32,
            origin: optional(&trusted["origin"]),
            capture_socket: optional(&trusted["socket"]).map(PathBuf::from),
        })
    }

    fn install(call: &Value) -> Value {
        let options = browser_import::InstallOptions {
            extension_id: optional(&call["extension_id"]),
            origin: optional(&call["origin"]),
            socket: optional(&call["socket"]).map(PathBuf::from),
            manifest_dir: optional(&call["manifest_dir"]).map(PathBuf::from),
        };
        let (executable, usual, config) =
            (path(call, "executable"), path(call, "usual"), path(call, "config"));
        let places =
            browser_import::Places { executable: &executable, manifest_dir: &usual, config: &config };
        let result = browser_import::install_host(browser(call), &options, &places, trusted(call).as_ref());
        let matches = browser_import::registration_matches(
            browser(call),
            &places,
            text(call, "origin"),
            Path::new(text(call, "socket")),
            None,
        );
        let result = match result {
            Ok(()) => "installed".to_owned(),
            Err(ImportError::Install(message)) => format!("InstallError: {message}"),
            Err(_) => "refused".to_owned(),
        };
        json!([result, matches])
    }

    fn session(call: &Value) -> Value {
        let config = browser_import::load_config(&path(call, "config")).ok();
        let (incoming, trusted) = (bytes(&call["incoming"]), trusted(call));
        let mut outgoing = Vec::new();
        let capture = |message: &Value, config: &browser_import::Config| {
            browser_import::capture(message, config, trusted.as_ref())
        };
        browser_import::native_session(
            &mut incoming.as_slice(),
            &mut outgoing,
            config.as_ref(),
            text(call, "caller"),
            &capture,
        )
        .expect("a buffer");
        json!([config.is_some(), shown(&outgoing)])
    }

    fn run(call: &Value) -> Value {
        match text(call, "do") {
            "records" => records(call),
            "store" => store(call),
            "write-store" => answer(write_store(call), |count| json!(count)),
            "snappy" => answer(leveldb_raw::snappy_decompress(&bytes(&call["data"])), |data| shown(&data)),
            "lz4" => profile_reset::mozlz4_decompress(&bytes(&call["data"])).map_or(Value::Null, |data| {
                json!([shown(&data), shown(&profile_reset::mozlz4_compress(&data))])
            }),
            "patterns" => {
                let vendors = call["vendors"].is_array().then(|| texts(&call["vendors"]));
                answer(profile_reset::site_patterns(&texts(&call["sites"]), vendors.as_deref()), |found| {
                    let matcher = profile_reset::Matcher::new(found);
                    let raw = call["raw"].as_array().expect("values");
                    let raw: Vec<_> = raw.iter().map(|value| matcher.raw(&bytes(value))).collect();
                    let words: Vec<_> =
                        texts(&call["texts"]).iter().map(|value| matcher.text(value)).collect();
                    json!([matcher.patterns(), raw, words])
                })
            }
            "reset" => reset(call),
            "sink" => sink(call),
            "sink-errors" => json!(sink_helper::ERRORS),
            "sink-config" => sink_config(call),
            "render" => {
                let existing = bytes(&call["existing"]);
                answer(sink_helper::render(&existing, text(call, "key"), text(call, "value")), |data| {
                    shown(&data)
                })
            }
            "sign" => sign(call),
            "verify" => {
                let hash = optional(&call["hash"]);
                answer(signing::verify(&build(call), &bytes(&call["data"]), hash.as_deref()), |()| {
                    json!(true)
                })
            }
            "source" => {
                let xpi = bytes(&call["xpi"]);
                let (package, number) = (path(call, "package"), text(call, "number"));
                answer(signing::source_archive(&package, number, text(call, "version"), &xpi), |data| {
                    shown(&data)
                })
            }
            "request" => request(call),
            "install" => install(call),
            "session" => session(call),
            "extension" => {
                json!(browser_import::build_extension(&path(call, "path"), browser(call)).is_ok())
            }
            other => panic!("unknown work: {other}"),
        }
    }

    pub fn main() {
        let mut output = std::io::stdout().lock();
        for line in std::io::stdin().lock().lines() {
            let call: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
            writeln!(output, "{}", json::compact(&run(&call))).expect("output");
            output.flush().expect("output");
        }
    }
}

fn main() {
    #[cfg(unix)]
    helper::main();
}
