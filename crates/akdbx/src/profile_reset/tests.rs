use super::*;
use crate::leveldb_raw::tests::{log_with, store};
use crate::leveldb_raw::{BYTEWISE, TYPE_DELETION, live_items, read_manifest, visit_records};
use crate::testing::private_folder;
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{PermissionsExt, symlink};

type Items = BTreeMap<Vec<u8>, Vec<u8>>;

fn write(path: &Path, data: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

fn database(path: &Path, statements: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    Connection::open(path).unwrap().execute_batch(statements).unwrap();
}

/// The rows of a table, the values of each joined with `|`.
fn rows(path: &Path, table: &str) -> Vec<String> {
    let database = Connection::open(path).unwrap();
    let mut statement = database.prepare(&format!("SELECT * FROM {table}")).unwrap();
    let columns = statement.column_count();
    let text = |value: ValueRef<'_>| match value {
        ValueRef::Integer(number) => number.to_string(),
        ValueRef::Text(data) | ValueRef::Blob(data) => String::from_utf8_lossy(data).into_owned(),
        other => format!("{other:?}"),
    };
    let row = |row: &rusqlite::Row<'_>| {
        let values: Vec<String> = (0..columns).map(|at| text(row.get_ref(at).unwrap())).collect();
        Ok(values.join("|"))
    };
    statement.query_map([], row).unwrap().map(Result::unwrap).collect()
}

fn live(folder: &Path) -> Items {
    live_items(folder).unwrap().into_iter().collect()
}

fn items(pairs: &[(&[u8], &[u8])]) -> Items {
    pairs.iter().map(|(key, value)| (key.to_vec(), value.to_vec())).collect()
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        fs::read_dir(folder).unwrap().map(|item| name_of(&item.unwrap().path())).collect();
    names.sort();
    names
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

fn json_file(path: &Path) -> Value {
    serde_json::from_str(&text(path)).unwrap()
}

fn sites(sites: &[&str]) -> ResetOptions {
    ResetOptions { sites: sites.iter().map(|site| (*site).to_owned()).collect(), ..ResetOptions::default() }
}

fn only(names: &[&str]) -> ResetOptions {
    ResetOptions { vendors: Some(Vec::new()), ..sites(names) }
}

fn reset(profile: &Path, options: &ResetOptions) -> Report {
    reset_profile(profile, options, &mut |_| {}).unwrap()
}

fn reset_with_records(profile: &Path, options: &ResetOptions) -> (Report, Vec<Value>) {
    let mut records = Vec::new();
    let report = reset_profile(profile, options, &mut |record| records.push(record.clone())).unwrap();
    (report, records)
}

fn refusal(profile: &Path, options: &ResetOptions) -> String {
    match reset_profile(profile, options, &mut |_| {}) {
        Err(ResetError::Invalid(message)) => message,
        other => panic!("not refused: {other:?}"),
    }
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A Chromium user-data folder with one empty profile folder.
fn small_profile(base: &Path) -> (PathBuf, PathBuf) {
    let folder = base.join("ud");
    write(&folder.join("Local State"), "{}");
    fs::create_dir_all(folder.join("Default")).unwrap();
    (folder.clone(), folder.join("Default"))
}

fn chromium_profile(base: &Path) -> (PathBuf, PathBuf) {
    let (folder, default) = small_profile(base);
    write(&folder.join("Local State"), r#"{"profile": {"info_cache": {"Default": {"name": "P"}}}}"#);
    // Shipped rules.
    write(&folder.join("CaptchaProviders/list.txt"), "captcha-delivery.com\ndatadome.co\n");
    write(
        &default.join("Preferences"),
        r#"{"profile": {"content_settings": {"exceptions": {"cookies": {
            "https://www.npmjs.com:443,*": {"setting": 1}, "https://example.org:443,*": {"setting": 1}}}}},
            "recent": ["https://www.npmjs.com/login", "https://example.org/"]}"#,
    );
    write(&default.join("Bookmarks"), r#"{"roots": {"bar": {"url": "https://example.org/"}}}"#);
    database(
        &default.join("Network/Cookies"),
        "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT);
         INSERT INTO cookies VALUES ('.npmjs.com', 'sid', 'a'), ('.github.com', 'datadome', 'b'),
             ('.example.org', 'theme', 'c')",
    );
    database(
        &default.join("History"),
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
         INSERT INTO urls VALUES (1, 'https://www.NPMJS.com/package/x', 'npm'),
             (2, 'https://example.org/', 'Example')",
    );
    let local = default.join("Local Storage/leveldb");
    store(
        &local,
        &[
            (b"VERSION", b"1"),
            (b"META:https://www.npmjs.com", b"\x08\x01"),
            (b"_https://www.npmjs.com\0\x01token", b"\x01secret"),
            (b"_https://github.com\0\x01ddSession_datadome", b"\x01x"),
            (b"_https://github.com\0\x01theme", b"\x01dark"),
            (b"_https://example.org\0\x01lang", b"\x01en"),
        ],
        BYTEWISE,
    );
    write(
        &local.join("000010.log"),
        log_with(&[(TYPE_DELETION, b"_https://www.npmjs.com\0\x01old", b"")], 50),
    );
    write(&local.join("LOG"), "compacted _https://www.npmjs.com\n");
    let sync = default.join("Sync Data/LevelDB");
    store(&sync, &[(b"model", b"unrelated")], BYTEWISE);
    write(&sync.join("LOG"), "recovered key for www.npmjs.com\n");
    store(
        &default.join("Session Storage"),
        &[
            (b"VERSION", b"1"),
            (b"next-map-id", b"9"),
            (b"namespace-0a1b-https://www.npmjs.com/", b"7"),
            (b"map-7-cart", b"two items"),
            (b"namespace-0c2d-https://example.org/", b"8"),
            (b"map-8-tab", b"one"),
        ],
        BYTEWISE,
    );
    let databases = default.join("IndexedDB");
    store(&databases.join("https_www.npmjs.com_0.indexeddb.leveldb"), &[(b"\0\0", b"x")], "idb_cmp1");
    store(
        &databases.join("https_github.com_0.indexeddb.leveldb"),
        &[(b"\0\x01", b"from captcha-delivery.com")],
        "idb_cmp1",
    );
    write(&databases.join("https_github.com_0.indexeddb.blob/1"), "blob");
    store(&databases.join("https_example.org_0.indexeddb.leveldb"), &[(b"\0\x02", b"fine")], "idb_cmp1");
    store(&databases.join("https_claude.ai_0.indexeddb.leveldb"), &[(b"\0\x03", b"fine")], "idb_cmp1");
    write(&databases.join("https_claude.ai_0.indexeddb.blob/1/2"), r#"<a href="https://www.npmjs.com/">"#);
    let shared = default.join("shared_proto_db");
    store(&shared, &[(b"a", b"https://www.npmjs.com/"), (b"b", b"kept")], BYTEWISE);
    store(&shared.join("metadata"), &[(b"m", b"nested store")], BYTEWISE);
    let storage = default.join("Service Worker/CacheStorage");
    write(&storage.join("1f2e3d/index.txt"), "\n\x1bhttps://www.twilio.com/");
    write(
        &storage.join("1f2e3d/aa-bb/0123_0"),
        "// see https://www.npmjs.com/package/cross-fetch\nexport default 1;",
    );
    write(&storage.join("9a8b7c/index.txt"), "https://example.org/");
    write(&default.join("Cache/Cache_Data/f_000001"), "https://www.npmjs.com/");
    write(&default.join("Sessions/Session_1"), [b"SNSS".to_vec(), wide("https://www.npmjs.com/")].concat());
    write(&default.join("Sessions/Tabs_1"), "SNSS https://example.org/");
    (folder, default)
}

fn paths_of<'a>(records: &'a [Value], step: &str) -> BTreeSet<&'a str> {
    records
        .iter()
        .filter(|record| record["step"] == step)
        .filter_map(|record| record["path"].as_str())
        .collect()
}

#[test]
fn a_chromium_reset_removes_every_trace_and_keeps_the_rest() {
    let (_keep, base) = private_folder();
    let (folder, default) = chromium_profile(&base);
    let options = sites(&["npmjs.com"]);
    let matcher = Matcher::new(site_patterns(&options.sites, None).unwrap());
    let local = default.join("Local Storage/leveldb");
    let matching = || {
        let mut lives = Vec::new();
        visit_records(&local, &mut |record| {
            if matcher.raw(&record.user_key) || matcher.raw(&record.value) {
                lives.push(record.live);
            }
        })
        .unwrap();
        lives
    };
    // The deletion marker is a trace too.
    assert!(matching().contains(&false));
    let proof = scan_profile(&folder, &options, &mut |_| {}).unwrap();
    assert!(!proof.clean && proof.left >= 6);

    let (report, records) = reset_with_records(&folder, &sites(&["NPMJS.com."]));
    assert_eq!(paths_of(&records, "left"), BTreeSet::new());
    let wanted = Report {
        ok: true,
        clean: true,
        left: 0,
        patterns: matcher.patterns().to_vec(),
        browser: Browser::Chromium,
        error: None,
        ..report.clone()
    };
    assert_eq!(report, wanted);
    // The user's own data and another site's mention of the address stay, and are reported.
    let kept = paths_of(&records, "kept");
    for path in [
        "Default/Sessions/Session_1",
        "Default/Sync Data/LevelDB/LOG",
        "Default/IndexedDB/https_claude.ai_0.indexeddb.blob/1/2",
    ] {
        assert!(kept.contains(path), "{path}");
    }
    let steps: BTreeSet<&str> = records.iter().filter_map(|record| record["step"].as_str()).collect();
    for step in ["cache", "cache-storage", "by-name", "leveldb", "leveldb-log", "sqlite", "json"] {
        assert!(steps.contains(step), "{step}");
    }
    let all = json::compact(&json!(records));
    assert!(!all.contains("secret") && !all.contains("dark"));

    assert_eq!(rows(&default.join("Network/Cookies"), "cookies"), [".example.org|theme|c"]);
    assert_eq!(rows(&default.join("History"), "urls"), ["2|https://example.org/|Example"]);
    assert_eq!(
        live(&local),
        items(&[
            (b"VERSION", b"1"),
            (b"_https://github.com\0\x01theme", b"\x01dark"),
            (b"_https://example.org\0\x01lang", b"\x01en"),
        ])
    );
    assert!(matching().is_empty());
    assert!(!local.join("000010.log").exists() && !local.join("LOG").exists());
    // Sync data is the user's: no site reads it.
    assert!(default.join("Sync Data/LevelDB/LOG").exists());
    assert_eq!(live(&default.join("Sync Data/LevelDB")), items(&[(b"model", b"unrelated")]));
    assert_eq!(live(&default.join("shared_proto_db")), items(&[(b"b", b"kept")]));
    assert_eq!(live(&default.join("shared_proto_db/metadata")), items(&[(b"m", b"nested store")]));
    assert_eq!(
        live(&default.join("Session Storage")),
        items(&[
            (b"VERSION", b"1"),
            (b"next-map-id", b"9"),
            (b"namespace-0c2d-https://example.org/", b"8"),
            (b"map-8-tab", b"one"),
        ])
    );
    // Only the part of Preferences with data of sites changes; other settings are the user's.
    let preferences = json_file(&default.join("Preferences"));
    assert_eq!(preferences["recent"], json!(["https://www.npmjs.com/login", "https://example.org/"]));
    assert_eq!(
        preferences["profile"]["content_settings"]["exceptions"]["cookies"],
        json!({"https://example.org:443,*": {"setting": 1}})
    );
    // The site's own database goes; the databases of other origins never change, whatever they mention.
    let databases = default.join("IndexedDB");
    assert_eq!(
        names(&databases),
        [
            "https_claude.ai_0.indexeddb.blob",
            "https_claude.ai_0.indexeddb.leveldb",
            "https_example.org_0.indexeddb.leveldb",
            "https_github.com_0.indexeddb.blob",
            "https_github.com_0.indexeddb.leveldb",
        ]
    );
    let manifest = read_manifest(&databases.join("https_example.org_0.indexeddb.leveldb")).unwrap();
    assert_eq!(manifest.comparator.as_deref(), Some("idb_cmp1"));
    assert_eq!(names(&default.join("Service Worker/CacheStorage")), ["9a8b7c"]);
    assert!(!default.join("Cache").exists());
    assert_eq!(names(&default.join("Sessions")), ["Session_1", "Tabs_1"]);
    // Component lists are not traces.
    assert!(folder.join("CaptchaProviders/list.txt").exists());
    assert!(default.join("Bookmarks").exists());
    let again = reset(&folder, &options);
    assert!(again.clean && again.steps == 0);
}

fn snapshot(top: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    walk::walk_all(top, true, &mut |folder| {
        found.extend(folder.files.iter().map(|name| {
            let path = folder.path.join(name);
            let data = fs::read(&path).unwrap();
            (path, data)
        }));
        Ok(())
    })
    .unwrap();
    found
}

#[test]
fn a_dry_run_changes_nothing_and_is_never_clean() {
    let (_keep, base) = private_folder();
    let (folder, _) = chromium_profile(&base);
    let before = snapshot(&folder);
    let report = reset(&folder, &ResetOptions { dry_run: true, ..sites(&["npmjs.com"]) });
    assert!(!report.clean && !report.ok && report.left > 0 && report.steps > 0);
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn vendors_are_chosen_apart_from_the_sites() {
    let (_keep, base) = private_folder();
    let (folder, default) = chromium_profile(&base);
    reset(&folder, &only(&["npmjs.com"]));
    // Without the DataDome vendor its marker under github.com stays.
    let left = live(&default.join("Local Storage/leveldb"));
    assert!(left.contains_key(b"_https://github.com\0\x01ddSession_datadome".as_slice()));
    let text = |items: &[&str]| items.iter().map(|item| (*item).to_owned()).collect::<Vec<String>>();
    assert!(site_patterns(&[], Some(&text(&["akamai"]))).unwrap().contains(&"_abck".to_owned()));
    let refused = |sites: &[&str], vendors: &[&str]| {
        site_patterns(&text(sites), Some(&text(vendors))).unwrap_err().to_string()
    };
    let not_a_site = "site must be a registrable domain such as example.com, not ";
    assert_eq!(refused(&[" COM."], &[]), format!("{not_a_site}'com'"));
    assert_eq!(refused(&["it's.\u{e9}\n"], &[]), format!("{not_a_site}\"it's.\u{e9}\""));
    assert_eq!(refused(&[], &["fastly"]), "nothing to remove: give a site or a vendor");
    assert_eq!(
        refused(&["npmjs.com"], &["no\npe"]),
        "unknown vendor 'no\\npe'; use one of ['datadome', 'cloudflare', 'turnstile', 'human', 'akamai', 'kasada', \
         'arkose', 'recaptcha', 'hcaptcha', 'imperva', 'aws_waf', 'fastly', 'site_own', 'other']"
    );
}

#[test]
fn an_old_store_that_was_left_is_put_back() {
    let (_keep, base) = private_folder();
    let (folder, default) = chromium_profile(&base);
    let local = default.join("Local Storage/leveldb");
    fs::rename(&local, local.with_file_name("leveldb.akdbx-old")).unwrap();
    assert!(reset(&folder, &sites(&["npmjs.com"])).clean);
    assert!(live(&local).contains_key(b"_https://example.org\0\x01lang".as_slice()));
}

#[test]
fn a_profile_of_a_running_browser_is_refused() {
    let (_keep, base) = private_folder();
    let (folder, default) = chromium_profile(&base);
    let host = rustix::system::uname().nodename().to_str().unwrap().to_owned();
    let lock = folder.join("SingletonLock");
    let options = sites(&["npmjs.com"]);
    let forced = ResetOptions { force_unlocked: true, ..options.clone() };
    symlink(format!("{host}-{}", std::process::id()), &lock).unwrap();
    let running =
        format!("SingletonLock names a running process (pid {}); stop the browser first", std::process::id());
    let (report, records) = reset_with_records(&folder, &forced);
    assert!(!report.ok && report.error.as_deref() == Some(running.as_str()));
    assert_eq!(records, [json!({"ok": false, "error": running})]);
    // The user-data folder above a profile folder holds the lock.
    assert_eq!(reset(&default, &options).error.as_deref(), Some(running.as_str()));
    assert!(default.join("Cache").exists());
    fs::remove_file(&lock).unwrap();
    symlink("otherhost-1", &lock).unwrap();
    assert_eq!(
        reset(&folder, &options).error.as_deref(),
        Some("SingletonLock names another host; stop the browser, or force if it is stopped")
    );
    assert!(reset(&folder, &forced).ok);
}

fn mozlz4(text: &str) -> Vec<u8> {
    mozlz4_compress(text.as_bytes())
}

fn firefox_profile(base: &Path) -> (PathBuf, PathBuf) {
    let folder = base.join("ff");
    write(&folder.join("times.json"), r#"{"created": 1}"#);
    write(
        &folder.join("prefs.js"),
        "user_pref(\"a.b\", 1);\nuser_pref(\"browser.startup.homepage\", \"https://www.npmjs.com\");\n",
    );
    write(&folder.join("SiteSecurityServiceState.txt"), "npmjs.com:HSTS\t0\t1\nexample.org:HSTS\t0\t1\n");
    database(
        &folder.join("cookies.sqlite"),
        "CREATE TABLE moz_cookies (id INTEGER, host TEXT, name TEXT, value TEXT);
         INSERT INTO moz_cookies VALUES (1, '.npmjs.com', 'sid', 'a'), (2, '.github.com', '_pxhd', 'b'),
             (3, '.example.org', 'x', 'c')",
    );
    database(
        &folder.join("places.sqlite"),
        "CREATE TABLE moz_places (id INTEGER, url TEXT);
         INSERT INTO moz_places VALUES (1, 'https://www.npmjs.com/'), (2, 'https://example.org/')",
    );
    let storage = folder.join("storage/default");
    write(&storage.join("https+++www.npmjs.com/ls/data.sqlite"), "");
    database(
        &storage.join("https+++example.org/ls/data.sqlite"),
        "CREATE TABLE data (key TEXT, value TEXT); INSERT INTO data VALUES ('k', 'v')",
    );
    database(
        &storage.join("https+++github.com/idb/1234abc.sqlite"),
        "CREATE TABLE object_data (key BLOB, data BLOB);
         INSERT INTO object_data VALUES (x'6b', CAST('perimeterx state' AS BLOB))",
    );
    write(
        &folder.join("sessionstore-backups/recovery.jsonlz4"),
        mozlz4(r#"{"windows": [{"tabs": [{"url": "https://www.npmjs.com/"}]}]}"#),
    );
    write(
        &folder.join("search.json.mozlz4"),
        mozlz4(
            r#"{"engines": [{"url": "https://www.npmjs.com/search"}, {"url": "https://example.org/?q="}]}"#,
        ),
    );
    write(&folder.join("addonStartup.json.lz4"), mozlz4(r#"{"app-system-defaults": {}}"#));
    write(
        &folder.join("xulstore.json"),
        r#"{"https://www.npmjs.com/": {"w": 1}, "chrome://browser": {"w": 2}}"#,
    );
    let cache = base.join("cache/ff");
    write(&cache.join("cache2/entries/ABCDEF"), ":https://www.npmjs.com/");
    (folder, cache)
}

#[test]
fn a_firefox_reset_keeps_the_users_records() {
    let (_keep, base) = private_folder();
    let (folder, cache) = firefox_profile(&base);
    let options = ResetOptions {
        vendors: Some(["datadome", "cloudflare", "human"].map(str::to_owned).to_vec()),
        extra_folders: vec![cache.clone()],
        ..sites(&["npmjs.com"])
    };
    let security = text(&folder.join("SiteSecurityServiceState.txt"));
    assert!(!scan_profile(&folder, &options, &mut |_| {}).unwrap().clean);
    let (report, records) = reset_with_records(&folder, &options);
    assert_eq!(paths_of(&records, "left"), BTreeSet::new());
    assert!(report.clean && report.browser == Browser::Firefox);
    // The settings (home page, add-on ids) are the user's.
    assert!(text(&folder.join("prefs.js")).contains("browser.startup.homepage"));
    // The transport state of every site is in one store of the browser.
    assert_eq!(text(&folder.join("SiteSecurityServiceState.txt")), security);
    assert_eq!(rows(&folder.join("cookies.sqlite"), "moz_cookies"), ["3|.example.org|x|c"]);
    // Bookmarks and history are the user's.
    assert_eq!(rows(&folder.join("places.sqlite"), "moz_places").len(), 2);
    assert_eq!(names(&folder.join("storage/default")), ["https+++example.org", "https+++github.com"]);
    assert!(folder.join("storage/default/https+++github.com/idb/1234abc.sqlite").exists());
    // Other tabs and windows are there too.
    assert!(folder.join("sessionstore-backups/recovery.jsonlz4").exists());
    let search = mozlz4_decompress(&fs::read(folder.join("search.json.mozlz4")).unwrap()).unwrap();
    let search: Value = serde_json::from_slice(&search).unwrap();
    assert_eq!(search["engines"].as_array().unwrap().len(), 2);
    assert!(folder.join("addonStartup.json.lz4").exists());
    assert!(text(&folder.join("xulstore.json")).contains("npmjs.com"));
    assert!(!cache.exists());
}

#[test]
fn firefox_accounts_and_addresses_stay() {
    let (_keep, base) = private_folder();
    let (folder, _) = firefox_profile(&base);
    let files = [
        ("autofill-profiles.json", r#"{"version": 1, "addresses": [{"email": "jo@yahoo.com"}]}"#),
        ("signedInUser.json", r#"{"accountData": {"email": "jo@yahoo.com"}}"#),
        ("prefs.js", r#"user_pref("extensions.webextensions.uuids", "{\"support@lastpass.com\":\"u1\"}");"#),
    ];
    for (name, data) in files {
        write(&folder.join(name), data);
    }
    let report = reset(&folder, &only(&["yahoo.com", "lastpass.com"]));
    assert!(report.clean, "{report:?}");
    for (name, data) in files {
        assert_eq!(text(&folder.join(name)), data);
    }
}

#[test]
fn firefox_service_worker_records_go_and_binary_state_stays() {
    let (_keep, base) = private_folder();
    let (folder, _) = firefox_profile(&base);
    let record = |site: &str| {
        format!("^userContextId=0\nhttps://www.{site}/\nhttps://www.{site}/sw.js\ntrue\n{{uuid}}\n0\n#\n")
    };
    let workers = folder.join("serviceworker.txt");
    write(&workers, format!("12\n{}{}", record("npmjs.com"), record("example.org")));
    write(&folder.join("SiteSecurityServiceState.bin"), format!("\0\x01{:\0<256}", "npmjs.com:HSTS"));
    write(&folder.join("AlternateServices.bin"), format!("\0\x01{:\0<256}", "example.org:h3"));
    let report = reset(&folder, &only(&["npmjs.com"]));
    assert!(report.clean, "{report:?}");
    assert_eq!(text(&workers), format!("12\n{}", record("example.org")));
    assert!(
        folder.join("SiteSecurityServiceState.bin").exists() && folder.join("AlternateServices.bin").exists()
    );
}

#[test]
fn a_part_of_another_domain_is_not_a_match() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    database(
        &default.join("Cookies"),
        "CREATE TABLE cookies (host_key TEXT, name TEXT);
         INSERT INTO cookies VALUES ('.x.com', 'a'), ('.netflix.com', 'b'), ('.dropbox.com', 'c')",
    );
    let other = default.join("IndexedDB/https_www.dropbox.com_0.indexeddb.leveldb");
    store(&other, &[(b"\0", b"files")], "idb_cmp1");
    assert!(reset(&folder, &only(&["x.com", "box.com"])).clean);
    assert_eq!(rows(&default.join("Cookies"), "cookies"), [".netflix.com|b", ".dropbox.com|c"]);
    assert!(other.is_dir());
}

#[test]
fn passwords_bookmarks_autofill_and_extensions_stay() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    database(
        &default.join("Login Data"),
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT);
         INSERT INTO logins VALUES ('https://github.com/', 'jo@outlook.com'), ('https://outlook.com/', 'jo')",
    );
    database(
        &default.join("Web Data"),
        "CREATE TABLE autofill (name TEXT, value TEXT); INSERT INTO autofill VALUES ('email', 'jo@outlook.com')",
    );
    let bookmarks =
        r#"{"roots": {"bar": {"name": "outlook.com things", "children": ["https://outlook.com/"]}}}"#;
    write(&default.join("Bookmarks"), bookmarks);
    let extension = default.join("Extensions/abc/1.0/manifest.json");
    write(&extension, r#"{"content_scripts": [{"matches": ["https://outlook.com/*"]}]}"#);
    database(
        &default.join("Cookies"),
        "CREATE TABLE cookies (host_key TEXT); INSERT INTO cookies VALUES ('.outlook.com'), ('.example.org')",
    );
    let report = reset(&folder, &only(&["outlook.com"]));
    assert!(report.clean && report.kept >= 4);
    assert_eq!(
        rows(&default.join("Login Data"), "logins"),
        ["https://github.com/|jo@outlook.com", "https://outlook.com/|jo"]
    );
    assert_eq!(rows(&default.join("Web Data"), "autofill"), ["email|jo@outlook.com"]);
    assert_eq!(text(&default.join("Bookmarks")), bookmarks);
    assert!(text(&extension).contains("outlook.com"));
    assert_eq!(rows(&default.join("Cookies"), "cookies"), [".example.org"]);
}

#[test]
fn a_value_of_another_origin_that_mentions_the_site_stays() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let local = default.join("Local Storage/leveldb");
    let others: [(&[u8], &[u8]); 2] = [
        (b"_https://notes.example\0\x01draft", b"\x01see https://www.npmjs.com/package/x"),
        (b"_https://notes.example\0\x01dd", b"\x01captcha-delivery.com token"),
    ];
    store(&local, &[(b"_https://www.npmjs.com\0\x01k", b"\x01a"), others[0], others[1]], BYTEWISE);
    let report = reset(&folder, &sites(&["npmjs.com"]));
    assert!(report.clean && report.kept == 1);
    assert_eq!(live(&local), items(&others));
    assert!(reset(&folder, &only(&["npmjs.com"])).clean);
}

#[test]
fn several_chromium_profiles_need_a_choice() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let cookies = |name: &str| folder.join(name).join("Cookies");
    for name in ["Default", "Profile 1"] {
        database(
            &cookies(name),
            "CREATE TABLE cookies (host_key TEXT); INSERT INTO cookies VALUES ('.npmjs.com')",
        );
    }
    let choose = |name: &str| ResetOptions { profile_directory: Some(name.into()), ..sites(&["npmjs.com"]) };
    assert_eq!(
        refusal(&folder, &sites(&["npmjs.com"])),
        "this user-data folder holds several profiles ['Default', 'Profile 1']: name the one the attempt used with \
         --profile-directory, so the others are not changed"
    );
    assert_eq!(
        refusal(&folder, &choose("Profile 9")),
        "no profile folder 'Profile 9'; this user-data folder holds ['Default', 'Profile 1']"
    );
    write(&default.join("Preferences"), "{}");
    assert_eq!(
        refusal(&default, &choose("Default")),
        format!("{} holds no profile folders", default.display())
    );
    assert_eq!(
        refusal(&base.join("none"), &choose("x")),
        format!("{} is not a folder", base.join("none").display())
    );
    let inside = ResetOptions { extra_folders: vec![base.clone()], ..choose("Default") };
    assert_eq!(refusal(&folder, &inside), "an extra folder must not hold the profile");
    let (report, records) = reset_with_records(&folder, &choose("Profile 1"));
    assert!(report.clean);
    assert_eq!(records[0]["profile_directory"], "Profile 1");
    assert_eq!(rows(&cookies("Profile 1"), "cookies"), [""; 0]);
    assert_eq!(rows(&cookies("Default"), "cookies"), [".npmjs.com"]);
}

#[test]
fn an_interrupted_rebuild_keeps_the_nested_store() {
    let (_keep, base) = private_folder();
    let (folder, default) = chromium_profile(&base);
    let shared = default.join("shared_proto_db");
    let options = sites(&["npmjs.com"]);
    let report = reset_with(&folder, &options, &mut |_| {}, |from, to| {
        if name_of(from) == "shared_proto_db.akdbx-new" && name_of(to) == "shared_proto_db" {
            return Err(io::Error::other("power cut"));
        }
        fs::rename(from, to)
    });
    report.unwrap();
    assert!(!shared.exists() && default.join("shared_proto_db.akdbx-old/metadata").is_dir());
    assert!(reset(&folder, &options).clean);
    assert_eq!(live(&shared.join("metadata")), items(&[(b"m", b"nested store")]));
}

#[test]
fn settings_extensions_and_downloads_stay() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let local_state = r#"{"profile": {"info_cache": {"Default": {"user_name": "jo@outlook.com"}}}}"#;
    write(&folder.join("Local State"), local_state);
    let mut preferences = json!({
        "session": {"startup_urls": ["https://outlook.com/"]},
        "homepage": "https://outlook.com/",
        "extensions": {"settings": {"abc": {"granted_permissions": ["https://outlook.com/*"]}}},
        "profile": {"content_settings": {"exceptions": {"cookies": {
            "https://outlook.com:443,*": {"setting": 1}, "https://example.org:443,*": {"setting": 1}}}}},
    });
    write(&default.join("Preferences"), json::spaced(&preferences));
    let secure = r#"{"extensions": {"settings": {"abc": ["https://outlook.com/*"]}}}"#;
    write(&default.join("Secure Preferences"), secure);
    let history = default.join("History");
    database(
        &history,
        "CREATE TABLE urls (url TEXT);
         INSERT INTO urls VALUES ('https://outlook.com/mail'), ('https://example.org/');
         CREATE TABLE downloads (id INTEGER, tab_url TEXT, target_path TEXT);
         CREATE TABLE downloads_url_chains (id INTEGER, url TEXT);
         INSERT INTO downloads VALUES (1, 'https://outlook.com/mail', '/home/jo/report.pdf');
         INSERT INTO downloads_url_chains VALUES (1, 'https://attachments.outlook.com/x')",
    );
    let workers = default.join("Service Worker");
    write(&workers.join("ScriptCache/abc_0"), r#"importScripts("https://outlook.com/sw.js")"#);
    store(
        &workers.join("Database"),
        &[(b"REG:https://outlook.com/", b"1"), (b"REG:https://example.org/", b"2")],
        BYTEWISE,
    );
    let report = reset(&folder, &only(&["outlook.com"]));
    assert!(report.clean, "{report:?}");
    assert_eq!(text(&folder.join("Local State")), local_state);
    assert_eq!(text(&default.join("Secure Preferences")), secure);
    preferences["profile"]["content_settings"]["exceptions"]["cookies"] =
        json!({"https://example.org:443,*": {"setting": 1}});
    assert_eq!(json_file(&default.join("Preferences")), preferences);
    assert_eq!(rows(&history, "urls"), ["https://example.org/"]);
    assert_eq!(rows(&history, "downloads"), ["1|https://outlook.com/mail|/home/jo/report.pdf"]);
    assert_eq!(rows(&history, "downloads_url_chains"), ["1|https://attachments.outlook.com/x"]);
    // Only the site's registration keys go; other registrations and the scripts stay.
    assert!(workers.join("ScriptCache/abc_0").exists());
    assert_eq!(live(&workers.join("Database")), items(&[(b"REG:https://example.org/", b"2")]));
}

#[test]
fn storage_in_sqlite_keeps_the_values_of_other_origins() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let path = default.join("LocalStorage");
    // The tables of Chrome for Testing 153.
    database(
        &path,
        "CREATE TABLE maps(row_id INTEGER PRIMARY KEY AUTOINCREMENT,storage_key BLOB NOT NULL,
             last_accessed INTEGER,last_modified INTEGER,total_size INTEGER);
         CREATE TABLE map_entries(map_id INTEGER NOT NULL,value_compression_type INTEGER NOT NULL,
             key BLOB NOT NULL,value BLOB NOT NULL,PRIMARY KEY(map_id, key)) WITHOUT ROWID;
         INSERT INTO maps VALUES (1, CAST('https://www.wikipedia.org/' AS BLOB), 0, 0, 0),
             (2, CAST('http://notes.localhost/' AS BLOB), 0, 0, 0);
         INSERT INTO map_entries VALUES (1, 0, CAST('_k' AS BLOB), CAST('_v' AS BLOB)),
             (2, 0, CAST('_draft' AS BLOB), CAST('_read https://www.wikipedia.org/wiki/LevelDB' AS BLOB)),
             (2, 0, CAST('_plain' AS BLOB), CAST('_buy milk' AS BLOB)),
             (2, 0, CAST('_ddSession_datadome' AS BLOB), CAST('_x' AS BLOB))",
    );
    let report = reset(&folder, &sites(&["wikipedia.org"]));
    assert!(report.clean && report.kept == 1, "{report:?}");
    assert_eq!(rows(&path, "maps"), ["2|http://notes.localhost/|0|0|0"]);
    assert_eq!(
        rows(&path, "map_entries"),
        ["2|0|_draft|_read https://www.wikipedia.org/wiki/LevelDB", "2|0|_plain|_buy milk"]
    );
}

#[test]
fn a_bucket_id_cannot_lead_out_of_its_folder() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let outside = base.join("outside");
    write(&outside.join("data"), "a");
    write(&default.join("Kept/data"), "b");
    database(
        &default.join("WebStorage/QuotaManager"),
        &format!(
            "CREATE TABLE buckets (id TEXT, storage_key TEXT);
             INSERT INTO buckets VALUES ('../Kept', 'https://www.npmjs.com/'), ('', 'https://www.npmjs.com/'),
             ('.', 'https://www.npmjs.com/'), ('..', 'https://www.npmjs.com/'), ('{}', 'https://www.npmjs.com/')",
            outside.display()
        ),
    );
    reset(&folder, &sites(&["npmjs.com"]));
    assert_eq!(names(&default.join("WebStorage")), ["QuotaManager"]);
    assert!(outside.join("data").exists() && default.join("Kept/data").exists());
}

#[test]
fn storage_buckets_and_file_systems_of_the_site_go() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let storage = default.join("WebStorage");
    database(
        &storage.join("QuotaManager"),
        "CREATE TABLE buckets (id INTEGER, storage_key TEXT);
         INSERT INTO buckets VALUES (7, 'https://www.npmjs.com/'), (8, 'https://example.org/')",
    );
    write(&storage.join("7/data"), "a");
    write(&storage.join("8/data"), "b");
    let systems = default.join("File System");
    let keys: [(&[u8], &[u8]); 4] = [
        (b"ORIGIN:https_www.npmjs.com_0", b"000"),
        (b"ORIGIN:https_api.npmjs.com_0", b".."),
        (b"ORIGIN:https_example.org_0", b"001"),
        (b"LAST_PATH", b"001"),
    ];
    store(&systems.join("Origins"), &keys, BYTEWISE);
    write(&systems.join("000/t/file"), "a");
    write(&systems.join("001/t/file"), "b");
    let report = reset(&folder, &sites(&["npmjs.com"]));
    assert!(report.clean, "{report:?}");
    assert_eq!(names(&storage), ["8", "QuotaManager"]);
    assert_eq!(rows(&storage.join("QuotaManager"), "buckets"), ["8|https://example.org/"]);
    assert_eq!(names(&systems), ["001", "Origins"]);
    assert_eq!(live(&systems.join("Origins")), items(&keys[2..]));
}

#[test]
fn other_sqlite_stores_such_as_collections_stay() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let collections = default.join("Collections/collectionsSQLite");
    database(
        &collections,
        "CREATE TABLE items (id TEXT, source TEXT); INSERT INTO items VALUES ('1', 'https://www.npmjs.com/')",
    );
    let cookies = default.join("Cookies");
    database(&cookies, "CREATE TABLE cookies (host_key TEXT); INSERT INTO cookies VALUES ('.npmjs.com')");
    let report = reset(&folder, &only(&["npmjs.com"]));
    assert!(report.clean && report.kept == 1);
    assert_eq!(rows(&collections, "items"), ["1|https://www.npmjs.com/"]);
    assert_eq!(rows(&cookies, "cookies"), [""; 0]);
}

#[test]
fn an_incomplete_scan_is_never_clean() {
    if crate::runtime::own_uid() == 0 {
        // Every file can be read.
        return;
    }
    for (name, is_folder) in [("store", false), ("store", true), ("logins.json", false)] {
        let (_keep, base) = private_folder();
        write(&base.join("prefs.js"), "");
        let target = base.join(name);
        if is_folder {
            fs::create_dir(&target).unwrap();
        } else {
            write(&target, "example.com");
        }
        fs::set_permissions(&target, fs::Permissions::from_mode(0o000)).unwrap();
        let mut records = Vec::new();
        let report = scan_profile(&base, &only(&["example.com"]), &mut |record| records.push(record.clone()));
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        let report = report.unwrap();
        assert!(!report.ok && !report.clean);
        assert!(records.contains(&json!({"step": "left", "path": name, "read_error": "PermissionError"})));
    }
}

#[test]
fn a_damaged_store_ends_the_run() {
    let (_keep, base) = private_folder();
    let (folder, default) = small_profile(&base);
    let local = default.join("Local Storage/leveldb");
    store(&local, &[(b"a", b"b")], BYTEWISE);
    // The index block has one entry, and the place of its data block is empty.
    let mut table = vec![0; 3 + 4];
    let mut footer = vec![0, 0, 0, table.len() as u8];
    footer.resize(40, 0);
    footer.extend(0xdb47_7524_8b80_fb57_u64.to_le_bytes());
    table.extend([0; 5]);
    table.extend(footer);
    write(&local.join("000009.ldb"), table);
    assert!(matches!(scan_profile(&folder, &sites(&["npmjs.com"]), &mut |_| {}), Err(ResetError::Damaged)));
}
