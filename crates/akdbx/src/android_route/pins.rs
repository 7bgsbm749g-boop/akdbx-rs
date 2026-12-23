//! Pins of a device's fields: what the focused app shows, and which login may fill it.

use super::adb::{Adb, Answer, PeerCheck, Request};
use super::answers::{Context, Field, is_node_id};
use super::asset_links::{self, Fetch, asset_link_allows};
use super::config::managed_unsupported;
use super::devtools::{self, Handshake, PageConnection, PageFields, PageScripts};
use super::webview::{Limits, SEVERAL_PAGES_NOTE, Shown, WEBVIEW_NOT_LINKED, is_page_key};
use super::*;
use crate::android_lifecycle::{self, Power};
use crate::clock::Clock;
use crate::random;
use indexmap::IndexMap;
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

const MAX_PINS: usize = 64;
const MAX_FIELDS: usize = 64;
const DEVICE_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const DEVICE_LIST_BUDGET: Duration = Duration::from_secs(150);
/// The time that a push of the helper and a second probe can take.
const INSTALL_BUDGET: Duration = Duration::from_secs(100);

const NOT_IN_TAB: &str = "Chrome is not in a tab or Custom Tab, or is not signed by Google";
const SIGN_IN_ONLY: &str = "a web view inside an app takes only login, username, password and totp pins";
const INVALID_PAGE: &str = "invalid --page";

/// The advice for a login that the user did not approve for an app.
fn with_approval_advice(text: &str) -> String {
    format!(
        "{text}check android_app_approvals in \"akdbx search\" for this login, package and signer first. If missing, \
         use \"akdbx android approve-app\""
    )
}

/// What the route needs of other modules and of the network.
#[derive(Clone)]
pub struct Services {
    pub verify_peer: PeerCheck,
    pub handshake: Handshake,
    pub scripts: PageScripts,
    /// The purposes that a card pin and an identity pin accept.
    pub card_fields: &'static [&'static str],
    pub identity_fields: &'static [&'static str],
    /// Reads a site's Digital Asset Links file.
    pub fetch: Arc<Fetch>,
}

impl Services {
    pub fn new(
        verify_peer: PeerCheck,
        handshake: Handshake,
        scripts: PageScripts,
        card_fields: &'static [&'static str],
        identity_fields: &'static [&'static str],
    ) -> Self {
        Services {
            verify_peer,
            handshake,
            scripts,
            card_fields,
            identity_fields,
            fetch: Arc::new(asset_links::fetch),
        }
    }
}

/// The helper and the DevTools sockets of one device.
pub(super) trait DeviceLink: Send + Sync {
    fn helper(
        &self,
        request: &Request,
        install: bool,
        timeout: Duration,
        answer: Option<Answer<'_>>,
    ) -> Result<Object>;

    fn devtools(&self, socket: &str) -> Result<Box<dyn PageConnection>>;
}

struct AdbLink {
    adb: Adb,
    handshake: Handshake,
}

impl DeviceLink for AdbLink {
    fn helper(
        &self,
        request: &Request,
        install: bool,
        timeout: Duration,
        answer: Option<Answer<'_>>,
    ) -> Result<Object> {
        self.adb.helper(request, install, timeout, answer)
    }

    fn devtools(&self, socket: &str) -> Result<Box<dyn PageConnection>> {
        devtools::connect(&self.adb, socket, &self.handshake)
    }
}

type LinkFactory = Box<dyn Fn(&Device) -> Arc<dyn DeviceLink> + Send + Sync>;

/// A single-use pin of verified fields. Dropping it closes its page connection.
pub struct AndroidPin {
    pub mode: Mode,
    pub site: Site,
    pub source: Source,
    /// The card or identity detail that the field takes.
    pub purpose: Option<String>,
    pub app_proof: Option<AppProof>,
    pub(super) device: Device,
    pub(super) context: Context,
    pub(super) target: Target,
    pub(super) expires_at: f64,
}

/// The pinned fields, in fill order.
pub(super) enum Target {
    App(Vec<Field>),
    Page(PageFields),
}

impl Target {
    pub fn len(&self) -> usize {
        match self {
            Target::App(fields) => fields.len(),
            Target::Page(fields) => fields.len(),
        }
    }
}

impl fmt::Debug for AndroidPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AndroidPin")
            .field("mode", &self.mode)
            .field("site", &self.site)
            .finish_non_exhaustive()
    }
}

impl AndroidPin {
    pub fn is_page(&self) -> bool {
        matches!(self.target, Target::Page(_))
    }

    /// The name of the way in which a value reaches the pin.
    pub fn delivery(&self) -> &'static str {
        self.source.delivery()
    }

    /// Whether a login may fill the pin: it must have the pin's exact origin, or approve the exact app.
    ///
    /// `apps` has the package and signer of each app that the login approves. The page of a web view needs its
    /// origin and, unless that site's Digital Asset Links name the app, the user's approval of this app.
    pub fn check_entry(
        &self,
        origins: &[Origin],
        apps: &[(String, String)],
    ) -> std::result::Result<(), AndroidMismatch> {
        let approved = || {
            let app = (&self.context.package, &self.context.signer);
            apps.iter().any(|(package, signer)| (package, signer) == app)
        };
        let allowed = match &self.site {
            Site::App { package, signer } => {
                self.source == Source::AppApproval
                    && *package == self.context.package
                    && *signer == self.context.signer
                    && approved()
            }
            Site::Web(origin) => {
                self.source != Source::AppApproval
                    && origin.secure
                    && origins.contains(origin)
                    && (self.source != Source::WebView
                        || self.app_proof == Some(AppProof::AssetLinks)
                        || approved())
            }
        };
        if allowed { Ok(()) } else { Err(AndroidMismatch) }
    }
}

/// The focused app that an approval names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusedApp {
    pub package: String,
    pub signer: String,
    pub label: String,
}

/// Android pins and fills for the broker.
pub struct AndroidTargets {
    config_path: Option<PathBuf>,
    pub(super) clock: Clock,
    pub(super) services: Services,
    pub(super) limits: Limits,
    links: LinkFactory,
    pins: Mutex<IndexMap<String, AndroidPin>>,
}

impl fmt::Debug for AndroidTargets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AndroidTargets").field("config_path", &self.config_path).finish_non_exhaustive()
    }
}

/// The facts of a new pin.
struct NewPin {
    mode: Mode,
    context: Context,
    target: Target,
    site: Site,
    source: Source,
    purpose: Option<String>,
    app_proof: Option<AppProof>,
}

/// A checked pin request.
struct PinRequest<'a> {
    request: &'a Object,
    mode: Mode,
    purpose: Option<&'a str>,
    app_site: Option<&'a str>,
    page: Option<&'a str>,
}

/// The value of an optional text; `null` counts as missing.
fn optional<'a>(request: &'a Object, key: &str) -> Option<&'a Value> {
    request.get(key).filter(|value| !value.is_null())
}

fn page_key_of(request: &Object) -> Result<Option<&str>> {
    match optional(request, "page") {
        Some(page) if !is_page_key(page) => refuse(INVALID_PAGE),
        page => Ok(page.and_then(Value::as_str)),
    }
}

fn into_object(value: Value) -> Object {
    if let Value::Object(object) = value { object } else { Object::new() }
}

impl AndroidTargets {
    pub fn new(config_path: Option<PathBuf>, clock: Clock, services: Services) -> Self {
        let (verify_peer, handshake) = (services.verify_peer.clone(), services.handshake.clone());
        let links: LinkFactory = Box::new(move |device| {
            let adb = Adb::new(device.clone(), verify_peer.clone());
            Arc::new(AdbLink { adb, handshake: handshake.clone() })
        });
        Self::with_links(config_path, clock, services, links)
    }

    pub(super) fn with_links(
        config_path: Option<PathBuf>,
        clock: Clock,
        services: Services,
        links: LinkFactory,
    ) -> Self {
        let limits = Limits::default();
        AndroidTargets { config_path, clock, services, limits, links, pins: Mutex::default() }
    }

    /// The configured devices. The file is read for each request: the operator can add a device without a restart of
    /// the broker, which would lock the vault.
    pub fn devices(&self) -> Result<IndexMap<String, Device>> {
        load_devices(self.config_path.as_deref())
    }

    pub fn configured(&self) -> bool {
        self.devices().is_ok_and(|devices| !devices.is_empty())
    }

    /// The Android fields of the broker's capabilities.
    pub fn capabilities(&self) -> Object {
        let devices = self.devices().unwrap_or_default();
        let mut result = capabilities(!devices.is_empty());
        let managed: Object = devices
            .values()
            .filter(|device| device.managed.is_some())
            .map(|device| {
                let state = android_lifecycle::state(device).name();
                (device.name.clone(), json!({"state": state, "unit": android_lifecycle::unit_name(device)}))
            })
            .collect();
        if !managed.is_empty() {
            result.insert("android_managed_devices".into(), Value::Object(managed));
        }
        result
    }

    pub(super) fn link(&self, device: &Device) -> Arc<dyn DeviceLink> {
        (self.links)(device)
    }

    pub(super) fn device(&self, request: &Object) -> Result<Device> {
        let mut devices = self.devices()?;
        let device = request.get("device").and_then(Value::as_str).and_then(|name| devices.swap_remove(name));
        let Some(device) = device else {
            devices.sort_keys();
            let names = devices.into_keys().collect::<Vec<_>>().join(", ");
            let names = if names.is_empty() { "none".to_owned() } else { names };
            return refuse(format!("unknown Android device; configured devices: {names}"));
        };
        match android_lifecycle::state(&device) {
            Power::External | Power::Awake => Ok(device),
            Power::Unsupported => managed_unsupported(),
            _ => refuse("managed Android device is asleep; use android wake on the broker host"),
        }
    }

    fn context(&self, link: &dyn DeviceLink) -> Result<Context> {
        let request = Request::new(json!({"op": "context"}));
        Context::of(&link.helper(&request, true, HELPER_TIMEOUT, None)?)
    }

    /// The configured devices, and whether each one answers.
    pub fn list_devices(&self, request: &Object) -> Result<Object> {
        if has_other_keys(request, &["action", "android_protocol"]) {
            return refuse("invalid Android device list request");
        }
        let until = Instant::now() + DEVICE_LIST_BUDGET;
        let list = self.devices()?.values().map(|device| self.listed(device, until)).collect::<Vec<_>>();
        Ok(into_object(json!({"ok": true, "devices": list})))
    }

    fn listed(&self, device: &Device, until: Instant) -> Value {
        let mut item = into_object(
            json!({"name": device.name, "serial": device.serial, "adb_server_port": device.port}),
        );
        let mut reachable = json!(false);
        let (mut speak_password, mut sdk) = (Value::Null, Value::Null);
        let power = android_lifecycle::state(device);
        if power != Power::External {
            item.insert("power_state".into(), json!(power.name()));
        }
        let left = until.saturating_duration_since(Instant::now());
        if matches!(power, Power::External | Power::Awake) {
            if left.is_zero() {
                reachable = Value::Null;
            } else {
                // Install the helper only while there is time for a push and a second probe.
                let probe = Request::new(json!({"op": "probe"}));
                let install = left >= INSTALL_BUDGET;
                if let Ok(probe) = self.link(device).helper(&probe, install, DEVICE_PROBE_TIMEOUT, None) {
                    let fact = |key: &str, kind: fn(&Value) -> bool| {
                        probe.get(key).filter(|value| kind(value)).cloned().unwrap_or_default()
                    };
                    reachable = json!(probe.get("ok") == Some(&json!(true)));
                    speak_password = fact("speak_password", Value::is_boolean);
                    sdk = fact("sdk", is_integer);
                }
            }
        }
        item.extend([
            ("reachable".to_owned(), reachable),
            ("speak_password".to_owned(), speak_password),
            ("sdk".to_owned(), sdk),
        ]);
        Value::Object(item)
    }

    // ----- inspect -----

    /// The focused app or page and its fields. It needs no vault and shows no page address.
    pub fn inspect(&self, request: &Object) -> Result<Object> {
        if has_other_keys(request, &["action", "device", "android_protocol", "page"]) {
            return refuse("invalid Android inspect request");
        }
        let key = page_key_of(request)?;
        let device = self.device(request)?;
        let link = self.link(&device);
        let ask = Request::new(json!({"op": "inspect", "wake": true}));
        let answer = link.helper(&ask, true, HELPER_TIMEOUT, None)?;
        let context = Context::of(&answer)?;
        let mut shown = into_object(json!({
            "ok": true,
            "device": device.name,
            "app": {
                "package": context.package,
                "activity": context.activity,
                "window_title": context.window_title,
                "debuggable": context.fact("debuggable"),
                "system_app": context.fact("system_app"),
                "signer_sha256": context.signer,
            },
            "speak_password": context.speak_password,
        }));
        if context.is_chrome() {
            if key.is_some() {
                return refuse("--page is for an app web view; Chrome shows one page");
            }
            let mut connection = link.devtools(devtools::CHROME_SOCKET)?;
            let (page, origin) =
                devtools::chrome_page(&mut *connection, context.address_bar.as_deref(), self.limits.attach)?;
            let fields = devtools::read_page_fields(&mut *connection, &page)?;
            shown.insert(
                "site".into(),
                json!({"origin": origin.to_string(), "source": Source::Chrome.name()}),
            );
            shown.insert("fields".into(), json!(fields));
            return Ok(shown);
        }
        let fields = Field::parse_all(answer.get("fields"), MAX_FIELDS)?;
        let is_webview = fields.iter().any(|field| field.web)
            && context.package != CHROME_PACKAGE
            && !context.is_sign_in_window();
        if key.is_some() {
            // One page's fields: the step after a list of several pages.
            if !is_webview {
                return refuse("--page is for an app web view page from android inspect");
            }
            let page = self.webview_page(&*link, &context, key)?.ok_or_else(|| {
                with_approval_advice("this app has no web view with a debugging connection; ")
            })?;
            return self.inspect_webview(shown, page, &context);
        }
        let mut unfocused = None;
        if is_webview {
            // Prove first: a web view with a debugging connection shows its page's real address.
            match self.webview_shown(&*link, &context) {
                Ok(None) => {}
                Ok(Some(Shown::Single(page))) => return self.inspect_webview(shown, *page, &context),
                Ok(Some(Shown::Several(pages))) => {
                    shown.insert("site".into(), Value::Null);
                    shown.insert("site_note".into(), json!(SEVERAL_PAGES_NOTE));
                    shown.insert("pages".into(), json!(pages));
                    return Ok(shown);
                }
                Err(AndroidError::Refused(message)) => unfocused = Some(message.into_owned()),
                Err(AndroidError::Failed) => return refuse(AndroidError::Failed),
            }
        }
        let (mut site, mut note) = self.app_site_note(&context, &fields)?;
        if unfocused.is_some() {
            // There is a debugging connection: the proof decides, once a field has the focus.
            (site, note) = (Value::Null, unfocused);
        }
        shown.insert("site".into(), site);
        if let Some(note) = note {
            shown.insert("site_note".into(), json!(note));
        }
        shown.insert("fields".into(), json!(fields.iter().map(Field::shown).collect::<Vec<_>>()));
        Ok(shown)
    }

    fn inspect_webview(
        &self,
        mut shown: Object,
        page: webview::OpenPage,
        context: &Context,
    ) -> Result<Object> {
        let webview::OpenPage { mut connection, page, origin, .. } = page;
        let proof = self.app_proof(&origin, context);
        let fields = devtools::read_page_fields(&mut *connection, &page)?;
        let site = json!({"origin": origin.to_string(), "source": Source::WebView.name(), "app_proof": proof.name()});
        shown.insert("site".into(), site);
        shown.insert("fields".into(), json!(fields));
        if proof == AppProof::Approval {
            shown.insert("site_note".into(), json!(WEBVIEW_NOT_LINKED));
        }
        Ok(shown)
    }

    /// The site of an app's fields without a site from the caller, and what to do next.
    fn app_site_note(&self, context: &Context, fields: &[Field]) -> Result<(Value, Option<String>)> {
        let web = fields.iter().find(|field| field.web);
        let first: Vec<&Field> = web.or(fields.first()).into_iter().collect();
        let site = if context.package == CHROME_PACKAGE {
            refuse(NOT_IN_TAB)
        } else {
            self.app_site(context, &first, None, None)
        };
        let (site, source) = match site {
            Ok(found) => found,
            Err(AndroidError::Refused(message)) => return Ok((Value::Null, Some(message.into_owned()))),
            Err(failed) => return Err(failed),
        };
        let note = match source {
            Source::GoogleSignIn => Some(
                "pin only the email here; use \"akdbx android google-sign-in\" for the password and code"
                    .to_owned(),
            ),
            Source::AppApproval => Some(with_approval_advice(
                "this web view's page site cannot be read; it fills only a login the user approved for this app: ",
            )),
            _ => None,
        };
        Ok((json!({"origin": site.to_string(), "source": source.name()}), note))
    }

    // ----- pin -----

    /// Decide the one HTTPS origin (or approved app) that these app fields may receive a credential for.
    fn app_site(
        &self,
        context: &Context,
        fields: &[&Field],
        app_site: Option<&str>,
        mode: Option<Mode>,
    ) -> Result<(Site, Source)> {
        if fields.iter().any(|field| field.in_frame) {
            return refuse("field is inside a frame; only fields of the top page are supported");
        }
        let signs_in = context.is_sign_in_window() && context.is_google();
        if app_site.is_none() && signs_in && fields.iter().all(|field| field.web) {
            return Ok((Site::Web(google_sign_in_origin()), Source::GoogleSignIn));
        }
        if fields.iter().any(|field| field.web) {
            // A web view shows no page address to accessibility: only a login that the user approved for this exact
            // app may go there.
            if app_site.is_some() {
                return refuse(
                    "--app-site is for native app fields; a web view takes a login the user approved for this app",
                );
            }
            if mode.is_some_and(|mode| !mode.signs_in()) {
                return refuse(SIGN_IN_ONLY);
            }
            let site = Site::App { package: context.package.clone(), signer: context.signer.clone() };
            return Ok((site, Source::AppApproval));
        }
        let app_site = app_site.ok_or(
            "app not verified for any site; give --app-site with the HTTPS site whose Digital Asset Links name this app",
        )?;
        let site = site_url::canonical_origin(app_site)
            .map_err(|_| "--app-site must be an exact HTTPS origin such as https://example.com")?;
        if !asset_link_allows(&site, &context.package, &context.signer, &*self.services.fetch) {
            return refuse("the site's Digital Asset Links do not name this app and signing certificate");
        }
        Ok((Site::Web(site), Source::AssetLinks))
    }

    fn checked_request<'a>(&self, request: &'a Object) -> Result<PinRequest<'a>> {
        const KEYS: [&str; 9] = [
            "action",
            "device",
            "mode",
            "field",
            "username_field",
            "app_site",
            "android_protocol",
            "purpose",
            "page",
        ];
        if has_other_keys(request, &KEYS) || !equals(request.get("android_protocol"), PROTOCOL) {
            return refuse("invalid Android pin request");
        }
        let page = page_key_of(request)?;
        let mode = request.get("mode").and_then(Value::as_str).and_then(Mode::parse);
        let mode = mode.ok_or("unsupported Android pin mode")?;
        let purpose = request.get("purpose").and_then(Value::as_str);
        let purposes = match mode {
            Mode::Card => Some(self.services.card_fields),
            Mode::Identity => Some(self.services.identity_fields),
            _ => None,
        };
        match purposes {
            Some(fields) if !purpose.is_some_and(|purpose| fields.contains(&purpose)) => {
                return refuse("select a supported field with --purpose");
            }
            None if request.contains_key("purpose") => {
                return refuse("--purpose requires card or identity mode");
            }
            _ => {}
        }
        if (mode == Mode::Login) != optional(request, "username_field").is_some() {
            return refuse("--username-field is required in login mode and only there");
        }
        let app_site = optional(request, "app_site");
        if app_site.is_some_and(|site| !site.is_string()) {
            return refuse("invalid --app-site");
        }
        Ok(PinRequest { request, mode, purpose, app_site: app_site.and_then(Value::as_str), page })
    }

    /// Pin the fields that a login may fill next. The answer names the exact site and holds the pin's token.
    pub fn pin(&self, request: &Object) -> Result<Object> {
        let wanted = self.checked_request(request)?;
        let mode = wanted.mode;
        let device = self.device(request)?;
        let link = self.link(&device);
        let context = self.context(&*link)?;
        if context.is_chrome() {
            if wanted.page.is_some() {
                return refuse("--page is for an app web view; Chrome chooses the page by its address bar");
            }
            return self.pin_chrome(&wanted, device, &*link, context);
        }
        if wanted.purpose == Some("tel-national") {
            return refuse("tel-national requires a Chrome page with the matching autocomplete token");
        }
        if context.package == CHROME_PACKAGE {
            return refuse(NOT_IN_TAB);
        }
        if context.is_sign_in_window() && context.is_google() && mode != Mode::Username {
            return refuse(GOOGLE_SECRETS_REFUSAL);
        }
        if mode == Mode::Read {
            return refuse("Android read pins require a focused Chrome page field");
        }
        let keys: &[&str] = if mode == Mode::Login { &["username_field", "field"] } else { &["field"] };
        let node_id = |key: &&str| request.get(*key).and_then(Value::as_str).filter(|id| is_node_id(id));
        let ids: Vec<_> = keys.iter().filter_map(node_id).collect();
        if ids.is_empty() {
            // CSS selectors from android inspect: a page of a web view, read over its debugging connection.
            return self.pin_webview(&wanted, device, &*link, &context);
        }
        if wanted.page.is_some() {
            return refuse(
                "--page is for an app web view; these are app accessibility fields from android inspect",
            );
        }
        if ids.len() != keys.len() || ids.first() == ids.get(1) {
            return refuse("app fields are the field values from android inspect");
        }
        let (context, fields) = self.checked_fields(&*link, &ids, mode)?;
        let shown: Vec<_> = fields.iter().collect();
        let (site, source) = self.app_site(&context, &shown, wanted.app_site, Some(mode))?;
        if source == Source::AppApproval {
            self.refuse_readable_webview(&*link, &context)?;
        }
        if source == Source::GoogleSignIn && mode != Mode::Username {
            // The sign-in web view shows no page address: a work account can move it to another site. Only the
            // one-run sign-in may fill secrets.
            return refuse(GOOGLE_SECRETS_REFUSAL);
        }
        let purpose = wanted.purpose.map(str::to_owned);
        let target = Target::App(fields);
        Ok(self.store(device, NewPin { mode, context, target, site, source, purpose, app_proof: None }))
    }

    /// The fields with these IDs, when each one can take its value.
    fn checked_fields(
        &self,
        link: &dyn DeviceLink,
        ids: &[&str],
        mode: Mode,
    ) -> Result<(Context, Vec<Field>)> {
        let ask = Request::new(json!({"op": "check", "node_ids": ids, "wake": true}));
        let answer = link.helper(&ask, true, HELPER_TIMEOUT, None)?;
        let context = Context::of(&answer)?;
        if context.package == CHROME_PACKAGE {
            return refuse("the focused app changed; inspect again");
        }
        let fields = Field::parse_all(answer.get("fields"), ids.len())?;
        if !fields.iter().map(|field| field.node_id.as_str()).eq(ids.iter().copied()) {
            return refuse(MALFORMED);
        }
        if context.speak_password {
            return refuse(SPEAK_PASSWORD_REFUSAL);
        }
        if !fields.iter().all(|field| field.package == context.package && field.enabled && field.visible) {
            return refuse("field is not an enabled, visible field of the focused app");
        }
        let roles: &[Option<bool>] = match mode {
            Mode::Login => &[Some(false), Some(true)],
            Mode::Username | Mode::Identity => &[Some(false)],
            Mode::Password => &[Some(true)],
            _ => &[None],
        };
        for (field, role) in fields.iter().zip(roles) {
            match role {
                Some(true) if !field.password => return refuse("password value needs a password field"),
                Some(false) if field.password => {
                    return refuse("this mode needs a field that is not a password field");
                }
                _ => {}
            }
        }
        if fields.iter().any(|field| field.web != fields[0].web) {
            return refuse("login fields must both be web fields or both be app fields");
        }
        Ok((context, fields))
    }

    /// Pin fields of the Chrome page: DevTools reads and focuses them, and the helper types the check.
    fn pin_chrome(
        &self,
        wanted: &PinRequest<'_>,
        device: Device,
        link: &dyn DeviceLink,
        context: Context,
    ) -> Result<Object> {
        let selectors = devtools::selectors(wanted.request, wanted.mode)?;
        if wanted.app_site.is_some() {
            return refuse("--app-site is for apps; a Chrome page is verified by its own origin");
        }
        if context.address_bar.is_none() {
            return refuse("Chrome's address bar is not shown; scroll up so it shows, then pin again");
        }
        let mut connection = link.devtools(devtools::CHROME_SOCKET)?;
        let (page, origin) =
            devtools::chrome_page(&mut *connection, context.address_bar.as_deref(), self.limits.attach)?;
        self.pin_page(
            wanted,
            device,
            webview::OpenPage { connection, page, origin, context },
            &selectors,
            None,
        )
    }

    /// Pin fields of a web view's page, read and proven over its DevTools socket.
    fn pin_webview(
        &self,
        wanted: &PinRequest<'_>,
        device: Device,
        link: &dyn DeviceLink,
        context: &Context,
    ) -> Result<Object> {
        if !wanted.mode.signs_in() {
            return refuse(SIGN_IN_ONLY);
        }
        if wanted.app_site.is_some() {
            return refuse(
                "--app-site is for native app fields; a web view page is verified by its own origin",
            );
        }
        let selectors = devtools::selectors(wanted.request, wanted.mode)?;
        let page = self.webview_page(link, context, wanted.page)?.ok_or_else(|| {
            with_approval_advice(
                "app fields are the field values from android inspect: this app has no web view with a debugging \
                 connection, so its page's site cannot be read; ",
            )
        })?;
        let proof = self.app_proof(&page.origin, &page.context);
        self.pin_page(wanted, device, page, &selectors, Some(proof))
    }

    fn pin_page(
        &self,
        wanted: &PinRequest<'_>,
        device: Device,
        page: webview::OpenPage,
        selectors: &[&str],
        app_proof: Option<AppProof>,
    ) -> Result<Object> {
        let webview::OpenPage { connection, page, origin, context } = page;
        let scripts = &self.services.scripts;
        let fields = PageFields::pin(connection, scripts, &page, wanted.mode, selectors, wanted.purpose)?;
        let pin = NewPin {
            mode: wanted.mode,
            context,
            target: Target::Page(fields),
            site: Site::Web(origin),
            source: if app_proof.is_some() { Source::WebView } else { Source::Chrome },
            purpose: wanted.purpose.map(str::to_owned),
            app_proof,
        };
        Ok(self.store(device, pin))
    }

    fn store(&self, device: Device, new: NewPin) -> Object {
        let token = random::hex(32);
        let mut answer = into_object(json!({
            "ok": true,
            "target": token,
            "expires_in": PIN_TTL as u64,
            "android_delivery": new.source.delivery(),
            "mode": new.mode.name(),
            "origin": new.site.to_string(),
            "site_source": new.source.name(),
            "package": new.context.package,
        }));
        if let Some(proof) = new.app_proof {
            answer.insert("app_proof".into(), json!(proof.name()));
            if proof == AppProof::Approval {
                answer.insert("site_note".into(), json!(WEBVIEW_NOT_LINKED));
            }
        }
        let NewPin { mode, context, target, site, source, purpose, app_proof } = new;
        let expires_at = self.clock.now() + PIN_TTL;
        let pin = AndroidPin { mode, site, source, purpose, app_proof, device, context, target, expires_at };
        // An old pin can wait for its page while it closes, so it ends outside the lock.
        let mut old: Vec<AndroidPin> = Vec::new();
        let mut pins = self.pins.lock();
        let now = self.clock.now();
        let ended: Vec<_> =
            pins.iter().filter(|(_, pin)| pin.expires_at <= now).map(|(key, _)| key.clone()).collect();
        old.extend(ended.iter().filter_map(|key| pins.shift_remove(key)));
        if pins.len() >= MAX_PINS {
            old.extend(pins.shift_remove_index(0).map(|(_, pin)| pin));
        }
        pins.insert(token, pin);
        drop(pins);
        drop(old);
        answer
    }

    /// Forget all pins, as when the vault locks.
    pub fn clear(&self) {
        let pins = std::mem::take(&mut *self.pins.lock());
        drop(pins);
    }

    /// Take a pin out for its one use. `None` when the token is not one of this route.
    pub fn take(&self, token: &str) -> std::result::Result<Option<AndroidPin>, TargetError> {
        let pin = self.pins.lock().shift_remove(token);
        match pin {
            Some(pin) if pin.expires_at <= self.clock.now() => Err(TargetError::Unavailable),
            pin => Ok(pin),
        }
    }

    /// The focused app that an approval names: its package, current signing certificate and a label.
    ///
    /// Refuses Chrome (its pages prove their own site), Google's account sign-in, and a device that lets
    /// accessibility services speak passwords.
    pub fn focused_app(&self, request: &Object) -> Result<FocusedApp> {
        if !equals(request.get("android_protocol"), PROTOCOL) {
            return refuse("invalid Android app approval request");
        }
        let device = self.device(request)?;
        let context = self.context(&*self.link(&device))?;
        if context.package == CHROME_PACKAGE {
            return refuse("Chrome pages are verified by their own site; no approval is needed");
        }
        if context.package == GMS_PACKAGE {
            return refuse(GOOGLE_SECRETS_REFUSAL);
        }
        if context.speak_password {
            return refuse(SPEAK_PASSWORD_REFUSAL);
        }
        let Context { package, signer, window_title, .. } = context;
        let title = window_title.filter(|title| !crate::text::strip(title).is_empty());
        Ok(FocusedApp { label: title.unwrap_or_else(|| package.clone()), package, signer })
    }
}
