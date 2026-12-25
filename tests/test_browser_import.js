/* Node tests use synthetic QR pixels and mocked Chrome/DOM APIs only. */
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const fixture = require("./synthetic_qr.json");
const root = path.join(__dirname, "../crates/akdbx/assets");
const jsQR = require(path.join(root, "import_assets/jsQR.js"));
const {captureSetup} = require(path.join(root, "browser_extension/popup.js"));

function pixels() {
  const scale = 4, width = fixture.rows.length * scale;
  const data = new Uint8ClampedArray(width * width * 4);
  for (let y = 0; y < width; y++) for (let x = 0; x < width; x++) {
    const i = (y * width + x) * 4;
    const value = fixture.rows[Math.floor(y / scale)][Math.floor(x / scale)] === "1" ? 0 : 255;
    data[i] = data[i+1] = data[i+2] = value; data[i+3] = 255;
  }
  return {data, width, height: width};
}

test("vendored decoder reads independent synthetic QR matrix", () => {
  const p = pixels();
  assert.equal(jsQR(p.data, p.width, p.height).data, fixture.uri);
  assert.equal(jsQR(new Uint8ClampedArray(p.data.length), p.width, p.height), null);
});

test("capture finds one QR, wipes pixel buffer, and rejects ambiguity", () => {
  const p = pixels();
  global.jsQR = jsQR;
  let links = [];
  global.document = {
    querySelectorAll: selector => selector === "canvas,img" ? [{width:p.width,height:p.height}] : links,
    createElement: () => ({getContext: () => ({drawImage() {},getImageData: () => p})})
  };
  try {
    assert.deepEqual(captureSetup(), {ok:true,payloads:[fixture.uri]});
    assert.ok(p.data.every(x => x === 0));
    links = [fixture.uri, fixture.uri.replace("synthetic-account", "second")].map(uri => ({tagName:"A",getAttribute:()=>uri}));
    assert.deepEqual(captureSetup(), {ok:false});
  } finally { delete global.document; delete global.jsQR; }
});

test("capture has no screenshot fallback for a tainted canvas", () => {
  global.document = {querySelectorAll:selector => selector === "canvas,img" ? [{width:200,height:200}] : [],
    createElement:()=>({getContext:()=>({drawImage(){throw new Error("synthetic taint");}})})};
  try { assert.deepEqual(captureSetup(),{ok:false}); }
  finally { delete global.document; }
});

test("capture skips a readable cross-origin image and a CORS redirect candidate", () => {
  global.location = new URL("https://example.test/setup");
  const images = [
    {currentSrc: "https://other.test/qr.png"},
    {currentSrc: "https://example.test/redirect.png", crossOrigin: "anonymous"}
  ].map(img => ({...img, tagName: "IMG", width: 200, height: 200}));
  let canvases = 0;
  global.document = {querySelectorAll: selector => selector === "canvas,img" ? images : [],
    createElement: () => { canvases++; return {}; }};
  try {
    assert.deepEqual(captureSetup(), {ok:false});
    assert.equal(canvases, 0);
  } finally { delete global.document; delete global.location; }
});

function popup({url="https://example.test/setup", changed=false, documentChanged=false, receipt={ok:true,state:"awaiting-private-confirmation"}}={}) {
  const elements = {capture:{disabled:false},status:{textContent:""},destination:{value:"https://private.example:9443/totp?token=synthetic"}};
  const calls = [];
  let injections=0;
  const context = {
    document:{getElementById:id=>elements[id]},URL,
    chrome:{
      tabs:{query:async()=>[{id:42,url}],get:async()=>({url:changed?"https://other.test":url})},
      scripting:{executeScript:async options=>{
        calls.push(options);injections++;
        return [{documentId:documentChanged&&injections===3?"changed":"one-document",result:options.files?undefined:injections===2?{ok:true,payloads:[fixture.uri]}:true}];
      }},
      runtime:{sendNativeMessage:async(name,payload)=>{calls.push({name,payload});return receipt;}}
    }
  };
  vm.runInNewContext(fs.readFileSync(path.join(root,"browser_extension/popup.js"),"utf8"),context);
  return {elements,calls,run:()=>elements.capture.onclick()};
}

test("popup sends only to native host, shows receipt, and clears link", async () => {
  const p = popup();await p.run();
  const transfer = p.calls.find(c=>c.name);
  assert.equal(transfer.name,"org.akdbx.private_import");
  assert.equal(transfer.payload.source_url,"https://example.test/setup");
  assert.equal(transfer.payload.payloads[0],fixture.uri);
  assert.equal(p.elements.destination.value,"");
  assert.match(p.elements.status.textContent,/Captured privately/);
  assert.ok(!p.elements.status.textContent.includes(fixture.uri));
});

for (const options of [{url:"http://example.test"},{changed:true},{documentChanged:true}]) {
  test("popup refuses insecure or changed document "+JSON.stringify(options),async()=>{
    const p=popup(options);await p.run();assert.ok(!p.calls.some(c=>c.name));
    assert.match(p.elements.status.textContent,/not confirmed/);
  });
}
test("popup rejects secret-bearing native responses without reflecting them",async()=>{
  const p=popup({receipt:{ok:true,state:"awaiting-private-confirmation",key:fixture.uri}});
  await p.run();assert.match(p.elements.status.textContent,/not confirmed/);
  assert.ok(!p.elements.status.textContent.includes(fixture.uri));
});

// A whole broker page, as the private import route sends it; asks get X-Akdbx-Result.
function brokerPage(text) {
  return '<main><section class="sheet"><h1 id="portal-title">Private authenticator import</h1><p>' + text + "</p></section></main>";
}
function reply(status, body, result, type = "text/html; charset=utf-8") {
  const headers = {"Content-Type": type, ...(result ? {"X-Akdbx-Result": result} : {})};
  return {ok: status >= 200 && status < 300, status, headers: {get: name => headers[name] ?? null}, text: async () => body};
}
// Only the two queries the page script makes.
class FakeDOMParser {
  parseFromString(text) {
    const paragraph = /<p>(.*?)<\/p>/.exec(text);
    return {querySelector: selector => selector === "main > .sheet #portal-title"
      ? (text.includes('id="portal-title"') ? {} : null)
      : selector === "main > .sheet p" && paragraph ? {textContent: paragraph[1]} : null};
  }
}
const REVIEW = () => reply(200, brokerPage("Choose exactly one account."));
const LOST = () => { throw new TypeError("synthetic lost reply"); };

function importPage(replies = []) {
  function fileInput() {
    return {files: [], get value() { return this.files.length ? "synthetic.png" : ""; },
      set value(value) { if (value === "") this.files = []; }};
  }
  const elements = {images: fileInput(), camera: fileInput(), manual: {value: ""},
    payloads: {value: ""}, message: {textContent: ""}, decode: {}};
  const form = {action: "https://private.example/totp/import?token=synthetic"};
  elements.payloads.form = form;
  const pending = [], submissions = [], asks = [], redirects = [], revoked = [], buffers = [];
  const events = {}, urls = new Map(), uris = new Map();
  let sequence = 0;
  const context = {
    document: {
      getElementById: id => elements[id],
      createElement: () => {
        let file;
        return {getContext: () => ({
          drawImage: image => { file = urls.get(image.src); },
          getImageData: () => {
            const data = new Uint8ClampedArray([file.id, 0, 0, 255]);
            buffers.push(data); return {data};
          }
        })};
      }
    },
    Image: class {
      constructor() { this.naturalWidth = this.naturalHeight = 1; }
      decode() { return new Promise((resolve, reject) => pending.push({resolve, reject})); }
    },
    URL: {createObjectURL: file => { const url = "blob:" + file.id; urls.set(url, file); return url; },
      revokeObjectURL: url => { urls.delete(url); revoked.push(url); }},
    URLSearchParams,
    jsQR: data => ({data: uris.get(data[0])}),
    fetch: async (url, options) => {
      if (options.method === "POST") {
        submissions.push({url, payloads: JSON.parse(options.body.get("payloads")), id: options.headers["X-Akdbx-Request"]});
      } else asks.push({url, id: options.headers["X-Akdbx-Result"]});
      return (replies.shift() ?? REVIEW)();
    },
    DOMParser: FakeDOMParser, crypto, performance, setTimeout, AbortSignal,
    location: {search: "?token=synthetic", replace: url => redirects.push(url)},
    addEventListener: (name, callback) => { events[name] = callback; }
  };
  vm.runInNewContext(fs.readFileSync(path.join(root, "import_assets/import.js"), "utf8"), context);
  function select(input, values) {
    elements[input].files = values.map(uri => {
      const id = ++sequence; uris.set(id, uri); return {id, size: 42, type: "image/png"};
    });
    elements[input].onchange();
  }
  return {elements, pending, submissions, asks, redirects, revoked, buffers, events, select,
    read: () => elements.decode.onclick(), submit: () => form.onsubmit({preventDefault() {}})};
}

for (const operation of ["read", "submit"]) {
  test("private import submits an unchanged decode via " + operation, async () => {
    const page = importPage(); page.select("images", [fixture.uri]);
    const running = page[operation]();
    assert.equal(page.pending.length, 1);
    page.pending.shift().resolve(); await running;
    if (operation === "read") {
      assert.match(page.elements.message.textContent, /read privately/);
      await page.submit();
    }
    assert.deepEqual(page.submissions.map(s => s.payloads), [[fixture.uri]]);
    assert.deepEqual(page.redirects, ["/totp/review?token=synthetic"]);
    assert.equal(page.revoked.length, 1);
    assert.ok(page.buffers.every(buffer => buffer.every(byte => byte === 0)));
  });

  for (const change of ["images", "camera", "manual", "clear", "pagehide", "pageshow"]) {
    test("private " + operation + " discards pending decode after " + change, async () => {
      const page = importPage(); page.select("images", [fixture.uri]);
      const replacement = fixture.uri.replace(/secret=[^&]+/, "secret=JBSWY3DPEHPK3PXP");
      const running = page[operation]();
      assert.equal(page.pending.length, 1);
      if (change === "images" || change === "camera") page.select(change, [replacement]);
      else if (change === "manual") {
        page.elements.manual.value = replacement; page.elements.manual.oninput();
      } else if (change === "clear") page.select("images", []);
      else page.events[change]();
      page.pending.shift().resolve(); await running;
      assert.equal(page.submissions.length, 0);
      assert.equal(page.elements.payloads.value, "");
      assert.equal(page.elements.message.textContent, "");
      assert.equal(page.revoked.length, 1);
      const next = page.submit();
      if (change === "images" || change === "camera") {
        assert.equal(page.pending.length, 1); page.pending.shift().resolve();
      }
      await next;
      assert.deepEqual(page.submissions.map(s => s.payloads),
        ["images", "camera", "manual"].includes(change) ? [[replacement]] : []);
    });
  }
}

test("a failed obsolete decode preserves new manual input", async () => {
  const page = importPage(); page.select("images", [fixture.uri]);
  const running = page.read();
  page.elements.manual.value = fixture.uri; page.elements.manual.oninput();
  page.pending.shift().reject(new Error("synthetic decode failure")); await running;
  assert.equal(page.elements.manual.value, fixture.uri);
  assert.equal(page.elements.message.textContent, "");
  await page.submit();
  assert.deepEqual(page.submissions.map(s => s.payloads), [[fixture.uri]]);
});

test("multipart decode discards earlier results when inputs change", async () => {
  const page = importPage(); page.select("images", [fixture.uri, fixture.uri]);
  const running = page.submit();
  page.pending.shift().resolve(); await new Promise(setImmediate);
  assert.equal(page.pending.length, 1);
  page.select("images", []);
  page.pending.shift().resolve(); await running;
  assert.equal(page.submissions.length, 0);
  assert.equal(page.revoked.length, 2);
  assert.ok(page.buffers.every(buffer => buffer.every(byte => byte === 0)));
  await page.submit(); assert.equal(page.submissions.length, 0);
});

// A reply lost on the way is asked for with the same request ID, and the page
// shows what the broker said instead of "not confirmed" (0.69.0).
async function submitted(replies) {
  const page = importPage(replies);
  page.elements.manual.value = fixture.uri; page.elements.manual.oninput();
  await page.submit();
  assert.equal(page.submissions.length, 1);
  assert.match(page.submissions[0].id, /^[0-9a-f]{32}$/);
  assert.ok(page.asks.every(ask => ask.id === page.submissions[0].id && ask.url === page.submissions[0].url));
  return page;
}

test("a lost import reply is asked for again and opens the review", async () => {
  const page = await submitted([LOST, () => reply(202, "", "working", "text/plain"),
    () => reply(200, brokerPage("Choose exactly one account."), "done")]);
  assert.equal(page.asks.length, 2);
  assert.deepEqual(page.redirects, ["/totp/review?token=synthetic"]);
});

test("the broker's refusal of an import is shown as it is", async () => {
  const refusal = "Import rejected, expired or unavailable. Use a complete supported export and a fresh request.";
  for (const replies of [[() => reply(400, brokerPage(refusal))], [LOST, () => reply(400, brokerPage(refusal), "done")]]) {
    const page = await submitted(replies);
    assert.deepEqual(page.redirects, []);
    assert.equal(page.elements.message.textContent, refusal);
  }
});

test("an import that never reached the broker says nothing was imported", async () => {
  const page = await submitted([LOST, () => reply(200, "", "none", "text/plain")]);
  assert.deepEqual(page.redirects, []);
  assert.match(page.elements.message.textContent, /^Nothing was imported/);
});

test("a proxy error page is not a reply, and an unknown result is not confirmed", async () => {
  const page = await submitted([() => reply(502, "Bad gateway", null, "text/plain"),
    () => reply(404, "", "unknown", "text/plain")]);
  assert.equal(page.asks.length, 1);
  assert.deepEqual(page.redirects, []);
  assert.match(page.elements.message.textContent, /^Import not confirmed/);
});
