"use strict";
// Rules that the files of this repository keep: records of built files, versions, the skill and the links.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {createHash} = require("node:crypto");
const {execFileSync} = require("node:child_process");

const root = path.join(__dirname, "..");
const read = name => fs.readFileSync(path.join(root, name), "utf8");
const sha256 = data => createHash("sha256").update(data).digest("hex");
const tracked = execFileSync("git", ["ls-files", "-z"], {cwd: root, encoding: "utf8"}).split("\0").filter(Boolean)
  .filter(name => fs.existsSync(path.join(root, name)));

test("the Android helper is the build of its source", () => {
  // After a change of the source: build with android/helper/build.sh, set HELPER_SHA256, and run this test once with
  // AKDBX_UPDATE_ANDROID_HELPER=1.
  const record = "tests/android_helper_fingerprint.json";
  const source = "android/helper/src/";
  const digest = createHash("sha256");
  for (const name of tracked.filter(one => one.startsWith(source) && one.endsWith(".java")).sort()) {
    digest.update(name.slice(source.length) + "\0").update(fs.readFileSync(path.join(root, name))).update("\0");
  }
  const dex = sha256(fs.readFileSync(path.join(root, "crates/akdbx/assets/android_assets/akdbx-android-helper.dex")));
  assert.match(read("crates/akdbx/src/android_route/adb.rs"), new RegExp(`HELPER_SHA256: &str = "${dex}"`));
  const current = {source_sha256: digest.digest("hex"), dex_sha256: dex};
  if (process.env.AKDBX_UPDATE_ANDROID_HELPER === "1") {
    fs.writeFileSync(path.join(root, record), JSON.stringify(current, null, 2) + "\n");
  }
  assert.deepEqual(JSON.parse(read(record)), current);
});

test("the fill extension names one version in its manifest and its record", () => {
  const manifest = JSON.parse(read("crates/akdbx/assets/fill_extension/manifest.json"));
  assert.equal(manifest.version, JSON.parse(read("tests/fill_extension_fingerprint.json")).version);
});

test("the skill has its parts, and names only files that exist", () => {
  const skill = read("skills/akdbx/SKILL.md");
  const [, head] = skill.split(/^---$/m);
  assert.match(head, /^name: akdbx$/m);
  const description = head.match(/^description: (.*)$/m)[1].replace(/^"|"$/g, "");
  assert.ok(description.length > 50 && description.length <= 1024);
  assert.ok(fs.existsSync(path.join(root, "skills/akdbx/agents/openai.yaml")));
  for (const name of tracked.filter(one => one.startsWith("skills/akdbx/references/"))) {
    assert.ok(skill.includes(name.slice("skills/akdbx/".length)) || tracked.some(other => other !== name
      && other.startsWith("skills/akdbx/") && other.endsWith(".md") && read(other).includes(path.basename(name))),
    `nothing in the skill names ${name}`);
  }
});

/** The anchors of a document, as GitHub and the documentation site make them. */
function anchors(text) {
  const seen = new Map();
  const found = new Set([...text.matchAll(/(?:id|name)="([^"]+)"/g)].map(match => match[1]));
  for (const [, title] of text.replace(/^```[\s\S]*?^```/gm, "").matchAll(/^#{1,6} +(.+?) *#*$/gm)) {
    const own = title.match(/\{ *#([\w-]+) *\}$/);
    const plain = title.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/<[^>]+>/g, "").toLowerCase();
    const slug = own ? own[1] : plain.replace(/[^\p{L}\p{N}\p{M}_ -]/gu, "").trim().replace(/ /g, "-");
    const count = seen.get(slug) ?? 0;
    seen.set(slug, count + 1);
    found.add(count ? `${slug}-${count}` : slug);
    found.add(count ? `${slug}_${count}` : slug.replace(/-+/g, "-"));
  }
  return found;
}

test("every relative link and every link to this repository's files leads to a file and a heading", () => {
  const wrong = [];
  for (const name of tracked.filter(one => one.endsWith(".md"))) {
    const text = read(name).replace(/^```[\s\S]*?^```/gm, "").replace(/`[^`\n]*`/g, "");
    const links = [...text.matchAll(/\]\(<?([^)\s>]+)>?(?: "[^"]*")?\)/g), ...text.matchAll(/(?:href|src)="([^"]+)"/g)];
    for (const [, link] of links) {
      const own = link.match(/^https:\/\/github\.com\/7bgsbm749g-boop\/akdbx-rs\/(?:blob|tree|raw)\/main\/([^#]*)(#.*)?$/);
      if (!own && /^[a-z+]+:/i.test(link)) continue;
      const [file, anchor] = own ? [own[1], (own[2] ?? "").slice(1)] : link.split("#");
      const target = own ? path.normalize(file) : file ? path.join(path.dirname(name), decodeURIComponent(file)) : name;
      if (!fs.existsSync(path.join(root, target))) wrong.push(`${name}: ${link}`);
      else if (anchor && target.endsWith(".md") && !anchors(read(target)).has(decodeURIComponent(anchor))) {
        wrong.push(`${name}: ${link} (no such heading)`);
      }
    }
  }
  assert.deepEqual(wrong, []);
});

test("the documentation site lists every page once", () => {
  const listed = [...read("mkdocs.yml").matchAll(/^\s+- (?:[^:\n]+: )?([\w./-]+\.md)$/gm)].map(match => match[1]).sort();
  const pages = tracked.filter(one => /^docs\/[^/]+\.md$/.test(one)).map(one => one.slice("docs/".length)).sort();
  assert.deepEqual(listed.filter(one => !one.includes("/")), pages);
});
