'use strict';
// The npm launcher with stand-in wheels. Their programs print their version, name and arguments.
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const zlib = require('node:zlib');

const ROOT = path.resolve(__dirname, '..');
const {homeDirectory, packagedWheel} = require(path.join(ROOT, 'npm', 'lib', 'launch.js'));
const {unzip, ZipError} = require(path.join(ROOT, 'npm', 'lib', 'zip.js'));
const WINDOWS = process.platform === 'win32';
const BIN = WINDOWS ? 'Scripts' : 'bin';
const EXE = WINDOWS ? '.exe' : '';
const KEY = `${process.platform}-${process.arch}`;
const SKILL = path.join('venv', 'share', 'akdbx', 'skills', 'akdbx');

const scratchFolders = [];
test.after(() => {
  for (const dir of scratchFolders) fs.rmSync(dir, {recursive: true, force: true});
});

function scratch() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'akdbx npm '));
  scratchFolders.push(dir);
  return dir;
}

/** A ZIP archive of [name, content, options] items. The options make archives that the reader must refuse. */
function zip(items) {
  const parts = [];
  const directory = [];
  let offset = 0;
  for (const [name, text, {stored = false, size, inner = name, flags = 0} = {}] of items) {
    const content = Buffer.from(text);
    const packed = stored ? content : zlib.deflateRawSync(content);
    const shared = Buffer.alloc(26);
    shared.writeUInt16LE(20, 0);
    shared.writeUInt16LE(flags, 2);
    shared.writeUInt16LE(stored ? 0 : 8, 4);
    shared.writeUInt32LE(packed.length, 14);
    shared.writeUInt32LE(size ?? content.length, 18);
    shared.writeUInt16LE(Buffer.byteLength(name), 22);
    const local = Buffer.concat([Buffer.from('PK\x03\x04'), shared, Buffer.from(inner), packed]);
    const place = Buffer.alloc(14);
    place.writeUInt32LE(offset, 10);
    directory.push(Buffer.from('PK\x01\x02'), Buffer.from([20, 3]), shared, place, Buffer.from(name));
    parts.push(local);
    offset += local.length;
  }
  const central = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.write('PK\x05\x06', 'latin1');
  end.writeUInt16LE(items.length, 8);
  end.writeUInt16LE(items.length, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, central, end]);
}

const compiled = new Map();
/** A program that prints itself; `wait FILE` writes its process ID into the file and stays. */
function standIn(name, version) {
  if (!WINDOWS) {
    return `#!/bin/sh
if [ "$1" = --version ]; then
  if [ -n "$AKDBX_TEST_SLOW" ] && [ ! -e "$AKDBX_TEST_SLOW" ]; then echo > "$AKDBX_TEST_SLOW"; exec sleep 30; fi
  echo ${version}; exit 0
fi
if [ "$1" = wait ]; then echo $$ > "$2.part"; mv "$2.part" "$2"; exec sleep 30; fi
printf '%s' "${name} ${version}"; for word in "$@"; do printf ' [%s]' "$word"; done; echo
case "$1" in [0-9]) exit "$1";; esac
`;
  }
  const key = `${name} ${version}`;
  if (!compiled.has(key)) {
    const dir = scratch();
    const source = path.join(dir, 'program.cs');
    const output = path.join(dir, 'program.exe');
    fs.writeFileSync(source, `using System; using System.IO; using System.Threading;
class Program { static int Main(string[] words) {
  if (words.Length > 0 && words[0] == "--version") {
    string slow = Environment.GetEnvironmentVariable("AKDBX_TEST_SLOW");
    if (!String.IsNullOrEmpty(slow) && !File.Exists(slow)) { File.WriteAllText(slow, ""); Thread.Sleep(30000); }
    Console.WriteLine("${version}"); return 0;
  }
  if (words.Length > 0 && words[0] == "wait") {
    File.WriteAllText(words[1] + ".part", System.Diagnostics.Process.GetCurrentProcess().Id.ToString());
    File.Move(words[1] + ".part", words[1]); Thread.Sleep(30000); return 0;
  }
  Console.Write("${name} ${version}");
  foreach (string word in words) Console.Write(" [" + word + "]");
  Console.Write("\\n");
  int status; return words.Length > 0 && int.TryParse(words[0], out status) ? status : 0;
} }`);
    const compiler = path.join(process.env.SystemRoot, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
    const made = childProcess.spawnSync(compiler, ['/nologo', `/out:${output}`, source], {encoding: 'utf8'});
    assert.equal(made.status, 0, made.stdout);
    compiled.set(key, fs.readFileSync(output));
  }
  return compiled.get(key);
}

function wheelItems(version, references = ['one', 'two']) {
  const data = `akdbx-${version}.data`;
  const info = `akdbx-${version}.dist-info`;
  return [
    ...['akdbx', 'akdbx-browser-import', 'akdbx-extension-host'].map((name) => (
      [`${data}/scripts/${name}${EXE}`, standIn(name, version)])),
    [`${data}/data/share/akdbx/skills/akdbx/SKILL.md`, `skill ${version}`],
    [`${data}/data/share/akdbx/skills/akdbx/agents/openai.yaml`, `agent ${version}`],
    ...references.map((name) => [`${data}/data/share/akdbx/skills/akdbx/references/${name}.md`, `${name} ${version}`]),
    [`${info}/licenses/LICENSE`, 'license'],
    [`${info}/METADATA`, `Version: ${version}\n`, {stored: true}],
    [`${info}/WHEEL`, 'Wheel-Version: 1.0\n'],
    [`${info}/RECORD`, ''],
  ];
}

/** An npm package folder like the release builds, with a stand-in wheel for this computer. */
function makePackage(dir, version, {items = wheelItems(version), wrongHash = false, key = KEY} = {}) {
  const pkg = fs.mkdtempSync(path.join(dir, `package-${version}-`));
  fs.cpSync(path.join(ROOT, 'npm'), pkg, {recursive: true});
  fs.mkdirSync(path.join(pkg, 'wheels'));
  const file = `akdbx-${version}-py3-none-test.whl`;
  const wheel = zip(items);
  fs.writeFileSync(path.join(pkg, 'wheels', file), wheel);
  const sha256 = wrongHash ? '0'.repeat(64) : crypto.createHash('sha256').update(wheel).digest('hex');
  fs.writeFileSync(path.join(pkg, 'wheels', 'wheels.json'), JSON.stringify({version, wheels: {[key]: {file, sha256}}}));
  return pkg;
}

function environment(home, more = {}) {
  return {...process.env, AKDBX_NPM_HOME: home, ...more};
}

function launch(pkg, home, args = [], name = 'akdbx') {
  return childProcess.spawnSync(process.execPath, [path.join(pkg, 'bin', `${name}.js`), ...args],
    {env: environment(home), encoding: 'utf8', timeout: 60000});
}

function launchLater(pkg, home, args, more) {
  return childProcess.spawn(process.execPath, [path.join(pkg, 'bin', 'akdbx.js'), ...args],
    {env: environment(home, more), stdio: ['ignore', 'pipe', 'inherit']});
}

async function until(condition) {
  for (let i = 0; i < 400; i += 1) {
    if (condition()) return;
    await new Promise((resolve) => { setTimeout(resolve, 50); });
  }
  assert.fail(`timed out: ${condition}`);
}

const command = (home, name = 'akdbx') => path.join(home, 'venv', BIN, name + EXE);
const marker = (home) => path.join(home, 'venv', 'akdbx-npm.json');
const ended = (child) => new Promise((resolve) => { child.on('exit', (status, signal) => resolve({status, signal})); });

test('the first run unpacks the programs; stdout and the exit status are the command\'s own', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const pkg = makePackage(dir, '9.9.1');
  const first = launch(pkg, home, ['3', 'x y', '', 'q"']);
  assert.equal(first.stdout, 'akdbx 9.9.1 [3] [x y] [] [q"]\n');
  assert.equal(first.status, 3, first.stderr);
  assert.match(first.stderr, /installing akdbx 9\.9\.1/);
  assert.doesNotMatch(first.stderr, /Restart|Python/);
  assert.equal(JSON.parse(fs.readFileSync(marker(home), 'utf8')).version, '9.9.1');
  assert.equal(fs.readFileSync(path.join(home, SKILL, 'references', 'two.md'), 'utf8'), 'two 9.9.1');
  assert.deepEqual(fs.readdirSync(home), ['venv']);
  assert.deepEqual(fs.readdirSync(path.join(home, 'venv')).sort(), [BIN, 'akdbx-npm.json', 'share'].sort());
  if (!WINDOWS) {
    assert.equal(fs.statSync(home).mode & 0o777, 0o700);
    assert.equal(fs.statSync(command(home, 'akdbx-extension-host')).mode & 0o111, 0o111);
    assert.equal(fs.statSync(path.join(home, SKILL, 'SKILL.md')).mode & 0o111, 0);
  }
  const before = fs.statSync(marker(home)).mtimeMs;
  const again = launch(pkg, home, ['status']);
  assert.equal(again.status, 0);
  assert.equal(again.stdout, 'akdbx 9.9.1 [status]\n');
  assert.equal(again.stderr, '');
  assert.equal(fs.statSync(marker(home)).mtimeMs, before);
  assert.equal(launch(pkg, home, [], 'akdbx-browser-import').stdout, 'akdbx-browser-import 9.9.1\n');
});

test('an update replaces the programs under a running one and asks for a broker restart', async () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  assert.equal(launch(makePackage(dir, '9.9.1'), home).status, 0);
  const pidFile = path.join(dir, 'pid');
  const running = childProcess.spawn(command(home), ['wait', pidFile], {stdio: 'ignore'});
  const end = ended(running);
  try {
    await until(() => fs.existsSync(pidFile));
    const update = launch(makePackage(dir, '9.10.0', {items: wheelItems('9.10.0', ['two', 'three'])}), home);
    assert.equal(update.stdout, 'akdbx 9.10.0\n', update.stderr);
    assert.equal(update.status, 0);
    assert.match(update.stderr, /Restart a running broker/);
    assert.equal(running.exitCode, null);
    assert.deepEqual(fs.readdirSync(path.join(home, SKILL, 'references')).sort(), ['three.md', 'two.md']);
    assert.equal(fs.readFileSync(path.join(home, SKILL, 'SKILL.md'), 'utf8'), 'skill 9.10.0');
  } finally {
    running.kill('SIGKILL');
  }
  await end;
  // The next update also removes the program that could not be removed while it ran.
  assert.equal(launch(makePackage(dir, '9.10.1'), home).status, 0);
  assert.deepEqual(fs.readdirSync(path.join(home, 'venv', BIN)).sort(),
    ['akdbx', 'akdbx-browser-import', 'akdbx-extension-host'].map((name) => name + EXE).sort());
});

test('the Python environment of an earlier version stays usable, and the message appears once', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const old = {
    'pyvenv.cfg': 'version = 3.12\n',
    'akdbx-npm.json': JSON.stringify({version: '9.8.0', sha256: 'a'.repeat(64)}),
    [path.join(BIN, `python${EXE}`)]: 'the interpreter',
    [path.join(BIN, `akdbx${EXE}`)]: 'a script',
    [path.join('lib', 'akdbx.py')]: 'a module',
  };
  for (const [name, text] of Object.entries(old)) {
    fs.mkdirSync(path.dirname(path.join(home, 'venv', name)), {recursive: true});
    fs.writeFileSync(path.join(home, 'venv', name), text);
  }
  const first = launch(makePackage(dir, '9.9.1'), home);
  assert.equal(first.stdout, 'akdbx 9.9.1\n', first.stderr);
  assert.match(first.stderr, /no longer needs Python/);
  for (const name of ['pyvenv.cfg', path.join(BIN, `python${EXE}`), path.join('lib', 'akdbx.py')]) {
    assert.equal(fs.readFileSync(path.join(home, 'venv', name), 'utf8'), old[name]);
  }
  const second = launch(makePackage(dir, '9.9.2'), home);
  assert.match(second.stderr, /Restart a running broker/);
  assert.doesNotMatch(second.stderr, /Python/);
});

test('an install that is killed leaves the earlier programs, and the next run repairs it', async () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  assert.equal(launch(makePackage(dir, '9.9.1'), home).status, 0);
  const update = makePackage(dir, '9.9.2');
  const slow = path.join(dir, 'slow');
  const child = launchLater(update, home, [], {AKDBX_TEST_SLOW: slow});
  const end = ended(child);
  await until(() => fs.existsSync(slow));
  child.kill('SIGKILL');
  await end;
  assert.equal(fs.existsSync(path.join(home, 'install.lock')), true);
  assert.match(childProcess.execFileSync(command(home), {encoding: 'utf8'}), /^akdbx 9\.9\.1/);
  // The same with an end in the middle of the replacement: one program is new and there is no marker.
  fs.rmSync(marker(home));
  fs.writeFileSync(command(home, 'akdbx-browser-import'), standIn('akdbx-browser-import', '9.9.2'));
  const repaired = launch(update, home, ['ok']);
  assert.equal(repaired.stdout, 'akdbx 9.9.2 [ok]\n', repaired.stderr);
  assert.equal(launch(update, home, [], 'akdbx-browser-import').stdout, 'akdbx-browser-import 9.9.2\n');
  // The program of the killed install can still hold its folder on Windows.
  if (!WINDOWS) assert.deepEqual(fs.readdirSync(home), ['venv']);
});

test('a missing program is installed again', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const pkg = makePackage(dir, '9.9.1');
  assert.equal(launch(pkg, home).status, 0);
  fs.rmSync(command(home));
  assert.equal(launch(pkg, home, ['back']).stdout, 'akdbx 9.9.1 [back]\n');
});

test('a wheel that does not match its recorded SHA-256 is never installed', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const result = launch(makePackage(dir, '9.9.1', {wrongHash: true}), home);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /does not match its recorded SHA-256/);
  assert.equal(fs.existsSync(path.join(home, 'venv')), false);
});

test('a program that does not run here never replaces one that does', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  assert.equal(launch(makePackage(dir, '9.9.1'), home).status, 0);
  const items = wheelItems('9.9.2').map((item) => (item[0].endsWith(`/akdbx${EXE}`) ? [item[0], 'not a program'] : item));
  const result = launch(makePackage(dir, '9.9.2', {items}), home);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /akdbx 9\.9\.2 does not run on this computer/);
  assert.match(childProcess.execFileSync(command(home), {encoding: 'utf8'}), /^akdbx 9\.9\.1/);
  assert.deepEqual(fs.readdirSync(home), ['venv']);
});

test('a wheel with other files than the release writes is refused', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const skill = 'akdbx-9.9.1.data/data/share/akdbx/skills/akdbx/';
  for (const name of [`${skill}references/../../../../../bin/akdbx`, `${skill}references/a/b.md`, '../outside', '/outside',
    'C:\\outside', `akdbx-9.9.1.data/scripts/python${EXE}`, 'akdbx-9.9.2.data/scripts/akdbx', 'akdbx/__init__.py',
    `${skill}SKILL.md`]) {
    const result = launch(makePackage(dir, '9.9.1', {items: [...wheelItems('9.9.1'), [name, 'x']]}), home);
    assert.equal(result.status, 1, name);
    assert.match(result.stderr, /unexpected file/, name);
  }
  const missing = launch(makePackage(dir, '9.9.1', {items: wheelItems('9.9.1').slice(1)}), home);
  assert.match(missing.stderr, /has no program akdbx/);
  assert.equal(fs.existsSync(path.join(home, 'venv')), false);
});

test('the archive reader refuses damaged and ambiguous archives', () => {
  const good = zip([['a', 'x'.repeat(5000)], ['b', '', {stored: true}]]);
  const all = () => true;
  assert.deepEqual([...unzip(good, all)].map(([name, content]) => [name, content.length]), [['a', 5000], ['b', 0]]);
  const bad = [
    zip([['a', 'text', {size: 3}]]), zip([['a', 'text', {size: 5}]]), zip([['a', 'text', {stored: true, size: 5}]]),
    zip([['a', 'text', {size: 0xffffffff}]]), zip([['a', 'text', {inner: 'b'}]]), zip([['a', 'text', {flags: 1}]]),
    zip([['a', '1'], ['a', '2']]), Buffer.concat([good, Buffer.from('more')]), Buffer.concat([Buffer.from('x'), good]),
    good.subarray(0, 40), Buffer.alloc(0), Buffer.alloc(22),
  ];
  for (const [i, archive] of bad.entries()) assert.throws(() => unzip(archive, all), ZipError, String(i));
  // Any damage gives an error of the reader, or the same files.
  for (let at = good.length - 120; at < good.length; at += 1) {
    const damaged = Buffer.from(good);
    damaged[at] ^= 0xff;
    try { unzip(damaged, all); } catch (error) { assert.equal(error.constructor.name, 'ZipError', String(at)); }
  }
});

test('two first runs at once share one install', async () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const pkg = makePackage(dir, '9.9.1');
  const results = await Promise.all(['1', '2'].map((word) => new Promise((resolve) => {
    const child = launchLater(pkg, home, [word]);
    let stdout = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.on('close', (status) => resolve({status, stdout}));
  })));
  assert.deepEqual(results, [{status: 1, stdout: 'akdbx 9.9.1 [1]\n'}, {status: 2, stdout: 'akdbx 9.9.1 [2]\n'}]);
  assert.equal(fs.existsSync(path.join(home, 'install.lock')), false);
});

test('a signal ends the command and is the end of the launcher', {skip: WINDOWS}, async () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const pidFile = path.join(dir, 'pid');
  const child = launchLater(makePackage(dir, '9.9.1'), home, ['wait', pidFile]);
  const end = ended(child);
  await until(() => fs.existsSync(pidFile));
  child.kill('SIGTERM');
  assert.deepEqual(await end, {status: null, signal: 'SIGTERM'});
  const pid = Number(fs.readFileSync(pidFile, 'utf8'));
  await until(() => { try { process.kill(pid, 0); return false; } catch (error) { return error.code === 'ESRCH'; } });
});

test('a computer without a wheel gets a message that names the platforms', () => {
  const dir = scratch();
  const pkg = makePackage(dir, '9.9.1', {key: 'plan9-mips'});
  const result = launch(pkg, path.join(dir, 'home'));
  assert.equal(result.status, 1);
  assert.match(result.stderr, new RegExp(`no programs for this computer \\(${KEY}\\)\\. It runs on plan9-mips\\.`));
  assert.equal(packagedWheel(pkg, 'plan9-mips').version, '9.9.1');
  assert.throws(() => packagedWheel(pkg, 'constructor'), /no programs for this computer/);
});

test('the environment folder follows the platform convention', () => {
  assert.equal(homeDirectory({AKDBX_NPM_HOME: '/x/y'}, 'linux'), '/x/y');
  assert.throws(() => homeDirectory({AKDBX_NPM_HOME: 'relative'}, 'linux'), /absolute/);
  assert.equal(homeDirectory({XDG_DATA_HOME: '/data'}, 'linux'), path.join('/data', 'akdbx', 'npm'));
  assert.equal(homeDirectory({}, 'linux'), path.join(os.homedir(), '.local', 'share', 'akdbx', 'npm'));
  assert.equal(homeDirectory({}, 'darwin'), path.join(os.homedir(), 'Library', 'Application Support', 'akdbx', 'npm'));
  assert.equal(homeDirectory({LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local'}, 'win32'),
    path.join('C:\\Users\\u\\AppData\\Local', 'akdbx', 'npm'));
});
