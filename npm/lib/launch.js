'use strict';
// This package holds the release wheel of every platform. A wheel is a ZIP archive with complete programs, so
// this launcher needs only Node.js: it takes the programs for this computer out of their wheel (checked against
// the SHA-256 that the release recorded) into one private folder per user, and then runs the requested akdbx
// command with the caller's arguments.
//
// The folder has a fixed path, so the broker service, the browser extension launchers and the agent skill link
// that `akdbx setup` writes keep working after an npm update. An update puts the new programs in the same places;
// restart the broker after it. Earlier versions of this package made a Python environment in the same folder.
// Its other files stay, because a running broker or a registered service of such a version still uses them.

const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {unzip, ZipError} = require('./zip.js');

const PACKAGE_ROOT = path.resolve(__dirname, '..');
const LOCK_STALE_MS = 20 * 60 * 1000;
const LOCK_WAIT_MS = 20 * 60 * 1000;
const WINDOWS = process.platform === 'win32';
const BIN = WINDOWS ? 'Scripts' : 'bin';
const PROGRAMS = ['akdbx', 'akdbx-browser-import', 'akdbx-extension-host'];
const SKILL = path.join('share', 'akdbx', 'skills', 'akdbx');
const UNPACKED = 'unpacked-';
const REPLACED = '.replaced-';

class LaunchError extends Error {}

function say(message) {
  process.stderr.write(`akdbx (npm): ${message}\n`);
}

function program(name) {
  return WINDOWS ? `${name}.exe` : name;
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

/** The wheel for this computer. */
function packagedWheel(root = PACKAGE_ROOT, own = `${process.platform}-${process.arch}`) {
  const folder = path.join(root, 'wheels');
  const record = readJson(path.join(folder, 'wheels.json'));
  const invalid = () => new LaunchError('this npm package has an invalid wheels/wheels.json; reinstall akdbx');
  if (!/^\d+\.\d+\.\d+$/.test(record.version) || typeof record.wheels !== 'object' || !record.wheels) throw invalid();
  if (!Object.hasOwn(record.wheels, own)) {
    throw new LaunchError(`akdbx ${record.version} has no programs for this computer (${own}). It runs on `
      + `${Object.keys(record.wheels).sort().join(', ')}. To build it from its source, see `
      + 'https://docs.akdbx.org/development/');
  }
  const {file, sha256} = record.wheels[own];
  if (!/^akdbx-[\w.-]+\.whl$/.test(file) || !file.startsWith(`akdbx-${record.version}-`) || !/^[0-9a-f]{64}$/.test(sha256)) {
    throw invalid();
  }
  return {version: record.version, file: path.join(folder, file), sha256};
}

/** The per-user folder that holds the environment. AKDBX_NPM_HOME overrides it. */
function homeDirectory(env = process.env, platform = process.platform) {
  if (env.AKDBX_NPM_HOME) {
    if (!path.isAbsolute(env.AKDBX_NPM_HOME)) throw new LaunchError('AKDBX_NPM_HOME must be an absolute path');
    return env.AKDBX_NPM_HOME;
  }
  if (platform === 'win32') {
    const base = env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(base, 'akdbx', 'npm');
  }
  if (platform === 'darwin') return path.join(os.homedir(), 'Library', 'Application Support', 'akdbx', 'npm');
  const data = env.XDG_DATA_HOME && path.isAbsolute(env.XDG_DATA_HOME)
    ? env.XDG_DATA_HOME : path.join(os.homedir(), '.local', 'share');
  return path.join(data, 'akdbx', 'npm');
}

function venvPaths(home) {
  const venv = path.join(home, 'venv');
  const bin = path.join(venv, BIN);
  return {
    home,
    venv,
    bin,
    command: (name) => path.join(bin, program(name)),
    marker: path.join(venv, 'akdbx-npm.json'),
  };
}

function installed(paths, wheel) {
  try {
    const marker = readJson(paths.marker);
    return marker.version === wheel.version && marker.sha256 === wheel.sha256
      && PROGRAMS.every((name) => fs.existsSync(paths.command(name)));
  } catch (error) {
    return false;
  }
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
}

/** Run `work` while holding an exclusive lock folder, so two first runs never install at once. */
function withLock(home, work) {
  const lock = path.join(home, 'install.lock');
  const owner = path.join(lock, 'owner.json');
  const started = Date.now();
  let told = false;
  for (;;) {
    try {
      fs.mkdirSync(lock);
      fs.writeFileSync(owner, JSON.stringify({pid: process.pid, host: os.hostname(), at: Date.now()}));
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    let stale = false;
    try {
      const info = readJson(owner);
      stale = Date.now() - info.at > LOCK_STALE_MS || (info.host === os.hostname() && !processAlive(info.pid));
    } catch (error) {
      // The owner may still be writing its record; a lock that stays without one is stale.
      try { stale = Date.now() - fs.statSync(lock).mtimeMs > 30000; } catch (statError) { continue; }
    }
    if (stale) {
      fs.rmSync(lock, {recursive: true, force: true});
      continue;
    }
    if (Date.now() - started > LOCK_WAIT_MS) {
      throw new LaunchError(`another akdbx install holds ${lock}; remove that folder if no install is running`);
    }
    if (!told) {
      say('waiting for another akdbx install to finish');
      told = true;
    }
    sleep(500);
  }
  try {
    return work();
  } finally {
    fs.rmSync(lock, {recursive: true, force: true});
  }
}

/** The files of the wheel, by their place below the environment folder. */
function wheelFiles(wheel) {
  const data = fs.readFileSync(wheel.file);
  if (crypto.createHash('sha256').update(data).digest('hex') !== wheel.sha256) {
    throw new LaunchError(`${wheel.file} does not match its recorded SHA-256; reinstall the akdbx npm package`);
  }
  const top = `akdbx-${wheel.version}`;
  const scripts = `${top}.data/scripts/`;
  const skill = `${top}.data/data/share/akdbx/skills/akdbx/`;
  const place = (name) => {
    if (name.startsWith(scripts)) {
      const script = name.slice(scripts.length);
      return PROGRAMS.map(program).includes(script) ? path.join(BIN, script) : undefined;
    }
    if (name.startsWith(skill)) {
      const file = name.slice(skill.length);
      const known = /^(SKILL\.md|agents\/[\w-]+\.yaml|references\/[\w-]+\.md)$/.test(file);
      return known ? path.join(SKILL, ...file.split('/')) : undefined;
    }
    // The metadata is for pip and its relatives.
    const metadata = name.startsWith(`${top}.dist-info/`)
      && /^(METADATA|WHEEL|RECORD|licenses\/[\w.-]+)$/.test(name.slice(top.length + 11));
    return metadata ? null : undefined;
  };
  const files = new Map();
  try {
    for (const [name, content] of unzip(data, (entry) => place(entry) !== undefined)) {
      if (place(name) !== null) files.set(place(name), content);
    }
  } catch (error) {
    if (!(error instanceof ZipError)) throw error;
    throw new LaunchError(`${wheel.file} cannot be read: ${error.message}; reinstall the akdbx npm package`);
  }
  for (const name of PROGRAMS) {
    if (!files.has(path.join(BIN, program(name)))) throw new LaunchError(`${wheel.file} has no program ${name}`);
  }
  return files;
}

function writeFile(file, content, mode) {
  fs.mkdirSync(path.dirname(file), {recursive: true});
  const fd = fs.openSync(file, 'wx', mode);
  try {
    for (let at = 0; at < content.length;) at += fs.writeSync(fd, content, at);
    // The marker says that the files are complete, so they must reach the disk before it.
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/** Put `from` in the place of `to`. Every other process finds a complete file there, the earlier or the new one. */
function replace(from, to) {
  fs.mkdirSync(path.dirname(to), {recursive: true});
  try {
    fs.renameSync(from, to);
  } catch (error) {
    if (!WINDOWS || !fs.existsSync(to)) throw error;
    // Windows does not let a running program be replaced, but it can get another name.
    const old = `${to}${REPLACED}${crypto.randomBytes(4).toString('hex')}`;
    fs.renameSync(to, old);
    try {
      fs.renameSync(from, to);
    } catch (second) {
      fs.renameSync(old, to);
      throw second;
    }
  }
}

/** Remove what earlier installs left: unfinished ones, and programs that were running when they were replaced. */
function clean(paths) {
  for (const name of fs.readdirSync(paths.home)) {
    if (name.startsWith(UNPACKED)) fs.rmSync(path.join(paths.home, name), {recursive: true, force: true});
  }
  if (!fs.existsSync(paths.bin)) return;
  for (const name of fs.readdirSync(paths.bin)) {
    if (!name.includes(REPLACED)) continue;
    // One that still runs stays until a later install.
    try { fs.rmSync(path.join(paths.bin, name), {force: true}); } catch (error) { /* in use */ }
  }
}

/** Remove the skill files that this version no longer has. */
function removeOldSkillFiles(paths, files) {
  for (const folder of ['.', 'agents', 'references']) {
    const place = path.join(SKILL, folder);
    for (const entry of fs.readdirSync(path.join(paths.venv, place), {withFileTypes: true})) {
      const file = path.join(place, entry.name);
      if (entry.isFile() && !files.has(file)) fs.rmSync(path.join(paths.venv, file), {force: true});
    }
  }
}

/** Whether Node.js runs on another C library than glibc, which the Linux programs need. */
function lacksGlibc() {
  if (process.platform !== 'linux') return false;
  process.report.excludeNetwork = true;
  return !process.report.getReport().header.glibcVersionRuntime;
}

/** Whether the folder is a Python environment that no install of this kind has completed in. */
function isPythonEnvironment(paths) {
  if (!fs.existsSync(path.join(paths.venv, 'pyvenv.cfg'))) return false;
  try { return !readJson(paths.marker).programs; } catch (error) { return true; }
}

function install(paths, wheel) {
  if (lacksGlibc()) {
    throw new LaunchError(`akdbx ${wheel.version} needs a Linux with glibc 2.17 or newer; this one has another C `
      + 'library. To build akdbx from its source, see https://docs.akdbx.org/development/');
  }
  const files = wheelFiles(wheel);
  clean(paths);
  const earlier = fs.existsSync(paths.command('akdbx'));
  const python = isPythonEnvironment(paths);
  say(`installing akdbx ${wheel.version} in ${paths.venv}`);
  const unpacked = path.join(paths.home, `${UNPACKED}${process.pid}`);
  try {
    for (const [name, content] of files) {
      writeFile(path.join(unpacked, name), content, name.startsWith(BIN) ? 0o755 : 0o644);
    }
    // A program that cannot run here never takes the place of one that can.
    const probe = childProcess.spawnSync(path.join(unpacked, BIN, program('akdbx')), ['--version'],
      {encoding: 'utf8', windowsHide: true, timeout: 60000});
    if (probe.status !== 0 || probe.stdout.trim() !== wheel.version) {
      const reason = probe.error ? probe.error.message : (probe.stderr || `exit ${probe.status ?? probe.signal}`).trim();
      throw new LaunchError(`akdbx ${wheel.version} does not run on this computer: ${reason}`);
    }
    // Without a marker, the next run repeats an install that ends before its last step.
    fs.rmSync(paths.marker, {force: true});
    for (const name of files.keys()) replace(path.join(unpacked, name), path.join(paths.venv, name));
    removeOldSkillFiles(paths, files);
    const marker = path.join(unpacked, 'marker');
    const record = {version: wheel.version, sha256: wheel.sha256, programs: true};
    writeFile(marker, Buffer.from(JSON.stringify(record) + '\n'), 0o644);
    replace(marker, paths.marker);
  } finally {
    fs.rmSync(unpacked, {recursive: true, force: true});
  }
  if (earlier) say(`akdbx ${wheel.version} is installed. Restart a running broker to use it.`);
  if (python) {
    say('akdbx no longer needs Python. A broker service or browser extension host that an earlier version registered '
      + 'still runs that version from this folder: run `akdbx setup` to register this one.');
  }
}

function ensureInstalled(home, wheel) {
  const paths = venvPaths(home);
  if (installed(paths, wheel)) return paths;
  fs.mkdirSync(home, {recursive: true, mode: 0o700});
  withLock(home, () => {
    if (!installed(paths, wheel)) install(paths, wheel);
  });
  return paths;
}

function exec(command, args) {
  if (!WINDOWS && typeof process.execve === 'function') {
    // Replace this Node process, so a service manager sees akdbx itself (signals, exit status, PID).
    process.execve(command, [command, ...args], process.env);
  }
  const child = childProcess.spawn(command, args, {stdio: 'inherit', windowsHide: false});
  const forward = (signal) => () => { if (!WINDOWS) child.kill(signal); };
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, forward(signal));
  child.on('error', (error) => {
    say(`could not start ${command}: ${error.message}`);
    process.exit(1);
  });
  child.on('exit', (code, signal) => {
    if (signal) {
      process.removeAllListeners(signal);
      process.kill(process.pid, signal);
    }
    process.exit(code ?? 1);
  });
}

function main(name) {
  try {
    const wheel = packagedWheel();
    const paths = ensureInstalled(homeDirectory(), wheel);
    exec(paths.command(name), process.argv.slice(2));
  } catch (error) {
    if (!(error instanceof LaunchError)) throw error;
    say(error.message);
    process.exit(1);
  }
}

module.exports = {main, homeDirectory, packagedWheel, LaunchError};
