'use strict';
// A reader for the wheels in this package. It accepts only what tools/build_wheel.py writes: one archive without
// a comment, names that the caller expects, and content of exactly the size that the directory gives.

const zlib = require('zlib');

const LOCAL = 0x04034b50;
const CENTRAL = 0x02014b50;
const END = 0x06054b50;
const LARGEST = 256 * 1024 * 1024;

class ZipError extends Error {}

function check(condition, message) {
  if (!condition) throw new ZipError(message);
}

/** The files of the archive as a Map from name to content. `isExpected(name)` decides about each name. */
function unzip(data, isExpected) {
  const files = new Map();
  try {
    const end = data.length - 22;
    check(data.readUInt32LE(end) === END, 'it has no directory at its end');
    const count = data.readUInt16LE(end + 10);
    check(data.readUInt32LE(end + 4) === 0 && data.readUInt16LE(end + 8) === count, 'it has several parts');
    const start = data.readUInt32LE(end + 16);
    check(start + data.readUInt32LE(end + 12) === end, 'its directory has the wrong size');
    let at = start;
    for (let i = 0; i < count; i += 1) {
      check(data.readUInt32LE(at) === CENTRAL, 'its directory is damaged');
      const flags = data.readUInt16LE(at + 8);
      const method = data.readUInt16LE(at + 10);
      const packed = data.readUInt32LE(at + 20);
      const size = data.readUInt32LE(at + 24);
      const nameLength = data.readUInt16LE(at + 28);
      const local = data.readUInt32LE(at + 42);
      const name = data.toString('latin1', at + 46, at + 46 + nameLength);
      check(isExpected(name) && !files.has(name), `it has the unexpected file ${JSON.stringify(name)}`);
      check(flags === 0 && (method === 0 || method === 8) && size <= LARGEST, `${name} is stored in an unknown way`);
      check(data.readUInt32LE(local) === LOCAL && data.readUInt16LE(local + 26) === nameLength
        && data.toString('latin1', local + 30, local + 30 + nameLength) === name, `${name} has another name inside`);
      const from = local + 30 + nameLength + data.readUInt16LE(local + 28);
      check(from + packed <= start, `${name} is not complete`);
      const raw = data.subarray(from, from + packed);
      const content = method === 0 ? raw : zlib.inflateRawSync(raw, {maxOutputLength: Math.max(size, 1)});
      check(content.length === size, `${name} has the wrong size`);
      files.set(name, content);
      at += 46 + nameLength + data.readUInt16LE(at + 30) + data.readUInt16LE(at + 32);
    }
    check(at === end, 'its directory is damaged');
  } catch (error) {
    if (error instanceof ZipError) throw error;
    // A place outside the data, or compressed data that is damaged.
    throw new ZipError('it is damaged');
  }
  return files;
}

module.exports = {unzip, ZipError};
