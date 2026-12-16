import assert from "node:assert/strict";
import wasm from "../pkg-node/rpgmard_wasm.js";

const {
  ArchiveEntry,
  Engine,
  StreamEntry,
  decryptArchive,
  decryptArchiveSeek,
  decryptArchiveStream,
  encryptArchive,
  encryptArchiveStream,
  engineFromExtension,
  isSafeEntryPath,
} = wasm;

const encoder = new TextEncoder();

for (const engine of [Engine.Older, Engine.Vxace]) {
  const path = encoder.encode("Data\\a.rvdata2");
  const data = encoder.encode("hello world");
  const archive = encryptArchive([new ArchiveEntry(path, data), new ArchiveEntry(encoder.encode("empty"), new Uint8Array())], engine);
  assert.ok(archive instanceof Uint8Array);

  const decrypted = decryptArchive(archive);
  assert.equal(decrypted.length, 2);
  assert.deepEqual(decrypted[0].path, path);
  assert.deepEqual(decrypted[0].data, data);
  assert.deepEqual(decrypted[1].path, encoder.encode("empty"));
  assert.deepEqual(decrypted[1].data, new Uint8Array());

  const payload = encoder.encode("stream-payload");
  const streamedChunks = [];
  const makeReader = (bytes) => {
    let pos = 0;
    return (max) => {
      const chunk = bytes.subarray(pos, pos + Math.min(3, max));
      pos += chunk.length;
      return chunk;
    };
  };
  encryptArchiveStream(
    [
      new StreamEntry(encoder.encode("skip"), payload.length, makeReader(payload)),
      new StreamEntry(encoder.encode("keep"), payload.length, makeReader(payload)),
    ],
    engine,
    (chunk) => {
      const n = Math.min(5, chunk.length);
      streamedChunks.push(chunk.slice(0, n));
      return n;
    },
  );
  const streamedArchive = Buffer.concat(streamedChunks);
  const extracted = [];
  let seen = 0;
  decryptArchiveStream(makeReader(streamedArchive), (entryPath, size) => {
    assert.equal(size, payload.length);
    if (seen++ === 0) {
      assert.deepEqual(entryPath, encoder.encode("skip"));
      return null;
    }
    assert.deepEqual(entryPath, encoder.encode("keep"));
    return (chunk) => {
      extracted.push(chunk);
      return chunk.length;
    };
  });
  assert.equal(seen, 2);
  assert.deepEqual(new Uint8Array(Buffer.concat(extracted)), payload);

  let pos = 0;
  const seekRead = (max) => {
    const chunk = streamedArchive.subarray(pos, pos + Math.min(3, max));
    pos += chunk.length;
    return chunk;
  };
  const seek = (offset, whence) => {
    pos = offset + [0, pos, streamedArchive.length][whence];
    return pos;
  };
  const seekExtracted = [];
  let seekSeen = 0;
  decryptArchiveSeek(seekRead, seek, (entryPath, size) => {
    assert.equal(size, payload.length);
    if (seekSeen++ === 0) {
      assert.deepEqual(entryPath, encoder.encode("skip"));
      return null;
    }
    assert.deepEqual(entryPath, encoder.encode("keep"));
    return (chunk) => {
      seekExtracted.push(chunk);
      return chunk.length;
    };
  });
  assert.equal(seekSeen, 2);
  assert.deepEqual(new Uint8Array(Buffer.concat(seekExtracted)), payload);
}

assert.equal(engineFromExtension("rgssad"), Engine.Older);
assert.equal(engineFromExtension("RGSS2A"), Engine.Older);
assert.equal(engineFromExtension("rgss3a"), Engine.Vxace);
assert.equal(engineFromExtension("zip"), undefined);

assert.equal(isSafeEntryPath(encoder.encode("Data\\Map001.rvdata2")), true);
assert.equal(isSafeEntryPath(encoder.encode("..\\escape.png")), false);
assert.equal(isSafeEntryPath(encoder.encode("NUL.txt")), false);

assert.throws(() => decryptArchive(new Uint8Array()));
