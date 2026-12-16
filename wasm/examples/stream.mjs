// Write an archive, then read it forward-only and with seeking.
import { closeSync, fstatSync, openSync, readSync, writeSync } from "node:fs";
import api from "../pkg-node/rpgmard_wasm.js";

const [output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node stream.mjs <new.rgss3a>");

const text = new TextEncoder();
const decode = new TextDecoder();
const memoryEntry = (path, content) => {
    let data = text.encode(content);
    return new api.StreamEntry(text.encode(path), data.length, (maxBytes) => {
        const chunk = data.subarray(0, maxBytes);
        data = data.subarray(chunk.length);
        return chunk;
    });
};

let file = openSync(output, "wx");
api.encryptArchiveStream(
    [memoryEntry("Data\\Actors.rvdata2", "actors"), memoryEntry("Data\\Items.rvdata2", "items")],
    api.Engine.Vxace,
    (chunk) => writeSync(file, chunk),
);
closeSync(file);

file = openSync(output, "r");
let position = 0;
const read = (maxBytes) => {
    const chunk = new Uint8Array(maxBytes);
    const count = readSync(file, chunk, 0, maxBytes, position);
    position += count;
    return chunk.subarray(0, count);
};
// Forward-only: the callback returned for an entry receives its payload.
api.decryptArchiveStream(read, (path, size) => {
    console.log(`${decode.decode(path)}: ${size} bytes`);
    return (chunk) => {
        console.log(`  ${decode.decode(chunk)}`);
        return chunk.length;
    };
});

// With seeking, skipped payloads are never read.
position = 0;
const seek = (offset, whence) => {
    position = offset + [0, position, fstatSync(file).size][whence];
    return position;
};
api.decryptArchiveSeek(read, seek, (path, size) => {
    console.log(`${decode.decode(path)}: ${size} bytes, skipped`);
    return null;
});
closeSync(file);
