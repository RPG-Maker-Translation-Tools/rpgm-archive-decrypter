// Pack a tileset from disk, without reading it into memory first.
import { closeSync, fstatSync, openSync, readSync, writeSync } from "node:fs";
import api from "../pkg-node/rpgmard_wasm.js";

const [source, output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node pack.mjs <Tileset1.png> <Tileset.rgss3a>");

const input = openSync(source, "r");
const archive = openSync(output, "wx");
const read = (maxBytes) => {
    const chunk = new Uint8Array(maxBytes);
    return chunk.subarray(0, readSync(input, chunk));
};
const tile = new api.StreamEntry(
    new TextEncoder().encode("Graphics\\Tilesets\\Tileset1.png"),
    fstatSync(input).size,
    read,
);
api.encryptArchiveStream([tile], api.Engine.Vxace, (chunk) => writeSync(archive, chunk));
closeSync(archive);
closeSync(input);
