import { readFile, writeFile } from "node:fs/promises";
import api from "../pkg-node/rpgmard_wasm.js";

const [source, output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node basic.mjs Game.rgss3a selection.rgss3a");

const entries = api.decryptArchive(await readFile(source));
const first = entries.shift();
if (!first || !api.isSafeEntryPath(first.path)) throw new Error("Missing or unsafe first entry");
console.log("Selected", new TextDecoder().decode(first.path));
for (const entry of entries) entry.free();
const packed = api.encryptArchive([first], api.Engine.Vxace);
await writeFile(output, packed, { flag: "wx" });
