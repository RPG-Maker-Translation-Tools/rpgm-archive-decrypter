// Extract an archive into a new directory, skipping unsafe names and names that are not UTF-8.
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import api from "../pkg-node/rpgmard_wasm.js";

const [source, output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node extract.mjs <Game.rgss3a> <new directory>");

const entries = api.decryptArchive(await readFile(source));
// Use "shift_jis" for archives that store Japanese names in Shift JIS.
const decoder = new TextDecoder("utf-8", { fatal: true });
const encoder = new TextEncoder();
// Run from a directory only you can write to. An existing one is refused.
await mkdir(output);

for (const entry of entries) {
    let name;
    try {
        name = decoder.decode(entry.path);
    } catch {
        console.warn("Skipping an entry whose name does not match the encoding");
    }
    if (name !== undefined && api.isSafeEntryPath(encoder.encode(name))) {
        const target = join(output, ...name.split(/[\\/]/));
        await mkdir(dirname(target), { recursive: true });
        await writeFile(target, entry.data, { flag: "wx" }).catch((error) => {
            if (error.code !== "EEXIST") throw error;
            console.warn("Skipping", target, "which already exists");
        });
    }
    entry.free();
}
