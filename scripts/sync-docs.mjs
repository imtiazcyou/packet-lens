import { copyFileSync, mkdirSync, readdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const srcDir = resolve(__dirname, "../src");
const dstDir = resolve(__dirname, "../docs/src");
mkdirSync(dstDir, { recursive: true });

const files = readdirSync(srcDir).filter((f) => f.endsWith(".mjs"));
for (const file of files) {
  copyFileSync(resolve(srcDir, file), resolve(dstDir, file));
}
console.log(`Synced ${files.length} module(s) to docs/src`);
