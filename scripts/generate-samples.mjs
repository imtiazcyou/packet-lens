import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateNormalWebPcap,
  generateSuspiciousBeaconPcap,
  generateSampleHar,
} from "../src/samples.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(__dirname, "../docs/samples");
mkdirSync(outDir, { recursive: true });

const normalPcap = generateNormalWebPcap();
const beaconPcap = generateSuspiciousBeaconPcap();
const harJson = JSON.stringify(generateSampleHar(), null, 2);

writeFileSync(resolve(outDir, "web-dns-normal.pcap"), normalPcap);
writeFileSync(resolve(outDir, "suspicious-c2-beacon.pcap"), beaconPcap);
writeFileSync(resolve(outDir, "api-trace.har"), harJson + "\n", "utf8");

console.log("Generated samples in docs/samples:", {
  "web-dns-normal.pcap": normalPcap.length,
  "suspicious-c2-beacon.pcap": beaconPcap.length,
  "api-trace.har": harJson.length,
});
