// An HTTPS server as a Node developer writes one, given homecert's files.
// Usage: node server.mjs <chain file> <key file>. Prints the port, then
// serves on 127.0.0.1 until its standard input ends.

import { readFileSync } from "node:fs";
import https from "node:https";

const [chain, key] = process.argv.slice(2);
const server = https.createServer(
  { cert: readFileSync(chain), key: readFileSync(key) },
  (_, res) => res.end("ok\n"),
);
server.listen(0, "127.0.0.1", () => console.log(server.address().port));
process.stdin.on("end", () => process.exit(0));
process.stdin.resume();
