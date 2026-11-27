// Node's verdict on each probe case: a TLS handshake with the chain's root as
// the only CA and Node's own host name check.
//
// Usage: node verify.mjs <cases file>. Each line of the cases file is case,
// root file, chain file, host and port, separated by tabs. The connection
// goes to 127.0.0.1; the host is sent as SNI when it is a name and checked
// with tls.checkServerIdentity either way. Prints "case<TAB>accept",
// "case<TAB>reject<TAB>reason", or "case<TAB>error<TAB>reason" when the
// connection itself failed, so a broken harness cannot pass as a refusal.

import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import tls from "node:tls";

function handshake(root, host, port) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: "127.0.0.1",
      port,
      ca: readFileSync(root),
      servername: isIP(host) ? undefined : host,
      checkServerIdentity: (_, cert) => tls.checkServerIdentity(host, cert),
    });
    socket.once("secureConnect", () => {
      socket.destroy();
      resolve();
    });
    socket.once("error", reject);
  });
}

for (const line of readFileSync(process.argv[2], "utf8").split("\n")) {
  if (!line) continue;
  const [name, root, , host, port] = line.split("\t");
  try {
    await handshake(root, host, Number(port));
    console.log(`${name}\taccept`);
  } catch (e) {
    // A system call error (ECONNREFUSED, ETIMEDOUT) is the harness's fault.
    const verdict = e.syscall ? "error" : "reject";
    console.log(`${name}\t${verdict}\t${e.code ?? ""} ${e.message}`.replace(/\n/g, " "));
  }
}
