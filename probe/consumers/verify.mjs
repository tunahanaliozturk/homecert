// Node's verdict on each probe case: a TLS handshake with the chain's root as
// the only CA and Node's own host name check.
//
// Usage: node verify.mjs <cases file>. Each line of the cases file is case,
// root file, chain file, host and port, separated by tabs. The connection
// goes to 127.0.0.1; the host is sent as SNI when it is a name and checked
// with tls.checkServerIdentity either way. Prints "case<TAB>accept",
// "case<TAB>reject<TAB>reason", or "case<TAB>error<TAB>reason".
//
// The handshake runs with rejectUnauthorized off, so that it completes
// whatever the certificate, and the verdict comes from what Node decided
// about the certificate: socket.authorizationError for the chain, then
// tls.checkServerIdentity for the host. A handshake that does not complete
// (a refused connection, a server that hangs up or sends an alert) never
// looked at a certificate, so it is an error, as is a root file that holds
// no certificate: Node would ignore it and verify against nothing.

import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import tls from "node:tls";

class Refused extends Error {}

function handshake(root, host, port) {
  return new Promise((resolve, reject) => {
    const ca = readFileSync(root);
    new X509Certificate(ca); // throws unless the file holds a certificate
    const socket = tls.connect({
      host: "127.0.0.1",
      port,
      ca,
      servername: isIP(host) ? undefined : host,
      rejectUnauthorized: false,
      // The host is checked below; Node's default check would use 127.0.0.1.
      checkServerIdentity: () => undefined,
    });
    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate();
      const authorized = socket.authorized;
      const why = socket.authorizationError;
      socket.destroy();
      if (!authorized) {
        reject(new Refused(String(why)));
        return;
      }
      const mismatch = tls.checkServerIdentity(host, cert);
      if (mismatch) {
        reject(new Refused(`${mismatch.code ?? ""} ${mismatch.message}`));
        return;
      }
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
    const verdict = e instanceof Refused ? "reject" : "error";
    console.log(`${name}\t${verdict}\t${e.code ?? ""} ${e.message}`.replace(/\n/g, " "));
  }
}
