// Java's verdict on each probe case: a TLS handshake with the JDK's own
// trust manager, built from a key store that holds only the chain's root,
// as `cacerts` would, and HTTPS host name checking.
//
// Usage: java Verify.java <cases file>. Each line of the cases file is case,
// root file, chain file, host and port, separated by tabs. The socket goes to
// 127.0.0.1 and is told the host, so the host is checked as a name or an
// address. Prints "case<TAB>accept", "case<TAB>reject<TAB>reason" when TLS or
// the certificate path fails, or "case<TAB>error<TAB>reason" for anything else,
// so a broken harness cannot pass as a refusal.

import java.io.FileInputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

public class Verify {
    static void handshake(String rootFile, String host, int port) throws Exception {
        X509Certificate root;
        try (var in = new FileInputStream(rootFile)) {
            root = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        store.setCertificateEntry("root", root);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
        tmf.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, tmf.getTrustManagers(), null);
        try (Socket plain = new Socket("127.0.0.1", port);
             SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(plain, host, port, true)) {
            SSLParameters params = socket.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(params);
            socket.startHandshake();
        }
    }

    public static void main(String[] args) throws Exception {
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] f = line.split("\t");
            try {
                handshake(f[1], f[3], Integer.parseInt(f[4]));
                System.out.println(f[0] + "\taccept");
            } catch (Exception e) {
                boolean refused = false;
                Throwable cause = e;
                while (true) {
                    refused |= cause instanceof SSLException || cause instanceof CertificateException;
                    if (cause.getCause() == null) {
                        break;
                    }
                    cause = cause.getCause();
                }
                String verdict = refused ? "reject" : "error";
                System.out.println(f[0] + "\t" + verdict + "\t" + String.valueOf(cause).replace('\n', ' '));
            }
        }
    }
}
