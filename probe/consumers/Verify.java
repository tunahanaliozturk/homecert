// Java's verdict on each probe case: a TLS handshake with the JDK's own
// trust manager, built from a key store that holds only the chain's root,
// as `cacerts` would, and HTTPS host name checking.
//
// Usage: java Verify.java <cases file>. Each line of the cases file is case,
// root file, chain file, host and port, separated by tabs. The socket goes to
// 127.0.0.1 and is told the host, so the host is checked as a name or an
// address. Prints "case<TAB>accept", "case<TAB>reject<TAB>reason", or
// "case<TAB>error<TAB>reason".
//
// Only a CertificateException in the handshake's cause chain is a refusal:
// the trust manager throws one (a ValidatorException or a host name
// mismatch) when it refuses the certificate. Any other failure (a refused
// connection, a server that hung up or sent an alert, which are
// SSLExceptions too) never judged a certificate, so it is an error, as is a
// root file that cannot be read or parsed.

import java.io.FileInputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

public class Verify {
    static SSLContext context(String rootFile) throws Exception {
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
        return context;
    }

    static void handshake(SSLContext context, String host, int port) throws Exception {
        try (Socket plain = new Socket("127.0.0.1", port);
             SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(plain, host, port, true)) {
            SSLParameters params = socket.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(params);
            socket.startHandshake();
        }
    }

    static String describe(Throwable e) {
        return String.valueOf(e).replace('\n', ' ');
    }

    public static void main(String[] args) throws Exception {
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            String[] f = line.split("\t");
            SSLContext context;
            try {
                context = context(f[1]);
            } catch (Exception e) {
                System.out.println(f[0] + "\terror\troot: " + describe(e));
                continue;
            }
            try {
                handshake(context, f[3], Integer.parseInt(f[4]));
                System.out.println(f[0] + "\taccept");
            } catch (Exception e) {
                Throwable refusal = null;
                for (Throwable cause = e; cause != null; cause = cause.getCause()) {
                    if (cause instanceof CertificateException) {
                        refusal = cause;
                    }
                }
                if (refusal != null) {
                    System.out.println(f[0] + "\treject\t" + describe(refusal));
                } else {
                    System.out.println(f[0] + "\terror\t" + describe(e));
                }
            }
        }
    }
}
