// .NET's verdict on each probe case: an SslStream handshake, as HttpClient
// makes it, with the chain's root as the only trust anchor (CustomRootTrust)
// and the host as the target host. The platform's own chain builder does the
// work: CryptoAPI on Windows, Security.framework on macOS, OpenSSL on Linux.
//
// Usage: dotnet run verify.cs -- <cases file>. Each line of the cases file is
// case, root file, chain file, host and port, separated by tabs. Prints
// "case<TAB>accept", "case<TAB>reject<TAB>reason", or
// "case<TAB>error<TAB>reason". Needs the .NET 10 SDK or newer for file-based
// apps.
//
// The verdict comes from the certificate validation callback, which sees the
// SslPolicyErrors .NET computed: reject only when the callback ran and
// reported errors. A handshake that failed any other way (a refused
// connection, a server that hung up or sent an alert, a root file that does
// not parse) never judged a certificate, so it is an error, even when .NET
// reports it as an AuthenticationException.

using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

foreach (var line in File.ReadAllLines(args[0]))
{
    var f = line.Split('\t');
    SslPolicyErrors? seen = null;
    try
    {
        // CreateFromPemFile would look for a private key in the same file.
        var root = X509Certificate2.CreateFromPem(File.ReadAllText(f[1]));
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.Add(root);
        using var tcp = new TcpClient("127.0.0.1", int.Parse(f[4]));
        using var ssl = new SslStream(tcp.GetStream());
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = f[3],
            CertificateChainPolicy = policy,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, _, _, errors) =>
            {
                seen = errors;
                return errors == SslPolicyErrors.None;
            },
        });
        Console.WriteLine($"{f[0]}\taccept");
    }
    catch (Exception e) when (seen is { } errors && errors != SslPolicyErrors.None)
    {
        Console.WriteLine($"{f[0]}\treject\t{errors}: {e.Message.ReplaceLineEndings(" ")}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"{f[0]}\terror\t{e.GetType().Name}: {e.Message.ReplaceLineEndings(" ")}");
    }
}
