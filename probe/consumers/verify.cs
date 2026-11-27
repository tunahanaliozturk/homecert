// .NET's verdict on each probe case: an SslStream handshake, as HttpClient
// makes it, with the chain's root as the only trust anchor (CustomRootTrust)
// and the host as the target host. The platform's own chain builder does the
// work: CryptoAPI on Windows, Security.framework on macOS, OpenSSL on Linux.
//
// Usage: dotnet run verify.cs -- <cases file>. Each line of the cases file is
// case, root file, chain file, host and port, separated by tabs. Prints
// "case<TAB>accept", "case<TAB>reject<TAB>reason" when the handshake refuses
// the certificate, or "case<TAB>error<TAB>reason" for anything else, so a
// broken harness cannot pass as a refusal. Needs the .NET 10 SDK or newer for
// file-based apps.

using System.Net.Security;
using System.Security.Authentication;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

foreach (var line in File.ReadAllLines(args[0]))
{
    var f = line.Split('\t');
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
        });
        Console.WriteLine($"{f[0]}\taccept");
    }
    catch (AuthenticationException e)
    {
        Console.WriteLine($"{f[0]}\treject\t{e.Message.ReplaceLineEndings(" ")}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"{f[0]}\terror\t{e.GetType().Name}: {e.Message.ReplaceLineEndings(" ")}");
    }
}
