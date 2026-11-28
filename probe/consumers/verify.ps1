# Windows PowerShell's verdict on each probe case, from CryptoAPI as Schannel
# uses it: CertGetCertificateChain with a chain engine whose only trusted root
# is the chain's root (hExclusiveRoot, an in-memory store), then
# CertVerifyCertificateChainPolicy with the SSL policy for the host.
#
# The first version allowed an unknown root instead (X509Chain with
# AllowUnknownCertificateAuthority). CryptoAPI then reports no name constraint
# errors at all, so every forged chain passed: a root has to be trusted before
# its constraints, or those of the intermediate, are checked. Nothing here is
# added to a certificate store.
#
# Usage: powershell -NoProfile -File verify.ps1 <cases file>. Each line of the
# cases file is case, root file, chain file, host and port, separated by tabs.
# Prints "case<TAB>accept", "case<TAB>reject<TAB>reason", or
# "case<TAB>error<TAB>reason".
#
# A refusal is a name constraint status bit on the chain, or a name mismatch
# from the SSL policy. Any other chain status (an untrusted root, a broken
# signature, a missing intermediate) or policy error means the harness built
# the wrong chain, so it is an error, as is a failed CryptoAPI call or a file
# that holds no certificate.

param([string]$Cases)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class ExclusiveRoot
{
    [StructLayout(LayoutKind.Sequential)]
    struct EngineConfig
    {
        public int cbSize;
        public IntPtr hRestrictedRoot, hRestrictedTrust, hRestrictedOther;
        public int cAdditionalStore;
        public IntPtr rghAdditionalStore;
        public int dwFlags, dwUrlRetrievalTimeout, MaximumCachedCertificates, CycleDetectionModulus;
        public IntPtr hExclusiveRoot, hExclusiveTrustedPeople;
        public int dwExclusiveFlags;
    }

    // CERT_CHAIN_PARA up to RequestedUsage, which asks for no usage.
    [StructLayout(LayoutKind.Sequential)]
    struct ChainPara
    {
        public int cbSize, dwType, cUsageIdentifier;
        public IntPtr rgpszUsageIdentifier;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SslPolicyPara
    {
        public int cbSize, dwAuthType, fdwChecks;
        public IntPtr pwszServerName;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PolicyPara
    {
        public int cbSize, dwFlags;
        public IntPtr pvExtraPolicyPara;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PolicyStatus
    {
        public int cbSize, dwError, lChainIndex, lElementIndex;
        public IntPtr pvExtraPolicyStatus;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    static extern IntPtr CertOpenStore(IntPtr provider, int encoding, IntPtr prov, int flags, IntPtr para);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr cert, int disposition, IntPtr added);
    [DllImport("crypt32.dll")]
    static extern bool CertCloseStore(IntPtr store, int flags);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertCreateCertificateChainEngine(ref EngineConfig config, out IntPtr engine);
    [DllImport("crypt32.dll")]
    static extern void CertFreeCertificateChainEngine(IntPtr engine);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertGetCertificateChain(IntPtr engine, IntPtr cert, IntPtr time, IntPtr store,
        ref ChainPara para, int flags, IntPtr reserved, out IntPtr chain);
    [DllImport("crypt32.dll")]
    static extern void CertFreeCertificateChain(IntPtr chain);
    [DllImport("crypt32.dll", SetLastError = true)]
    static extern bool CertVerifyCertificateChainPolicy(IntPtr policy, IntPtr chain, ref PolicyPara para,
        ref PolicyStatus status);

    // CERT_TRUST_INVALID_NAME_CONSTRAINTS, HAS_NOT_SUPPORTED_NAME_CONSTRAINT,
    // HAS_NOT_DEFINED_NAME_CONSTRAINT, HAS_NOT_PERMITTED_NAME_CONSTRAINT and
    // HAS_EXCLUDED_NAME_CONSTRAINT.
    const int NameConstraintBits = 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000;
    const int CertECnNoMatch = unchecked((int)0x800B010F);

    static IntPtr MemoryStore(IntPtr[] certs)
    {
        // CERT_STORE_PROV_MEMORY
        IntPtr store = CertOpenStore(new IntPtr(2), 0, IntPtr.Zero, 0, IntPtr.Zero);
        if (store == IntPtr.Zero) throw new Win32Exception();
        foreach (IntPtr cert in certs)
        {
            // CERT_STORE_ADD_ALWAYS
            if (!CertAddCertificateContextToStore(store, cert, 4, IntPtr.Zero))
            {
                Win32Exception failed = new Win32Exception();
                CertCloseStore(store, 0);
                throw failed;
            }
        }
        return store;
    }

    // Returns null when the chain and the host are accepted, or why they
    // were refused. Throws when the harness is at fault.
    public static string Verify(IntPtr root, IntPtr leaf, IntPtr[] intermediates, string host)
    {
        IntPtr roots = IntPtr.Zero, others = IntPtr.Zero;
        IntPtr engine = IntPtr.Zero, chain = IntPtr.Zero, name = IntPtr.Zero, ssl = IntPtr.Zero;
        try
        {
            roots = MemoryStore(new IntPtr[] { root });
            others = MemoryStore(intermediates);
            EngineConfig config = new EngineConfig();
            config.cbSize = Marshal.SizeOf(typeof(EngineConfig));
            config.hExclusiveRoot = roots;
            if (!CertCreateCertificateChainEngine(ref config, out engine)) throw new Win32Exception();

            ChainPara para = new ChainPara();
            para.cbSize = Marshal.SizeOf(typeof(ChainPara));
            if (!CertGetCertificateChain(engine, leaf, IntPtr.Zero, others, ref para, 0, IntPtr.Zero, out chain))
                throw new Win32Exception();
            // CERT_CHAIN_CONTEXT: cbSize, then TrustStatus.dwErrorStatus.
            int status = Marshal.ReadInt32(chain, 4);
            if (status != 0)
            {
                string why = "chain error status 0x" + status.ToString("x");
                if ((status & NameConstraintBits) == 0) throw new InvalidOperationException(why);
                if ((status & 0x4000) != 0) why += " (HasNotPermittedNameConstraint)";
                if ((status & 0x8000) != 0) why += " (HasExcludedNameConstraint)";
                return why;
            }

            name = Marshal.StringToHGlobalUni(host);
            SslPolicyPara sslPara = new SslPolicyPara();
            sslPara.cbSize = Marshal.SizeOf(typeof(SslPolicyPara));
            sslPara.dwAuthType = 2; // AUTHTYPE_SERVER
            sslPara.pwszServerName = name;
            ssl = Marshal.AllocHGlobal(sslPara.cbSize);
            Marshal.StructureToPtr(sslPara, ssl, false);
            PolicyPara policy = new PolicyPara();
            policy.cbSize = Marshal.SizeOf(typeof(PolicyPara));
            policy.pvExtraPolicyPara = ssl;
            PolicyStatus result = new PolicyStatus();
            result.cbSize = Marshal.SizeOf(typeof(PolicyStatus));
            // CERT_CHAIN_POLICY_SSL
            if (!CertVerifyCertificateChainPolicy(new IntPtr(4), chain, ref policy, ref result))
                throw new Win32Exception();
            if (result.dwError == CertECnNoMatch) return "SSL policy error 0x800b010f (CERT_E_CN_NO_MATCH)";
            if (result.dwError != 0)
                throw new InvalidOperationException("SSL policy error 0x" + result.dwError.ToString("x"));
            return null;
        }
        finally
        {
            if (ssl != IntPtr.Zero) Marshal.FreeHGlobal(ssl);
            if (name != IntPtr.Zero) Marshal.FreeHGlobal(name);
            if (chain != IntPtr.Zero) CertFreeCertificateChain(chain);
            if (engine != IntPtr.Zero) CertFreeCertificateChainEngine(engine);
            if (others != IntPtr.Zero) CertCloseStore(others, 0);
            if (roots != IntPtr.Zero) CertCloseStore(roots, 0);
        }
    }
}
'@

function Read-Pem([string]$Path) {
    $text = [IO.File]::ReadAllText($Path)
    [regex]::Matches($text, '-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----') | ForEach-Object {
        New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($_.Groups[1].Value))
    }
}

foreach ($line in [IO.File]::ReadAllLines($Cases)) {
    $f = $line.Split("`t")
    try {
        $roots = @(Read-Pem $f[1])
        $certs = @(Read-Pem $f[2])
        if ($roots.Count -eq 0) { throw "no certificate in $($f[1])" }
        if ($certs.Count -eq 0) { throw "no certificate in $($f[2])" }
        # Everything after the leaf; @() keeps a one-certificate chain empty.
        $others = [IntPtr[]]@($certs | Select-Object -Skip 1 | ForEach-Object { $_.Handle })
        $why = [ExclusiveRoot]::Verify($roots[0].Handle, $certs[0].Handle, $others, $f[3])
        if ($null -eq $why) { "$($f[0])`taccept" } else { "$($f[0])`treject`t$why" }
    } catch {
        "$($f[0])`terror`t$($_.Exception.Message)"
    }
}
