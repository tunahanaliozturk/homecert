// Apple's verdict on each probe case: SecTrust with the SSL policy for the
// host, the chain's root as the only anchor (SecTrustSetAnchorCertificates),
// and no network fetches. This is the verifier Safari, URLSession and .NET on
// macOS use, without touching a keychain.
//
// Usage: swiftc -O verify.swift -o verify && ./verify <cases file>. Each line
// of the cases file is case, root file, chain file, host and port, separated
// by tabs. Prints "case<TAB>accept", "case<TAB>reject<TAB>reason", or
// "case<TAB>error<TAB>reason" when the files cannot be read.

import Foundation
import Security

func certificates(_ path: String) throws -> [SecCertificate] {
    let text = try String(contentsOfFile: path, encoding: .utf8)
    return text.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst().compactMap { block in
        let body = block.components(separatedBy: "-----END CERTIFICATE-----")[0]
            .components(separatedBy: .whitespacesAndNewlines).joined()
        guard let der = Data(base64Encoded: body) else { return nil }
        return SecCertificateCreateWithData(nil, der as CFData)
    }
}

let lines = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
    .split(separator: "\n")
for line in lines {
    let f = line.split(separator: "\t").map(String.init)
    do {
        let root = try certificates(f[1])[0]
        let chain = try certificates(f[2])
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, f[3] as CFString)
        guard SecTrustCreateWithCertificates(chain as CFArray, policy, &trust) == errSecSuccess,
              let trust else {
            print("\(f[0])\terror\tSecTrustCreateWithCertificates failed")
            continue
        }
        SecTrustSetAnchorCertificates(trust, [root] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        SecTrustSetNetworkFetchAllowed(trust, false)
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            print("\(f[0])\taccept")
        } else {
            let reason = error.map { CFErrorCopyDescription($0) as String } ?? "no error given"
            print("\(f[0])\treject\t\(reason.replacingOccurrences(of: "\n", with: " "))")
        }
    } catch {
        print("\(f[0])\terror\t\(error)")
    }
}
