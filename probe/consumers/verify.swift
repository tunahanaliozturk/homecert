// Apple's verdict on each probe case: SecTrust with the SSL policy for the
// host, the chain's root as the only anchor (SecTrustSetAnchorCertificates),
// and no network fetches. This is the verifier Safari, URLSession and .NET on
// macOS use, without touching a keychain.
//
// Usage: swiftc -O verify.swift -o verify && ./verify <cases file>. Each line
// of the cases file is case, root file, chain file, host and port, separated
// by tabs. Prints "case<TAB>accept", "case<TAB>reject<TAB>reason", or
// "case<TAB>error<TAB>reason".
//
// Only SecTrustEvaluateWithError returning false is a refusal. A file that
// cannot be read, holds no certificate or a block that does not decode, and
// any Security call that fails while the trust is being set up, is an error:
// otherwise a bad root file would leave an empty anchor list, and every case
// would be refused for that alone.

import Foundation
import Security

struct HarnessError: Error, CustomStringConvertible {
    let description: String
}

func certificates(_ path: String) throws -> [SecCertificate] {
    let text = try String(contentsOfFile: path, encoding: .utf8)
    let blocks = text.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst()
    if blocks.isEmpty {
        throw HarnessError(description: "no certificate in \(path)")
    }
    return try blocks.map { (block: String) throws -> SecCertificate in
        let body = block.components(separatedBy: "-----END CERTIFICATE-----")[0]
            .components(separatedBy: .whitespacesAndNewlines).joined()
        guard let der = Data(base64Encoded: body),
              let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            throw HarnessError(description: "a certificate in \(path) does not decode")
        }
        return cert
    }
}

func check(_ status: OSStatus, _ call: String) throws {
    if status != errSecSuccess {
        throw HarnessError(description: "\(call) failed with OSStatus \(status)")
    }
}

let lines = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
    .split(separator: "\n")
for line in lines {
    let f = line.split(separator: "\t").map(String.init)
    do {
        let root = try certificates(f[1])[0]
        let chain = try certificates(f[2])
        let policy = SecPolicyCreateSSL(true, f[3] as CFString)
        var created: SecTrust?
        try check(SecTrustCreateWithCertificates(chain as CFArray, policy, &created),
                  "SecTrustCreateWithCertificates")
        guard let trust = created else {
            throw HarnessError(description: "SecTrustCreateWithCertificates gave no trust")
        }
        try check(SecTrustSetAnchorCertificates(trust, [root] as CFArray),
                  "SecTrustSetAnchorCertificates")
        try check(SecTrustSetAnchorCertificatesOnly(trust, true),
                  "SecTrustSetAnchorCertificatesOnly")
        try check(SecTrustSetNetworkFetchAllowed(trust, false),
                  "SecTrustSetNetworkFetchAllowed")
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
