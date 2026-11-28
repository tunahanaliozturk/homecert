//! Writes the fixtures of the consumer probe (milestone M2, `probe/README.md`).
//!
//! ```text
//! cargo run --example probe_fixtures -- <new directory>
//! ```
//!
//! Each chain gets a directory with `root.pem` (the trust anchor),
//! `chain.pem` (the leaf, then the intermediate) and `key.pem` (the leaf's
//! key, written owner-only through homecert's own `write_file`).
//! `cases.tsv` lists each case as `case <TAB> chain <TAB> host`.
//!
//! The good chain comes from homecert itself. The forged ones are made the
//! way someone holding a copy of `issuer-key.pem` would make them: with rcgen
//! directly, not through `issue`, which would refuse. One of them needs a root
//! key, which homecert never keeps, so it exists only here. The root keys made
//! here are never written. One forged leaf is for a name inside the
//! constraints, which every consumer must accept.

use std::error::Error;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use homecert::ca::{Ca, LeafDays};
use homecert::files::{Access, Overwrite, write_file};
use homecert::names::{Constraints, SubjectName};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, SanType,
};
use time::{Duration, OffsetDateTime};

/// A certificate chain to serve and verify.
struct Chain {
    name: &'static str,
    root_pem: String,
    /// What the server sends: the leaf, then the intermediate.
    served_pem: String,
    key_pem: String,
}

/// What a verifier is asked: is the chain's leaf good for `host` with the
/// chain's root as the only anchor?
struct Case {
    name: &'static str,
    chain: &'static str,
    host: &'static str,
}

/// The cases, with the verdict of a verifier that enforces name constraints
/// in every certificate of the path, the root included. `probe/expected.toml`
/// holds the verdict of each real consumer.
const CASES: [(Case, bool); 9] = [
    (case("good", "good", "app.test"), true),
    (case("good-ip", "good", "127.0.0.1"), true),
    (
        case("forged-constrained", "forged-constrained", "example.com"),
        false,
    ),
    (
        case(
            "forged-unconstrained-intermediate",
            "forged-unconstrained-intermediate",
            "example.com",
        ),
        false,
    ),
    (case("forged-ip", "forged-ip", "10.0.0.5"), false),
    (
        case(
            "forged-unconstrained-intermediate-ip",
            "forged-unconstrained-intermediate-ip",
            "10.0.0.5",
        ),
        false,
    ),
    (case("forged-in-range", "forged-in-range", "app.test"), true),
    (case("control", "control", "example.com"), true),
    (case("control-ip", "control", "10.0.0.5"), true),
];

const fn case(name: &'static str, chain: &'static str, host: &'static str) -> Case {
    Case { name, chain, host }
}

/// Builds every chain. `now` is the start of every validity period.
fn chains(now: OffsetDateTime) -> Result<Vec<Chain>, Box<dyn Error>> {
    let later = now + Duration::days(30);
    let local = Constraints::local();

    // homecert's own CA and a leaf from `issue`.
    let ca = Ca::create(local.clone(), now)?;
    let good = ca.issue(
        &[
            SubjectName::parse("app.test")?,
            SubjectName::parse("localhost")?,
            SubjectName::parse("127.0.0.1")?,
        ],
        LeafDays::new(30)?,
        now,
    )?;

    // A copy of homecert's issuer key, used without homecert.
    let stolen_key = KeyPair::from_pem(&ca.issuer_key_pem())?;
    let stolen = Issuer::from_ca_cert_pem(ca.issuer_pem(), &stolen_key)?;
    let forge = |name: &'static str, host: &str| -> Result<Chain, Box<dyn Error>> {
        let (leaf_pem, key_pem) = leaf(host, &stolen, now, later)?;
        Ok(Chain {
            name,
            root_pem: ca.root_pem().to_owned(),
            served_pem: leaf_pem + ca.issuer_pem(),
            key_pem,
        })
    };

    Ok(vec![
        Chain {
            name: "good",
            root_pem: ca.root_pem().to_owned(),
            served_pem: good.chain_pem().to_owned(),
            key_pem: good.key_pem().to_owned(),
        },
        forge("forged-constrained", "example.com")?,
        forge("forged-ip", "10.0.0.5")?,
        // The same copy of the key, for a name inside the constraints: every
        // consumer must accept it, so a consumer that refuses the forged
        // leaves for any reason but the constraints fails here.
        forge("forged-in-range", "app.test")?,
        // A root with homecert's constraints whose key was kept, and an
        // intermediate under it without any.
        hand_built(
            "forged-unconstrained-intermediate",
            Some(&local),
            "example.com",
            now,
            later,
        )?,
        // The same, for an address outside 127.0.0.0/8: whether the root's
        // IP constraints are enforced.
        hand_built(
            "forged-unconstrained-intermediate-ip",
            Some(&local),
            "10.0.0.5",
            now,
            later,
        )?,
        // Nothing constrained anywhere: every consumer must accept this, or
        // the harness cannot tell a refusal from a failure.
        hand_built("control", None, "example.com 10.0.0.5", now, later)?,
    ])
}

/// A root (constrained to `root_constraints`, if any), an intermediate
/// without constraints, and a leaf for the space-separated `hosts`.
fn hand_built(
    name: &'static str,
    root_constraints: Option<&Constraints>,
    hosts: &str,
    now: OffsetDateTime,
    later: OffsetDateTime,
) -> Result<Chain, Box<dyn Error>> {
    let mut root_params = ca_params(&format!("probe {name} root"), now, later, 1);
    root_params.name_constraints = root_constraints.map(name_constraints);
    let root = CertifiedIssuer::self_signed(root_params, KeyPair::generate()?)?;
    let mut issuer_params = ca_params(&format!("probe {name} issuer"), now, later, 0);
    issuer_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = CertifiedIssuer::signed_by(issuer_params, KeyPair::generate()?, &root)?;
    let (leaf_pem, key_pem) = leaf(hosts, &issuer, now, later)?;
    Ok(Chain {
        name,
        root_pem: root.pem(),
        served_pem: leaf_pem + &issuer.pem(),
        key_pem,
    })
}

fn ca_params(
    common_name: &str,
    now: OffsetDateTime,
    later: OffsetDateTime,
    path_len: u8,
) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.not_before = now;
    params.not_after = later;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = path_len == 0;
    params
}

/// The same permitted subtrees homecert writes for a list with IP ranges.
fn name_constraints(constraints: &Constraints) -> NameConstraints {
    let mut permitted: Vec<GeneralSubtree> = constraints
        .dns()
        .iter()
        .map(|name| GeneralSubtree::DnsName(name.as_str().to_owned()))
        .collect();
    permitted.extend(constraints.ip().iter().map(|net| {
        GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(net.addr(), net.prefix()))
    }));
    NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: Vec::new(),
    }
}

/// A server leaf for the space-separated `hosts`, signed by `issuer`. The CN
/// is the first DNS name; with only addresses there is none, as in homecert's
/// own leaves (ADR 0007), so no verifier rejects it for the CN alone.
fn leaf(
    hosts: &str,
    issuer: &Issuer<'_, impl rcgen::SigningKey>,
    now: OffsetDateTime,
    later: OffsetDateTime,
) -> Result<(String, String), Box<dyn Error>> {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    if let Some(dns) = hosts.split(' ').find(|h| h.parse::<IpAddr>().is_err()) {
        params.distinguished_name.push(DnType::CommonName, dns);
    }
    params.subject_alt_names = hosts
        .split(' ')
        .map(|host| match host.parse::<IpAddr>() {
            Ok(ip) => Ok(SanType::IpAddress(ip)),
            Err(_) => Ok(SanType::DnsName(host.try_into()?)),
        })
        .collect::<Result<_, rcgen::Error>>()?;
    params.not_before = now;
    params.not_after = later;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, issuer)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Writes every chain and `cases.tsv` into `out`, which must not exist yet.
fn write(out: &Path, chains: &[Chain]) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(out)?;
    for chain in chains {
        let dir = out.join(chain.name);
        fs::create_dir(&dir)?;
        let public = |file: &str, text: &str| {
            write_file(
                dir.join(file),
                text.as_bytes(),
                Access::Public,
                Overwrite::Refuse,
            )
        };
        public("root.pem", &chain.root_pem)?;
        public("chain.pem", &chain.served_pem)?;
        write_file(
            dir.join("key.pem"),
            chain.key_pem.as_bytes(),
            Access::OwnerOnly,
            Overwrite::Refuse,
        )?;
    }
    let cases: String = CASES
        .iter()
        .map(|(c, _)| [c.name, c.chain, c.host].join("\t") + "\n")
        .collect();
    write_file(
        out.join("cases.tsv"),
        cases.as_bytes(),
        Access::Public,
        Overwrite::Refuse,
    )?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let out = std::env::args_os()
        .nth(1)
        .ok_or("usage: probe_fixtures <new directory>")?;
    // An hour back, so a runner whose clock is a little behind still sees
    // every certificate as valid.
    let now = OffsetDateTime::now_utc() - Duration::hours(1);
    write(Path::new(&out), &chains(now)?)
}

#[cfg(test)]
mod tests {
    //! The fixtures checked by code that did not make them: rustls-webpki
    //! always, and `openssl verify` when OpenSSL is on `PATH`.

    use std::io::Write;
    use std::process::Command;

    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    use x509_parser::pem::Pem;

    use super::*;

    fn ders(pem: &str) -> Vec<CertificateDer<'static>> {
        Pem::iter_from_buffer(pem.as_bytes())
            .map(|p| CertificateDer::from(p.unwrap().contents))
            .collect()
    }

    fn fixtures() -> Vec<Chain> {
        chains(OffsetDateTime::now_utc() - Duration::hours(1)).unwrap()
    }

    fn chain<'a>(chains: &'a [Chain], case: &Case) -> &'a Chain {
        chains.iter().find(|c| c.name == case.chain).unwrap()
    }

    /// webpki's verdict, with any error other than a name constraint
    /// violation passed through, so a broken fixture cannot pass as a
    /// refusal.
    fn webpki_accepts(chain: &Chain, host: &str) -> Result<bool, webpki::Error> {
        let root = ders(&chain.root_pem).remove(0);
        let mut certs = ders(&chain.served_pem).into_iter();
        let end_entity = certs.next().unwrap();
        let intermediates: Vec<_> = certs.collect();
        let anchors = [webpki::anchor_from_trusted_cert(&root)?];
        let cert = webpki::EndEntityCert::try_from(&end_entity)?;
        let result = cert.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &intermediates,
            UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        );
        match result {
            Ok(_) => {}
            Err(webpki::Error::NameConstraintViolation) => return Ok(false),
            Err(e) => return Err(e),
        }
        cert.verify_is_valid_for_subject_name(&ServerName::try_from(host).unwrap())?;
        Ok(true)
    }

    #[test]
    fn webpki_gives_each_case_its_verdict() {
        let chains = fixtures();
        for (case, expected) in &CASES {
            let verdict = webpki_accepts(chain(&chains, case), case.host);
            assert_eq!(verdict, Ok(*expected), "{}", case.name);
        }
    }

    /// A copy of the issuer key signing a name inside the constraints gives a
    /// leaf every verifier accepts. Without this case, a consumer that
    /// refused the forged leaves for another reason, such as how they were
    /// signed, would show `reject` everywhere and pass.
    #[test]
    fn a_forged_leaf_for_an_in_range_name_is_accepted() {
        let chains = fixtures();
        let (case, ok) = CASES
            .iter()
            .find(|(c, _)| c.name == "forged-in-range")
            .expect("no forged-in-range case");
        assert!(*ok);
        let forged = chain(&chains, case);
        let constrained = chains
            .iter()
            .find(|c| c.name == "forged-constrained")
            .unwrap();
        // The same intermediate, so the same copy of its key signed both.
        assert_eq!(
            ders(&forged.served_pem)[1],
            ders(&constrained.served_pem)[1]
        );
        assert_eq!(webpki_accepts(forged, case.host), Ok(true));
    }

    /// The root's own constraints are probed for a name and, on their own,
    /// for an address: each leaf under the unconstrained intermediate holds
    /// only the case's host, so a refusal is about that one name.
    #[test]
    fn root_constraints_are_probed_for_a_name_and_for_an_address() {
        let chains = fixtures();
        for (name, is_ip) in [
            ("forged-unconstrained-intermediate", false),
            ("forged-unconstrained-intermediate-ip", true),
        ] {
            let (case, ok) = CASES
                .iter()
                .find(|(c, _)| c.name == name)
                .unwrap_or_else(|| panic!("no {name} case"));
            assert!(!ok, "{name}");
            assert_eq!(case.host.parse::<IpAddr>().is_ok(), is_ip, "{name}");
            let leaf = ders(&chain(&chains, case).served_pem).remove(0);
            let (_, cert) = x509_parser::parse_x509_certificate(&leaf).unwrap();
            let san = cert.subject_alternative_name().unwrap().unwrap();
            assert_eq!(san.value.general_names.len(), 1, "{name}");
        }
    }

    /// Every case names a chain that exists, both verdicts occur, and each
    /// chain serves a leaf and one intermediate. That the forged leaves fail
    /// for the constraints alone rests on two accepted cases: the control
    /// chain carries the same names with no constraint anywhere, and
    /// `forged-in-range` is signed with the same copy of the issuer key.
    #[test]
    fn the_cases_hold_both_verdicts_and_name_real_chains() {
        let chains = fixtures();
        assert!(CASES.iter().any(|(_, ok)| *ok) && CASES.iter().any(|(_, ok)| !*ok));
        for (case, _) in &CASES {
            assert!(chains.iter().any(|c| c.name == case.chain), "{}", case.name);
        }
        for chain in &chains {
            assert_eq!(ders(&chain.served_pem).len(), 2, "{}", chain.name);
            assert!(!chain.root_pem.contains("PRIVATE KEY"), "{}", chain.name);
        }
    }

    #[test]
    fn only_key_files_hold_a_key_and_a_rerun_is_refused() {
        let tmp = std::env::temp_dir().join(format!("homecert-probe-{}", std::process::id()));
        fs::remove_dir_all(&tmp).ok();
        let chains = fixtures();
        write(&tmp, &chains).unwrap();
        let mut written = Vec::new();
        for chain in &chains {
            for file in ["root.pem", "chain.pem", "key.pem"] {
                let text = fs::read_to_string(tmp.join(chain.name).join(file)).unwrap();
                written.push((file, text.contains("PRIVATE KEY")));
            }
        }
        let cases = fs::read_to_string(tmp.join("cases.tsv")).unwrap();
        // A second run into the same directory is refused.
        assert!(write(&tmp, &chains).is_err());
        fs::remove_dir_all(&tmp).ok();
        for (file, has_key) in written {
            assert_eq!(has_key, file == "key.pem", "{file}");
        }
        assert_eq!(cases.lines().count(), CASES.len());
        assert!(cases.starts_with("good\tgood\tapp.test\n"), "{cases}");
    }

    /// `openssl verify` with the chain's root as the only anchor, checking the
    /// host as a name or an address.
    fn openssl_accepts(dir: &Path, chain: &Chain, host: &str) -> Result<bool, String> {
        const END: &str = "-----END CERTIFICATE-----";
        let (leaf, rest) = chain.served_pem.split_once(END).unwrap();
        fs::write(dir.join("root.pem"), &chain.root_pem).unwrap();
        fs::write(dir.join("leaf.pem"), format!("{leaf}{END}\n")).unwrap();
        fs::write(dir.join("untrusted.pem"), rest).unwrap();
        let check = if host.parse::<IpAddr>().is_ok() {
            "-verify_ip"
        } else {
            "-verify_hostname"
        };
        let output = Command::new("openssl")
            .args([
                "verify",
                "-no-CApath",
                "-no-CAstore",
                "-purpose",
                "sslserver",
                check,
                host,
            ])
            .arg("-CAfile")
            .arg(dir.join("root.pem"))
            .arg("-untrusted")
            .arg(dir.join("untrusted.pem"))
            .arg(dir.join("leaf.pem"))
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() {
            Ok(true)
        } else if text.contains("subtree violation") {
            Ok(false)
        } else {
            Err(text)
        }
    }

    #[test]
    fn openssl_gives_each_case_its_verdict() {
        let version = Command::new("openssl").arg("version").output();
        match &version {
            Ok(out) if out.status.success() && out.stdout.starts_with(b"OpenSSL ") => {}
            other => {
                writeln!(
                    std::io::stderr(),
                    "skipped openssl_gives_each_case_its_verdict: no OpenSSL on PATH ({other:?})"
                )
                .unwrap();
                return;
            }
        }
        let tmp = std::env::temp_dir().join(format!("homecert-probe-ossl-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        let chains = fixtures();
        let wrong: Vec<String> = CASES
            .iter()
            .filter_map(|(case, expected)| {
                match openssl_accepts(&tmp, chain(&chains, case), case.host) {
                    Ok(verdict) if verdict == *expected => None,
                    other => Some(format!("{}: {other:?}", case.name)),
                }
            })
            .collect();
        fs::remove_dir_all(&tmp).ok();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
