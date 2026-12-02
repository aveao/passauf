///! What cryptography a document uses, gathered in one list
///
/// Each mechanism a document offers sits in a different file: PACE in
/// EF.CardAccess, Chip Authentication keys in EF.CardSecurity and DG14, Active
/// Authentication in DG15, the Document Signer and the Country Signing CA in
/// EF.SOD. This collects the algorithm and key size of each, so a reader can
/// see at a glance what a document relies on, for example when a class of key
/// is called into question and they want to know whether their document has
/// one.
///
/// It reports what the document says about itself. Nothing in it is verified:
/// the keys and certificates are read, not checked, and a forged document can
/// describe itself however it likes.
use crate::dg_parsers::certificates::SodSigner;
use crate::dg_parsers::public_keys::{describe_public_key, describe_signer_key};
use crate::dg_parsers::security_infos::{describe_domain_parameters, describe_parameter_id};
use crate::pace::oids::KeyAgreement;
use crate::session::DocumentRead;
use crate::types::{ParsedDataGroup, SecurityInfo, SecurityInfoContent};

/// One mechanism, and what the document uses for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    /// E.g. "PACE", "Chip Authentication key", "Country Signing CA key".
    pub mechanism: String,
    /// Algorithm and size, e.g. "EC, BrainpoolP256r1 (domain parameter 13)".
    pub description: String,
    /// The file it was read from.
    pub source: String,
}

fn entry(mechanism: &str, description: String, source: &str) -> InventoryEntry {
    return InventoryEntry {
        mechanism: mechanism.to_string(),
        description,
        source: source.to_string(),
    };
}

/// The SecurityInfos a file holds, if it is one of the three that have them.
fn security_infos(parsed: &ParsedDataGroup) -> Option<&[SecurityInfo]> {
    return match parsed {
        ParsedDataGroup::EFCardAccess(card_access) => Some(&card_access.security_infos),
        ParsedDataGroup::EFCardSecurity(card_security) => Some(&card_security.security_infos),
        ParsedDataGroup::EFDG14(dg14) => Some(&dg14.security_infos),
        _ => None,
    };
}

/// Every mechanism the read turned up, in the order a read meets them.
pub fn cryptography(read: &DocumentRead) -> Vec<InventoryEntry> {
    let mut entries: Vec<InventoryEntry> = vec![];

    // PACE, from EF.CardAccess, which is what a reader chooses from.
    if let Some(ParsedDataGroup::EFCardAccess(card_access)) = read
        .file("EF.CardAccess")
        .and_then(|file| file.parsed.as_ref())
    {
        for pace_info in card_access.pace_infos() {
            let parameters = match pace_info.parameter_id {
                Some(parameter_id) => describe_parameter_id(parameter_id),
                None => "no domain parameter ID".to_string(),
            };
            entries.push(entry(
                "PACE",
                format!("{} on {}", pace_info.algorithm, parameters),
                "EF.CardAccess",
            ));
        }
    }

    // Chip Authentication keys, which EF.CardSecurity and DG14 can both carry.
    // The same key in both is one key.
    let mut chip_keys: Vec<(Vec<u8>, InventoryEntry)> = vec![];
    for file in read.files.iter() {
        let infos = match file.parsed.as_ref().and_then(security_infos) {
            Some(infos) if file.name != "EF.CardAccess" => infos,
            _ => continue,
        };
        for info in infos.iter() {
            let key = match &info.content {
                SecurityInfoContent::ChipAuthenticationPublicKey(key) => key,
                _ => continue,
            };
            if let Some((_, existing)) = chip_keys
                .iter_mut()
                .find(|(public_key, _)| *public_key == key.public_key)
            {
                existing.source = format!("{}, {}", existing.source, file.name);
                continue;
            }
            let kind = match key.key_agreement {
                KeyAgreement::Ecdh => "EC",
                KeyAgreement::Dh => "DH",
            };
            let mut description = format!(
                "{}, {}",
                kind,
                describe_domain_parameters(&key.domain_parameters, Some(&key.public_key))
            );
            if let Some(key_id) = key.key_id {
                description.push_str(&format!(", key {}", key_id));
            }
            chip_keys.push((
                key.public_key.clone(),
                entry("Chip Authentication key", description, file.name),
            ));
        }
    }
    entries.extend(chip_keys.into_iter().map(|(_, entry)| entry));

    // Active Authentication: the key in DG15, and for ECDSA the algorithm DG14 names.
    if let Some(ParsedDataGroup::EFDG15(dg15)) =
        read.file("EF.DG15").and_then(|file| file.parsed.as_ref())
    {
        let mut description = describe_public_key(&dg15.public_key);
        let algorithm = read
            .file("EF.DG14")
            .and_then(|file| file.parsed.as_ref())
            .and_then(security_infos)
            .and_then(|infos| {
                infos.iter().find_map(|info| match &info.content {
                    SecurityInfoContent::ActiveAuthentication(aa) => Some(
                        crate::dg_parsers::public_keys::describe_signature_algorithm(
                            &aa.signature_algorithm,
                        ),
                    ),
                    _ => None,
                })
            });
        if let Some(algorithm) = algorithm {
            description.push_str(&format!(", signing with {}", algorithm));
        }
        entries.push(entry("Active Authentication key", description, "EF.DG15"));
    }

    // The signatures and hashes behind Passive Authentication, from EF.SOD.
    if let Some(ParsedDataGroup::EFSOD(security_object)) =
        read.file("EF.SOD").and_then(|file| file.parsed.as_ref())
    {
        entries.extend(signer_entries(&security_object.signer));
        entries.push(entry(
            "Data group hashes",
            security_object.hash_algorithm.to_string(),
            "EF.SOD",
        ));
    }

    return entries;
}

/// The Document Signer's key and signature, and what can be told of the
/// Country Signing CA's key from its signature on the Document Signer.
fn signer_entries(signer: &SodSigner) -> Vec<InventoryEntry> {
    let mut entries = vec![];
    if let Some(certificate) = &signer.certificate {
        if let Some(public_key) = &certificate.public_key {
            entries.push(entry(
                "Document Signer key",
                describe_public_key(public_key),
                "EF.SOD",
            ));
        }
        let mut validity = vec![];
        if let Some(not_before) = &certificate.not_before {
            validity.push(format!("from {}", not_before));
        }
        if let Some(not_after) = &certificate.not_after {
            validity.push(format!("until {}", not_after));
        }
        if !validity.is_empty() {
            entries.push(entry(
                "Document Signer certificate",
                format!("valid {}", validity.join(" ")),
                "EF.SOD",
            ));
        }
        // The CSCA's certificate is not on the chip, so its key is known only
        // by the signature it left on the Document Signer's.
        let csca_key = describe_signer_key(&certificate.signature)
            .unwrap_or_else(|| "size unknown".to_string());
        entries.push(entry(
            "Country Signing CA key",
            format!(
                "{}, signing with {}",
                csca_key, certificate.signature.algorithm
            ),
            "EF.SOD",
        ));
        if !certificate.issuer.is_empty() {
            entries.push(entry(
                "Country Signing CA",
                certificate.issuer.clone(),
                "EF.SOD",
            ));
        }
    }
    if let Some(signature) = &signer.signature {
        entries.push(entry(
            "EF.SOD signature",
            signature.algorithm.clone(),
            "EF.SOD",
        ));
    }
    return entries;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::read_from_files;

    fn hex(text: &str) -> Vec<u8> {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        return (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).unwrap())
            .collect();
    }

    /// A document rebuilt from files, with PACE in EF.CardAccess, the same Chip
    /// Authentication key in EF.CardSecurity and DG14, and a signed EF.SOD.
    #[test]
    fn lists_every_mechanism_once() {
        let key_info = hex("30620609 04007F00 07020201 02305230
             0C060704 007F0007 01020201 0D034200
             04187270 9494399E 7470A643 1BE25E83
             EEE24FEA 568C2ED2 8DB48E05 DB3A610D
             C884D256 A40E35EF CB59BF67 53D3A489
             D28C7A4D 973C2DA1 38A6E7A4 A08F68E1
             6F02010D");
        let pace = hex("3012 060A 04007F00070202040202 020102 02010D");
        let set = |entries: &[&[u8]]| crate::helpers::encode_ber(&[0x31], &entries.concat());
        let card_access = set(&[&pace]);
        let card_security = set(&[&pace, &key_info]);
        let dg14 = crate::helpers::encode_ber(&[0x6E], &set(&[&pace, &key_info]));
        // An LDSSecurityObject with a single SHA-256 hash, inside a signed EF.SOD.
        let ber = crate::helpers::encode_ber;
        let lds_security_object = ber(
            &[0x30],
            &[
                hex("020100"),
                hex("300D 0609 608648016503040201 0500"),
                ber(
                    &[0x30],
                    &ber(&[0x30], &[hex("020101"), ber(&[0x04], &[0u8; 32])].concat()),
                ),
            ]
            .concat(),
        );
        let sod = crate::dg_parsers::certificates::tests::signed_sod(&lds_security_object);

        let read = read_from_files(
            &[
                ("x-EF_CardAccess.bin".to_string(), card_access),
                ("x-EF_CardSecurity.bin".to_string(), card_security),
                ("x-EF_DG14.bin".to_string(), dg14),
                ("x-EF_SOD.bin".to_string(), sod),
            ],
            None,
        );
        let entries = cryptography(&read);
        let find = |mechanism: &str| {
            entries
                .iter()
                .filter(|entry| entry.mechanism == mechanism)
                .collect::<Vec<_>>()
        };

        assert_eq!(find("PACE").len(), 1);
        assert!(find("PACE")[0].description.contains("BrainpoolP256r1"));

        let chip_keys = find("Chip Authentication key");
        assert_eq!(chip_keys.len(), 1, "{:?}", entries);
        assert_eq!(chip_keys[0].source, "EF.CardSecurity, EF.DG14");
        assert_eq!(
            chip_keys[0].description,
            "EC, BrainpoolP256r1 (domain parameter 13), key 13"
        );

        assert_eq!(find("Document Signer key")[0].description, "RSA, 2048-bit");
        assert_eq!(
            find("Country Signing CA key")[0].description,
            "EC, about 384-bit (read off the signature), signing with ECDSA with SHA-384"
        );
        assert_eq!(
            find("Country Signing CA")[0].description,
            "C=UT, CN=CSCA Utopia"
        );
        assert_eq!(find("EF.SOD signature")[0].description, "RSA with SHA-256");
        assert_eq!(find("Data group hashes")[0].description, "SHA-256");
    }
}
