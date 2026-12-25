# passauf

Passauf is a Rust tool that lets you read eMRTDs¹ using a standard contactless reader (\<todo) or using a Proxmark 3. It supports BAC¹ and PACE¹.

It can also be used as a library, and there's an Android app in [`android/`](android/) that uses it to read documents with the phone's NFC.

![](https://elixi.re/i/7vim01so3o.png)

In late 2020, I wrote an eMRTD implementation for the [Iceman firmware of Proxmark 3](https://github.com/RfidResearchGroup/proxmark3), supporting only BAC. I have been meaning to support PACE since then, but as PACE requires implementing a lot of additional crypto, I didn't really feel like doing it in C anymore². This is me fulfilling that dream, and hopefully making something that looks nicer in the process.

I did most of the main implementation myself, got re-employed (early 2025), then didn't find time to continue. In mid-2026 I came back to it, threw some LLMs at the task of PACE support, many fixes, EF.SOD hash checking, and the android app. Not quite done with cleaning up after that (incl. this very README) but the current state here is very workable. The original pre-LLM state exists in the `main` branch still.

¹: See Terminology section in infodump.md.
²: The codebase was starting to look ugly, the memory management was annoying as always. I also was vary of pulling in libraries for handling BER-TLV or ASN.1, which only made writing code for it more complicated.

## Android App

There's a signed, developer-verified android app you can install, which should be relatively fully featured other than certificate chain validation (which I may eventually add). It intentionally doesn't have internet permissions.

The app is not to be used for validation (it lacks enough validation capabilities), and is moreso meant as a demo of passauf, and as a tool for fellow nerds who like to know what's under every rock. You should read the legality of reading your documents before utilizing it, and should be especially careful if you're planning to use it with anyone else's documents.

You can find latest published apk in the [releases tab of github](https://github.com/aveao/passauf/releases).

You're recommended to utilize [Obtainium](https://obtainium.imranr.dev/) for auto-updates, I'll edit in the Obtainium add link here later, but you can just go to Obtainium, hit add, paste in this repo's URL, and that should work too :)

For the MRZ OCR half, we have a custom-trained tesseract on only synthetically generated MRZ data with OCR-B, which is surprisingly reliable with real life conditions. You can read more about it [here](tesseract-ocrb-passauf/README.md). MLKit and stock Tesseract produced poor results.

**Do not send me debug logs, they contain detailed PII and I will be very unhappy.**

## Basic CLI Usage

No binaries are provided at this time for the CLI, so you're on your own for compiling the project.

Generally, `--help` exists for using the tool.

You can read a document and have its information printed in your terminal like so:
```bash
passauf -n documentnumber -b birthdate -e expiry
```

Dates must be entered in the YYMMDD format.

Example for a document with number of "A123B234", expiry of "12 Feb 2035" and birthdate of "01 Feb 2003/1903":
```bash
passauf -n A123B234 -b 030201 -e 350212
```

- By default, no files are written out. To save a document's files, add `--export`. To choose where they go, use `--export path` (like `--export /tmp`); without one it uses the current working directory. `--dump` still works as an older name for the same flag.
    - With `--export`, every file on the document that can be read is read, parsed, displayed and written out.
    - Without it, only the non-binary files are read, parsed and displayed.
- By default, we assume that you're using PCSC. To pick a different reader backend, you can use `--backend`, like `--backend pcsc` or `--backend proxmark`.
- By default we'll try to find a reader based on available USB devices. To pick a specific reader, you can use `--reader PATH`, like `--reader /dev/ttyACM0`.

Here's a relatively complete example showing all main flags in use:
```bash
passauf -n A123B234 -b 030201 -e 350212 --export /tmp --backend proxmark --reader /dev/ttyACM0
```

PACE is used automatically if the document offers a variant that passauf supports, otherwise BAC is used. With `--can` you can use the Card Access Number instead of the MRZ, but that only works on documents that offer PACE.

See [Supported PACE algorithms](#supported-pace-algorithms) for what is and isn't implemented.

## High-level overview of what this project does

Accessing an eMRTD works like so:

- On the physical layer and as the transmission protocol, we talk using ISO/IEC 14443 (Type A or B) with eMRTDs. This merely gets bytes flowing back and forth. This part is generally obscured from us, as it's handled by the contactless card reader, however, it does mean that you cannot use a reader intended for [ISO/IEC 15693 (Vicinity Cards)](https://en.wikipedia.org/wiki/ISO/IEC_15693) or LF¹.
    - For this we use the `pcsc` crate for regular smartcard readers, and regular serial communication for proxmark3 (thru the `serialport` crate).
- For application protocol, we use ISO/IEC 7816-4¹. This lets us use standardized commands (APDUs¹).
- We read the `EF.CardAccess` file if it is available, which contains the parameters for PACE and other types of authentication (Terminal Authentication, etc).
    - We parse this file using ASN.1.
- If it offers a PACE variant we support, we attempt PACE, and otherwise fall back to BAC.
    - This requires us to know either all of document's expiry, date of birth and document number, or in case of PACE, alternatively the CAN¹.
    - For BAC, this is a "three-pass challenge-response protocol according to [ISO/IEC 11770-2] Key Establishment Mechanism 6 using 3DES [FIPS 46-3] as block cipher."
    - PACE is designed to be more secure, uses asymmetric crypto and lets documents support a number of algorithms. This makes it take more work to support it.
    - According to ICAO 9303 p11, a document can be BAC-only, BAC and PACE, and PACE-only. I have one of each to test with.
- Assuming authentication succeeds, we establish secure communication and read the rest of the files we can access.
    - After the authentication stage, all communications are encrypted.
    - We parse a large number of documents, which come in variety of shapes but are generally stored in BER-TLV structures.
        - As an extreme example of "variety of shapes": Reading the picture requires additionally implementing two other standards, ISO/IEC 19794-5 and its successor ISO/IEC 39794-5, as they're used as the biometric container. Fingerprints and irises have their own parts of both (4 and 6).
        - These parsed files are then displayed for the user to peruse.
    - We also dump the read files to a file if the user requests it.
        - Here, some files (like those containing biometrics) have custom dumpers, as having a raw jpeg you pull out of your passport has some cool factor to it.
- At the end, we validate the hashes of each file by comparing them against the hashes stored in `EF.SOD`.
- At a later point, I'll implement certificate verification for the document.

Helpful links from my last implementation:
- [I have a list of known quirks in eMRTD data](https://ave.zone/tech/emrtd-data-quirks), which implementations have to account for.
- [Here's a list of eMRTDs that are known to work with my other implementation, I suspect they'd all work with this too](https://github.com/RfidResearchGroup/proxmark3/issues/1117).

LDS1 is the passport data that every eMRTD has. passauf can also read [LDS2](#lds2), but I haven't found an eMRTD that has it.

¹: See Terminology section in infodump.md.

## Supported PACE algorithms

A PACE variant is a combination of a key agreement, a mapping, a cipher and a set of domain parameters. The document lists the combinations it accepts in `EF.CardAccess`, and passauf picks the first one it can run. If it supports none of them, it lists the ones it saw with the reason each was rejected, then falls back to BAC if possible.

### Mappings

| Mapping | Supported | Notes |
| --- | --- | --- |
| Generic Mapping (GM) | Yes | |
| Integrated Mapping (IM) | Yes | |
| Chip Authentication Mapping (CAM) | Yes | Does Chip Authentication as part of PACE. See [Chip Authentication Mapping](#chip-authentication-mapping) for what a pass means. |

### Key agreement and ciphers

| | Supported |
| --- | --- |
| ECDH | Yes |
| DH | Yes |
| 3DES-CBC-CBC | Yes |
| AES-CBC-CMAC-128 | Yes |
| AES-CBC-CMAC-192 | Yes |
| AES-CBC-CMAC-256 | Yes |

Both passwords are supported: the MRZ (document number, date of birth and date of expiry) and the CAN.

### Standardized domain parameters

These are the parameter IDs of ICAO 9303 part 11, section 9.5.1.

| ID | Parameters | Supported | Notes |
| --- | --- | --- | --- |
| 0 | 1024-bit MODP group, 160-bit subgroup | Yes | Deprecated by BSI TR-03110. |
| 1 | 2048-bit MODP group, 224-bit subgroup | Yes | Needs a reader that supports extended length. |
| 2 | 2048-bit MODP group, 256-bit subgroup | Yes | Needs a reader that supports extended length. |
| 3–7 | — | — | Reserved for future use by the standard. |
| 8 | NIST P-192 | Yes | Deprecated by BSI TR-03110. |
| 9 | BrainpoolP192r1 | Yes | Deprecated by BSI TR-03110. |
| 10 | NIST P-224 | Yes | Not with the Integrated Mapping, which the standard bars it from, as its point encoding needs `p ≡ 3 mod 4`. |
| 11 | BrainpoolP224r1 | Yes | |
| 12 | NIST P-256 | Yes | |
| 13 | BrainpoolP256r1 | Yes | The one German IDs use. |
| 14 | BrainpoolP320r1 | Yes | |
| 15 | NIST P-384 | Yes | |
| 16 | BrainpoolP384r1 | Yes | |
| 17 | BrainpoolP512r1 | Yes | |
| 18 | NIST P-521 | Yes | |
| 19–31 | — | — | Reserved for future use by the standard. |

Most curves come from the RustCrypto crates. `p192` and `p224` are release candidates, and there are no crates for Brainpool's 192, 224, 320 and 512-bit curves, so `src/pace/brainpool.rs` defines those from the constants in RFC 5639. Their arithmetic is that of `primefield` and `primeorder`, which the `bp256` and `bp384` crates are built on too.

### Chip Authentication Mapping

PACE-CAM proves that the chip has the private key for the Chip Authentication key it presents. A chip that just has another chip's files copied onto it can't do that. The chip returns `CA_IC = SK_IC⁻¹ · SK_Map,IC` encrypted under the session key, and passauf checks that `CA_IC · PK_IC` gives the mapping key the chip used during PACE.

`PK_IC` is read from **EF.CardSecurity**, as in ICAO 9303 part 11 Appendix I, and from **DG14** on documents that only publish it there. For example, a German Reiseausweis für Ausländer only has its *Chip Authentication* key in DG14, and its PACE-CAM key is only in EF.CardSecurity.

EF.CardSecurity is in the master file and needs PACE, so PACE runs **before** the LDS1 applet is selected, which is also the order in ICAO 9303 part 11 Appendix J. The applet is then selected over secure messaging. With BAC the applet is selected first, since BAC authenticates against it. EF.CardSecurity is a CMS `SignedData` with the `SecurityInfos` in its eContent, and **its signature is not verified**.

**A CAM pass does not prove that the document is genuine.** It only proves that the chip has the private key for the key *it gave us*. Checking that the key came from a real issuing authority takes Passive Authentication, and ICAO 9303 part 11 section 4.4.3.5.2 requires PA alongside CAM for this reason. passauf checks the hashes in `EF.SOD` (see below) but not its signature, so a pass tells you that the chip isn't a simple clone, not that the document is real.

### Chip Authentication

Documents without PACE-CAM can still support Chip Authentication separately (ICAO 9303 part 11, section 6.2), and older ones that only do BAC often do. passauf runs it if CAM didn't run, using the key in **DG14**. It sends the chip a fresh public key, both sides derive new session keys, and the chip passes if it can answer using them. A pass means the same as a CAM pass.

- It runs after all files have been read, because a failure ends the session.
- The key is only used if DG14 matches its hash in `EF.SOD`. Otherwise a forged chip could supply its own key.
- 3DES, AES-128, AES-192 and AES-256 are supported, and AES is preferred. The key can be ECDH, on the curves listed above, or DH.
- A DH key can use one of the MODP groups listed above or the document's own group, from 1024 to 4096 bits, in PKCS #3 or X9.42 format. PKCS #3 leaves out the order of the subgroup, so for those keys passauf only checks that the key is in range. Keys over about 1800 bits need a reader that supports extended length.
- If the chip refuses to take part, the result is inconclusive and not a failure. Some chips may just do this, but a copy could too.

### Active Authentication

If the document has a key in **DG15**, passauf also asks the chip to sign a random challenge with it (ICAO 9303 part 11, section 6.1). It does this even if CAM or Chip Authentication ran, since this is a different key and protocol. The same rules apply: the key is only used if DG15 matches its hash in `EF.SOD`, a refusal is inconclusive, and a pass doesn't show that the key was issued to a real document.

RSA (ISO/IEC 9796-2 scheme 1, with SHA-1 or SHA-2) and ECDSA on the curves listed above are supported. The signature of an RSA key over about 1800 bits is too long for a short APDU, so passauf asks for it with an extended length one, which the reader has to support too.

### Terminal Authentication

Some files are only for readers the issuing country has approved: fingerprints (DG3), irises (DG4) and everything in LDS2 (see below). Such a reader has to show the chip a chain of certificates and sign a challenge with its own key (ICAO 9303 part 11, section 7.1).

**passauf comes with no certificates or keys, and can't get you any.** Issuing countries give them to border authorities, and to testers for specimen documents. If you have some, use them like this:
```bash
passauf -n A123B234 -b 030201 -e 350212 --export --terminal-cert dv.cvcert --terminal-cert terminal.cvcert --terminal-key terminal.pem
```

- Certificates are card verifiable certificates (`7F21`), in any order. A file can have more than one.
- The key can be PEM or DER, as PKCS #8 or in the older format for EC or RSA keys. It can't be encrypted.
- ECDSA and RSA-PSS are supported. The older RSA PKCS #1 v1.5 signatures are not.
- It runs after the other files have been read and after CAM or Chip Authentication, which it needs. If it fails, you only miss the restricted files.
- Fingerprints and irises are only read with `--export`. Fingerprints are usually compressed with WSQ, which the CLI saves without decoding. The Android app can display it.

**This is provided as is, for researchers with specimen documents.** That goes for LDS2 below too. If you use either in production, you do so at your own risk.

**This can change a chip for good.** A chip takes the dates in valid certificates as a sign of what day it is, and remembers them. After that it refuses certificates that had expired by then. A link certificate can also replace the key it trusts. Without `--terminal-cert`, passauf sends none of this.

### LDS2

LDS2 adds three optional applications to a document: travel records (entry and exit stamps), visa records and additional biometrics. `EF.DIR` lists the ones a document has, and passauf tells you about them on every read.

Reading them needs PACE and Terminal Authentication with certificates that give access to them. passauf reads every record it is allowed to, shows it and saves it with `--export`. **It only reads them.** It has no command for adding stamps or visas.

Each record is signed, and passauf checks the signature against the certificate stored next to it. That shows if a record was changed after it was signed. It doesn't show who signed it, as passauf doesn't check who issued the certificate.

### Not implemented

- Explicit (non-standardized) domain parameters in a `PACEDomainParameterInfo`. passauf rejects these and says why.
- The other half of Passive Authentication, which is verifying `EF.SOD`'s signature and building a certificate path to a Country Signing CA. The next section covers the half that is done.

### Data group hashes (half of Passive Authentication)

`EF.SOD`, the Document Security Object, has a hash of every data group and is signed by the issuing country. passauf parses the `LDSSecurityObject` out of its CMS eContent and checks each data group it read against its hash there. The document says which hash algorithm it uses, and passauf refuses to check the hashes if it doesn't support that one.

It also reports data groups that are in `EF.SOD` but missing from `EF.COM`. `EF.COM` is the list of files that passauf reads (if it can't be read, passauf uses the list in `EF.SOD`). `EF.SOD`'s signature does *not* cover `EF.COM`, so it can't show whether an entry was removed.

**This is only half of Passive Authentication.** passauf doesn't verify `EF.SOD`'s signature or build a certificate path, so a pass only shows that the data groups match `EF.SOD`. It doesn't show that `EF.SOD` came from a real issuing authority. Someone who re-signs a whole forged document would pass this check too.

The missing half would verify `EF.SOD`'s CMS signature against the Document Signer certificate inside it, then build a path from that certificate to a trusted Country Signing CA certificate. According to part 12, CSCA certificates are distributed **out of band**, through the ICAO PKD, national Master Lists or bilateral exchange. Getting hold of those is harder than the cryptography. Until this is implemented, passauf says on every run that the signature isn't verified.

### Testing

`cargo test` covers the cryptography without a document or a reader. PACE and Active Authentication are checked against the worked examples in ICAO 9303 part 11, including every intermediate value they publish (mapped generators, shared secrets, session keys and authentication tokens):

- Appendix F: Active Authentication with RSA. It gives no public key, so the test starts from the decrypted signature.
- Appendix G.1: ECDH Generic Mapping on BrainpoolP256r1 with AES-128.
- Appendix G.2: DH Generic Mapping in the 1024-bit MODP group.
- Appendix H.1: Integrated Mapping.
- Appendix I: Chip Authentication Mapping.

ICAO has no worked example for Chip Authentication, so the tests read a simulated document, once as a genuine chip and once as a copy without the private key. Terminal Authentication and LDS2 are tested against the same simulated document, with certificates made for the test, and RSA-PSS against a signature from OpenSSL. PACE is also run against the simulated document with every parameter set in the table above and every cipher. Each curve is checked against keys, shared secrets and signatures made with OpenSSL.

**None of this shows how a real chip behaves.** The parameter sets and keys that are rare on real documents have only been tried in software, and so has LDS2. Terminal Authentication has worked on one specimen document so far.

If you compare against those appendices yourself, watch out for two things:

- Appendix D gives the BAC keys with DES parity bits adjusted. ICAO 9303 makes that step optional and the `des` crate ignores those bits, so passauf's key derivation doesn't do it, and its output differs in the low bit of most bytes.
- Appendix H says it reuses the MRZ-derived key from Appendix G, but the Kπ it lists is derived from the CAN `123456`. The text is wrong, and the listed value is the one to reproduce.

## Using passauf as a library

The crate is split into a library (`src/lib.rs`) and the CLI binary that uses it. `session::read_document` does a whole read in one call: it authenticates, reads every file, checks the data groups against EF.SOD and returns a `session::DocumentRead`.

You supply the connection to the document. `smartcard_abstractions::CallbackSmartcard` takes a closure that gets a command APDU and returns the response:

```rust
use passauf::session::{self, AccessKey, ReadOptions};
use passauf::smartcard_abstractions::{CallbackSmartcard, Smartcard};

let mut smartcard: Box<dyn Smartcard> = Box::new(CallbackSmartcard::new(|apdu| {
    // Whatever your reader does. Return the response APDU, status bytes and all.
    my_reader.transceive(apdu)
}));

let options = ReadOptions {
    access_key: AccessKey::Can("123456".to_string()),
    read_binary_files: true,
    ..Default::default()
};
let document = session::read_document(&mut smartcard, &options, &mut |_| {})?;
```

The PC/SC and Proxmark backends, the CLI and PACE are all features, so you can leave out the ones you don't need:

```bash
cargo build --no-default-features --features pace
```

The `android` feature adds JNI entry points for the app in `android/`, see [its README](android/README.md) for how the two fit together. It also turns on the `jpeg2000` feature, which adds a decoder for the images in DG2, DG5 and DG7. That decoder, and the one for WSQ fingerprints, are only used to display images, not to read or check a document.

### Dependency cooldown

This project only takes dependency versions that are at least a week old. If a maintainer's account gets taken over, a malicious release can end up in lockfiles within hours, while it takes longer for it to be noticed and yanked. The policy is in [`cooldown.toml`](cooldown.toml) and is enforced by [cargo-cooldown](https://crates.io/crates/cargo-cooldown):

```bash
cargo install --locked cargo-cooldown
cargo cooldown check          # or build / test / run
cargo cooldown update         # refresh Cargo.lock under the policy
```

Use these instead of the plain cargo commands whenever dependencies change. If a version is too new, the command fails and leaves `Cargo.lock` alone.

## Proxmark3 support

### Background on Proxmark3

[Proxmark3](https://en.wikipedia.org/wiki/Proxmark3) is an RFID research tool.

To be more exact, it's a physical RFID interface that has an (EOL) Xilinx FPGA to handle RF, and an ARM core to facilitate communications between the FPGA and the computer. As it does not use an off-the-shelf HF or LF chip, it can do various non-standard actions, including sending commands that aren't standards-compliant, controlling field power, alongside simulating various standards. The hardware was originally designed about a decade ago, but got various upgrades over the years (while keeping the EOL FPGA), such as the [RDV4](https://lab401.com/en-de/products/proxmark-3-rdv4).

Bulk of the work of proxmark3 however lies in [the client](https://github.com/RfidResearchGroup/proxmark3), which has a large number of RF standards and tools built into it. As I said in the opening, I had originally built my eMRTD support into this client.

### Overview

For quite a few years now, I've been meaning to write a library to be able to use Proxmark as a regular smartcard reader (likely as a driver to use with PCSCd¹). The first part of that would always be through implementing a subset of its functionality on a project like this, and later I'd split it off at another time. This is that project (thanks to me misplacing my regular ACR122U reader).

I've only tested this code with an RDV4 running [the Iceman firmware](https://github.com/RfidResearchGroup/proxmark3) v4.19552 (2024-11-22), but it should hopefully work on any proxmark3 running Iceman firmware with capabilities version of 6 (so, [any build since December 2021](https://github.com/RfidResearchGroup/proxmark3/commit/69ea599fee3cd95474b7dfb79027760da312a8fa)).

Here's the list of features I plan to support (checkmarks indicate if it is implemented):

- [x] USB serial communications with a proxmark3
    - [x] Automatically detecting the serial port when not supplied.
- [ ] Bluetooth BSUART communications with a proxmark3
    - (This requires implementing proper CRC support alongside more generous timeouts)
- [x] NG and MIX format of commands and responses
- [x] Various basic commands (`CMD_PING`, `CMD_CAPABILITIES`, `CMD_HF_DROPFIELD`, `CMD_QUIT_SESSION`, `CMD_DEBUG_PRINT_STRING`)
    - [x] Adjacent helper functions (`pm3_ping`, `pm3_check_capabilities`, `pm3_quit_session`, `pm3_hf_drop_field`)
- [x] ISO/IEC 14443a support (`CMD_HF_ISO14443A_READER`, `pm3_exchange_14a_command`)
    - [ ] Support for parsing ATS and ATR for determining a higher timeout
    - [x] Helper function for selecting a card (`pm3_14a_select`)
    - [x] Helper function for exchanging APDUs (`pm3_exchange_apdu_14a`)
- [x] ISO/IEC 14443b support (`CMD_HF_ISO14443B_COMMAND`)
    - [x] Adjacent helper functions
    - [ ] Ability to select cards via different selection methods
- [x] Some sort of way to automatically detect 14a vs 14b? -> Implemented in the abstraction
- [ ] Support for `CMD_WTX` (wait time extension)
    - Unclear if this is necessary for this project, but it seems useful to have.
- [x] Better error handling
    - [x] Status code parsing past OK
    - [x] Graceful error handling

## The Name

Germans tend to shorten Passport¹ to Pass ("Haben Sie Ihren Pass dabei?" - "Do you have your passport with you?").

Pass auf translates to "watch out". There's no real implication there, it's just a silly pun, [I suspect everyone knows that their passport can be read by anyone with some authentication](https://xkcd.com/2501/).

¹: Full form is Reisepass, which roughly translates to Travel Pass (the pass part is [bit more complex](https://en.wiktionary.org/wiki/Pass#Etymology_2) than my simplification)

## Stylistic Choices

- I like explicit returns and use them a lot.
- This project requires `std`.
- There are some panics around that I intend to get rid of before late.
    - The JNI layer catches them rather than letting them unwind across the
      boundary, but they are still panics, and a `Result` would be better.
