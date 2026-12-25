# passauf for Android

An Android app that reads eMRTDs (passports, ID cards, residence permits) with the
phone's NFC. It authenticates with PACE or BAC, reads and parses the files on the
document, checks each data group against EF.SOD, and can save what it read to a
file you choose.

All of the eMRTD work is done by passauf, the Rust library in the parent directory,
which also builds a CLI for PC/SC readers and the Proxmark3. The Kotlin side handles
the NFC connection, the camera and the screens.

## What it does

- **Get the access key.** Point the camera at the machine readable zone (MRZ), the
  rows of letters and chevrons at the bottom of the document. Or type in either the
  document number, date of birth and date of expiry, or the CAN. The scanner only
  accepts an MRZ if all of its check digits are correct. It reads TD1 (ID card) and
  TD3 (passport) zones; TD2 has to be typed.
- **Authenticate.** PACE when the document offers a variant passauf supports
  (the [main README](../README.md) lists them), BAC otherwise. A CAN needs PACE, so
  it will not work on a BAC-only document. The app only ever tries the details you
  give it, once per read.
- **Read.** EF.CardAccess, EF.CardSecurity, EF.COM, EF.SOD, and every data group
  that EF.COM lists. If EF.COM cannot be read, the list in EF.SOD is used. The files
  with images are large and slow to read, so there is a switch to leave them out.
- **Check.** See [what is and is not checked](#what-is-and-is-not-checked) below.
- **Save.** Off until you turn on "Allow saving" in Settings. The result screen then
  saves all the files as one zip, or a single file, or the log, to wherever you pick in
  the system's file picker. Images are saved as they are on the chip, and the zip also
  has a PNG of each. JPEG 2000 and WSQ images can be saved as PNG by themselves too. The
  first save shows a warning about what the files contain.
- **Open a saved read.** You can open a saved zip from the app's first screen. The files are parsed
  and checked again, but the zip has no record of the original session, so it cannot
  show how the app authenticated or whether Chip Authentication passed.

Android's `BitmapFactory` cannot decode JPEG 2000, which many issuers use for the
photo in DG2, or WSQ, which most use for fingerprints. The app tries `BitmapFactory`
first and then the decoders in the Rust library.

The scanner runs Tesseract (through Tesseract4Android) with a model trained on
OCR-B, the typeface every MRZ is printed in. The model and how it was trained are
in [`tesseract-ocrb-passauf/`](../tesseract-ocrb-passauf/). Frames are recognised
and discarded; none are stored.

## Building

You need:

- The Android SDK with the **NDK** installed (Android Studio: *SDK Manager > SDK
  Tools > NDK (Side by side)*).
- A **Rust toolchain**, 1.92 or newer. `build-rust.sh` adds the Android targets
  itself if they are missing.
- **JDK 17**.

Then:

```bash
cd android
./gradlew assembleDebug
```

Gradle cross-compiles the Rust library first, so a clean checkout builds
everything in one go. The APK lands in `app/build/outputs/apk/debug/`.

To install it on a connected phone:

```bash
./gradlew installDebug
```

### Release builds

`./gradlew assembleRelease` builds a minified release APK. It is signed only if
`~/.gradle/gradle.properties` names a keystore:

```properties
passauf.storeFile=/path/to/keystore.jks
passauf.storePassword=...
passauf.keyAlias=...
passauf.keyPassword=...
```

These belong in your user-level Gradle properties, never in the project. The APK
lands in `app/build/outputs/apk/release/` as `app-release.apk`, or as
`app-release-unsigned.apk` when no keystore is set.

### Speeding up the build

`gradle.properties` builds the Rust library for all three shipped ABIs
(arm64-v8a, armeabi-v7a and x86_64). Building only your own device's is much
quicker:

```bash
./gradlew assembleDebug -Ppassauf.rustAbis=arm64-v8a
```

To skip the Rust build entirely, when you know it is already up to date:

```bash
./gradlew assembleDebug -Ppassauf.skipRustBuild=true
```

### Building the library by hand

`build-rust.sh` works on its own, and cargo's errors are easier to read from it
than from a Gradle build log:

```bash
./build-rust.sh                    # every ABI, release
./build-rust.sh --debug arm64-v8a  # one ABI, debug
```

It writes `app/src/main/jniLibs/<abi>/libpassauf.so`, which is where Gradle
picks it up from. That directory is generated and is not in the repository.

If the NDK is somewhere unusual, set `ANDROID_NDK_HOME`; otherwise the script
finds the newest one under `$ANDROID_HOME/ndk`.

### Open-source notices

The APK ships the licences of everything built into it, under *Settings >
Open-source licences*. They come from
`app/src/main/assets/third_party_notices.txt`, which is generated:

```bash
python3 tools/third_party_notices.py
```

Run it after changing dependencies, and commit the result. It fails on any Java or
Kotlin library whose Maven group is not in its `LICENCES_BY_GROUP` table; check
what the library is published under and add the group there. The licence texts
of the C libraries compiled into Tesseract4Android are not included in any
published package, so copies are kept in `licenses/`.

## The JNI boundary

The Rust side builds with `--no-default-features --features android`: no PC/SC,
no Proxmark, no CLI, and JNI entry points instead. There are six, all in
`src/ffi/mod.rs` at the repository root, with their Kotlin side in
`PassaufNative.kt`:

| Function | What it does |
|---|---|
| `nativeReadDocument` | Reads a document. Takes the options as JSON, a `Transceiver` and an optional `ProgressListener`, and returns the report as JSON. |
| `nativeReadFiles` | Builds the same report from files unpacked out of a saved zip. Touches no card. |
| `nativeParseMrz` | Finds an MRZ in the lines the camera's recogniser produced. Called for every frame. |
| `nativeDecodeImage` | Decodes a JPEG 2000 or WSQ image to ARGB pixels. |
| `nativeCheckTerminal` | Says whether certificates and a key can be used for Terminal Authentication. Touches no card. |
| `nativeTerminalFileKinds` | Picks out which files are certificates or a key, for opening a zip of them. |

`Transceiver.transceive(ByteArray): ByteArray?` is called for every APDU, and the app
implements it with `IsoDep.transceive`. It returns `null` if the document left the
field or the user cancelled the read. Each entry point catches panics, so a malformed
chip or file gives an error report and does not crash the app.

The report crosses the boundary as JSON. If passauf learns to parse a new data group,
the app does not need a matching Kotlin class: it shows any parser output it does not
recognise as rows of labels and values.

## What is and is not checked

What is checked:

- **The data groups match EF.SOD.** Every data group that was read is hashed with the
  algorithm EF.SOD names and compared. The app also flags data groups that EF.SOD has
  no hash for, since EF.SOD is meant to cover all of them.
- **EF.COM and EF.SOD list the same data groups.** EF.SOD's signature does not cover
  EF.COM, so it cannot show whether a data group was removed from EF.COM's list.
- **EF.CardAccess matches DG14 or EF.CardSecurity.** EF.CardAccess lists the PACE
  options and is not signed; the other two are meant to repeat it. DG14 is only used
  if its hash matches EF.SOD.
- **The chip has the private key for its Chip Authentication key**, if the document
  supports that, either as part of PACE (Chip Authentication Mapping) or separately
  after the files have been read. A pass means the chip is not just a copy of another
  chip's files. A forged chip with its own key would still pass, because the app does
  not check EF.SOD's signature and so cannot tell who issued the key.
- **The chip can sign with its DG15 key**, if the document supports Active
  Authentication. This runs even if Chip Authentication did. A pass means the same as a
  Chip Authentication pass.
- **The MRZ's check digits**, recalculated from DG1.

What is **not** checked:

- **EF.SOD's signature.** The checks above can show that the document's files match
  each other, but not that a country issued it. A forged document with its own EF.SOD
  and its own keys passes all of them.
- **Certificate chains.** Full Passive Authentication verifies EF.SOD's signature
  against the Document Signer certificate inside it, verifies that certificate against
  a Country Signing CA certificate from an ICAO masterlist, and checks the chain for
  revocation and validity dates. The app does none of this. ICAO 9303 p11 sections
  4.4.3.5.2 and 6.2.2 require Passive Authentication alongside Chip Authentication, so
  a Chip Authentication pass in this app does not show that the chip is genuine.
- **Files that need Terminal Authentication.** Documents that restrict fingerprints (DG3)
  and irises (DG4) will not hand them over without it, and it takes certificates from the
  issuer. passauf comes with none. Those who have some can load them under "Terminal
  Authentication" in Settings. That is only there as a test and must not be relied on, so
  the app forgets them when it closes. It is provided as is, for researchers with specimen
  documents, and anyone who uses it in production does so at their own risk.
  LDS2 travel records, visas and more biometrics always need it. The app can also show them
  from a zip of the files the command-line tool saved.

## Privacy

Everything happens on the phone. The app has no network permission: the manifest
strips INTERNET and ACCESS_NETWORK_STATE even if a dependency asks for them, and
every `assemble` task fails if either reaches the merged manifest. To check an
APK yourself, using `aapt2` from the SDK's build-tools:

```bash
aapt2 dump permissions app/build/outputs/apk/release/app-release.apk
```

It asks for two permissions: NFC, to read the document, and CAMERA, only when you
choose to scan the MRZ. `aapt2` also lists
`zone.ave.passauf.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`, which AndroidX declares
and holds itself so that the receiver for NFC being switched on or off cannot be
called by other apps.

The data groups contain the holder's name, date of birth and face, which is biometric
data, so the app deletes them from the phone as soon as it can.

A read writes its files to `cache/documents/<timestamp>-<document number>/`,
under the cache rather than the app's data directory. That means:

- **One document at a time.** Starting a read or opening a saved one deletes the
  previous read's files, and so does starting the app, which also clears anything
  a crash left behind.
- **Delete now if you want.** The result's Files tab says that the files are on
  the phone and has a button to remove them immediately.
- **Never backed up.** `allowBackup` is off, and the backup and data extraction
  rules exclude everything anyway.
- **Can be cleared by Android.** The system may delete the cache at any time when
  storage runs low.

Saved files are named like `passauf-export-L898-2026-08-05-NEVER-SHARE.zip`:
the date, and only the first four characters of the document number.

Settings has three switches that affect privacy, all explained on screen:

- **Block screenshots.** Sets `FLAG_SECURE`. Off by default, and kept once set.
  The app switcher's preview is hidden either way on Android 13 and later.
- **Allow saving.** Shows the buttons that save files, images and the log. Off by
  default, and kept once set.
- **Detailed log.** Records the messages exchanged with the document, for working
  out why a read went wrong. The files' contents are left out, but the log can
  still identify the document, so do not send it to anyone. It turns itself off
  the next time the app starts.

## Layout

```
android/
├── build-rust.sh                  cross-compiles the crate into jniLibs
├── licenses/                      licence texts missing from the published packages
├── app/src/main/
│   ├── AndroidManifest.xml
│   ├── assets/
│   │   ├── tessdata/              the OCR-B model
│   │   └── third_party_notices.txt
│   ├── res/font/                  Public Sans, and OCR-B for codes
│   └── java/zone/ave/passauf/
│       ├── MainActivity.kt        NFC reader mode, NFC on/off, which screen to show
│       ├── CheckDigit.kt          the check digits shown beside typed details
│       ├── MrzDate.kt             what a typed YYMMDD date means
│       ├── Terminal.kt            certificates and key for Terminal Authentication
│       ├── TagLink.kt             commands to the document, and why they stopped working
│       ├── ReaderViewModel.kt     form state, the read, opening and saving reads
│       ├── PassaufNative.kt       the JNI binding and the report's shape
│       ├── Exporting.kt           saving to and opening from a zip
│       ├── MrzRecognizer.kt       Tesseract with the OCR-B model
│       ├── Preferences.kt         keeps the Block screenshots and Allow saving settings
│       └── ui/
│           ├── InputScreen.kt     the form
│           ├── ScanMrzScreen.kt   the camera
│           ├── ScanScreen.kt      waiting for and reading the document
│           ├── ScanGuide.kt       where the box to aim with is, and what is read
│           ├── DocumentPicture.kt the passport or card to hold to the phone
│           ├── ResultScreen.kt    the result's three tabs
│           ├── CollapsingHeader.kt the holder's details, which scroll away above them
│           ├── Checks.kt          what the checks and their summary say
│           ├── Files.kt           the list of files, and a page for each
│           ├── LogScreen.kt
│           ├── FailureScreen.kt   a read that failed, and what to do about it
│           ├── ExportWarning.kt   shown before the first save
│           ├── Exporter.kt        opens the file picker, after that warning
│           ├── Haptics.kt         vibration for a chip found, read or lost
│           ├── ImageViewer.kt     one picture, full screen
│           ├── SettingsScreen.kt
│           ├── TerminalScreen.kt  picking those certificates and the key
│           ├── DevMenuScreen.kt
│           ├── LicencesScreen.kt
│           ├── Parts.kt           the rows, groups and buttons they all use
│           └── Theme.kt           colours and fonts
└── gradle/libs.versions.toml      dependency versions
```
