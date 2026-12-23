# passauf for Android

An Android app that reads eMRTDs (passports, ID cards, residence permits) over the
phone's NFC radio. The work is done by passauf, the Rust library in the parent
directory, which also builds a desktop CLI for PC/SC readers and the Proxmark3. It authenticates with PACE or BAC, reads and parses the files the document
offers, checks each data group against EF.SOD, and can save what it read to a file
you choose.

The Rust library does all of the eMRTD work. Android supplies the transport (it
holds the `IsoDep` connection and passes each APDU to the chip), the camera, and
the screens.

## What it does

- **Get the access key.** Either point the camera at the machine readable zone
  (MRZ), the rows of letters and chevrons at the bottom of the document, or type in the document number, date of
  birth and date of expiry, or the CAN. The scanner only hands over an MRZ once
  every check digit in it has passed. It reads TD1 (ID card) and TD3 (passport)
  zones; TD2 has to be typed.
- **Authenticate.** PACE when the document offers a variant passauf supports
  (the [main README](../README.md) lists them), BAC otherwise. A CAN needs PACE, so
  it will not work on a BAC-only document. The app only ever tries the details you
  give it, once per read.
- **Read.** EF.CardAccess, EF.CardSecurity, EF.COM, EF.SOD, and every data group
  EF.COM lists, or EF.SOD if EF.COM cannot be read. The image data groups are large and slow to read, so there is a
  switch for leaving them out.
- **Check.** See [what is and is not checked](#what-is-and-is-not-checked) below.
- **Save.** The result screen saves all the files as one zip, or a single file,
  or the log, to wherever you pick in the system's file picker. The first save
  shows a warning about what the files contain.
- **Open a saved read.** A zip saved earlier can be opened again from the form.
  The files are parsed and checked again; nothing about the original session
  (how it authenticated, Chip Authentication) is kept in them.

Android's `BitmapFactory` has no JPEG 2000 decoder, and a great many issuers
encode DG2 that way, so each image is tried with BitmapFactory first and then
with the JPEG 2000 decoder in the Rust library.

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
no Proxmark, no CLI, and JNI entry points instead. There are four, all in
`src/ffi/mod.rs` at the repository root, with their Kotlin side in
`PassaufNative.kt`:

| Function | What it does |
|---|---|
| `nativeReadDocument` | Reads a document. Takes the options as JSON, a `Transceiver` and an optional `ProgressListener`, and returns the report as JSON. |
| `nativeReadFiles` | Builds the same report from files unpacked out of a saved zip. Touches no card. |
| `nativeParseMrz` | Finds an MRZ in the lines the camera's recogniser produced. Called for every frame. |
| `nativeDecodeJpeg2000` | Decodes a JPEG 2000 image to ARGB pixels. |

`Transceiver.transceive(ByteArray): ByteArray?` is called for every APDU, and
`IsoDep.transceive` is what the app puts behind it. Returning `null` rather than
throwing is how the app says the document left the field, or that the user gave
up on the read. Each entry point catches panics, so a malformed chip or file ends
in an error report rather than taking the app down.

Keeping the boundary to JSON strings means a data group passauf learns to parse
does not need a matching Kotlin class: unrecognised parser output arrives as
label/value rows and the app displays it as it is.

## What is and is not checked

What is checked:

- **The data groups agree with EF.SOD.** Every data group that was read is hashed
  with the digest EF.SOD names and compared. A single altered byte fails. A data
  group that was read but that EF.SOD has no hash for is flagged as well, since
  EF.SOD is meant to cover all of them.
- **EF.COM and EF.SOD agree about which data groups exist.** EF.COM is not
  covered by EF.SOD's signature, so a data group dropped from its list would
  otherwise go unnoticed.
- **EF.CardAccess agrees with DG14 or EF.CardSecurity.** EF.CardAccess lists the
  PACE options and is not signed; the other two are meant to repeat it. DG14
  only counts when its hash matches EF.SOD.
- **The chip holds the key it published**, when the document supports Chip
  Authentication, either as part of PACE (Chip Authentication Mapping) or on its
  own after the files have been read. A pass rules out a straight copy of another chip's
  files, but not a chip that publishes a key of its own: nothing checks that key
  was issued, because EF.SOD's signature is not verified.
- **The chip can sign with its DG15 key**, when the document supports Active
  Authentication. This runs as well as Chip Authentication, not instead of it.
  A pass means the same, and has the same limit.
- **The MRZ's check digits**, recomputed from DG1.

What is **not** checked:

- **EF.SOD's signature.** Nothing verifies that a country signed this document.
  Everything above shows the document is internally consistent, that its parts
  match each other, not that anyone issued it. A document built from scratch,
  with its own EF.SOD covering its own data groups, passes every check the app
  currently makes.
- **Certificate chains.** Full Passive Authentication means verifying EF.SOD's
  signature against the Document Signer certificate it carries, verifying that
  against a Country Signing CA certificate from an ICAO masterlist, and checking
  the chain for revocation and validity dates. None of that exists yet. ICAO 9303
  p11 sections 4.4.3.5.2 and 6.2.2 require Passive Authentication alongside Chip
  Authentication, so until it exists a pass there cannot show the chip is genuine
  either.
- **Terminal Authentication**. Without it a document that protects its
  fingerprints (DG3) and irises (DG4) with Extended Access Control will not hand
  them over. The app reads them if a document does not ask for it, but cannot
  display fingerprints compressed with WSQ.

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

A document's data groups carry the holder's name, date of birth and face, and
the face is biometric data, so the app keeps them on the phone as briefly as it
can.

A read writes its files to `cache/documents/<timestamp>-<document number>/`,
under the cache rather than the app's data directory. That means:

- **One document at a time.** Starting a read or opening a saved one deletes the
  previous read's files, and so does starting the app, which also clears anything
  a crash left behind.
- **Delete now if you want.** The result screen says how many files are on the
  phone and has a button to remove them immediately.
- **Never backed up.** `allowBackup` is off, and the backup and data extraction
  rules exclude everything anyway.
- **Reclaimable.** The system may delete cache under storage pressure at any
  time, which is the right behaviour for files nobody has saved.

Saved files are named like `passauf-export-L898-2026-08-05-NEVER-SHARE.zip`:
the date, and only the first four characters of the document number.

Settings has two switches that trade convenience for privacy, both explained on
screen:

- **Block screenshots.** Sets `FLAG_SECURE`. Off by default, and kept once set.
  The app switcher's preview is hidden either way on Android 13 and later.
- **Detailed log.** Records the messages exchanged with the document, for working
  out why a read went wrong. The files' contents are left out, but the log can
  still identify the document, so do not send it to anyone. It turns itself off
  the next time the app starts.

## Layout

```
android/
├── build-rust.sh                  cross-compiles the crate into jniLibs
├── licenses/                      licence texts no artifact carries
├── app/src/main/
│   ├── AndroidManifest.xml
│   ├── assets/
│   │   ├── tessdata/              the OCR-B model
│   │   └── third_party_notices.txt
│   └── java/zone/ave/passauf/
│       ├── MainActivity.kt        NFC reader mode, NFC on/off, which screen to show
│       ├── MrzDate.kt             what a typed YYMMDD date means
│       ├── ReaderViewModel.kt     form state, the read, opening and saving reads
│       ├── PassaufNative.kt       the JNI binding and the report's shape
│       ├── Exporting.kt           saving to and opening from a zip
│       ├── MrzRecognizer.kt       Tesseract with the OCR-B model
│       ├── Preferences.kt         keeps the Block screenshots setting
│       └── ui/
│           ├── InputScreen.kt     the form
│           ├── ScanMrzScreen.kt   the camera
│           ├── ScanScreen.kt      waiting for and reading the document
│           ├── ResultScreen.kt    what was read and what the checks show
│           ├── ExportWarning.kt   shown before the first save
│           ├── Exporter.kt        the one way to the file picker, past that warning
│           ├── Haptics.kt         vibration for a chip found, read or lost
│           ├── ImageViewer.kt     one picture, full screen
│           ├── SettingsScreen.kt
│           ├── LicencesScreen.kt
│           └── Theme.kt
└── gradle/libs.versions.toml      dependency versions
```
