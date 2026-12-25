//! JNI entry points for the Android app under android/.
//!
//! The app owns the transport: it holds an `IsoDep` connection to the tag and
//! hands each APDU to the chip itself. So there is one call here, and it takes
//! a `Transceiver` to talk through. Everything it learns comes back as JSON,
//! which keeps the boundary one string wide rather than a Kotlin class per
//! data group.
//!
//! The document's files are the exception. They go to a `FileReceiver`, one byte array
//! each, and the JSON only names them. Nothing in here writes one to disk.

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::errors::LogErrorAndDefault;
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{jintArray, jobject, jstring};
use jni::{jni_sig, jni_str, Env, EnvUnowned};
use log::LevelFilter;
use serde::{Deserialize, Serialize};

use crate::session::{self, AccessKey, ReadOptions};
use crate::smartcard_abstractions::CallbackSmartcard;
use crate::terminal_authentication::{FileKind, TerminalCredentials};
use crate::types::MRZ;

mod logger;
mod report;

use report::Report;

/// A JNI reference on its way back to the JVM, null unless something was made.
///
/// Each entry point runs its body through [`EnvUnowned::with_env`], which hands out an
/// [`Env`] and catches anything that would otherwise unwind into the JVM. What comes out
/// has to have a default to fall back to, and a raw reference does not, so it travels in
/// this.
struct Returned(jobject);

impl Default for Returned {
    fn default() -> Self {
        return Returned(std::ptr::null_mut());
    }
}

/// Run an entry point's body with an [`Env`], and hand its result to the JVM.
///
/// The bodies below catch their own panics and turn them into reports; this is the
/// net under that, so nothing at all unwinds out of an `extern "system"` function.
fn entry_point<'local>(
    unowned_env: &mut EnvUnowned<'local>,
    body: impl FnOnce(&mut Env<'local>) -> jobject,
) -> jobject {
    return unowned_env
        .with_env(|env| -> jni::errors::Result<Returned> { Ok(Returned(body(env))) })
        .resolve::<LogErrorAndDefault>()
        .0;
}

/// What the app asks for, as JSON.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Options {
    access_key: JsonAccessKey,
    #[serde(default)]
    read_binary_files: bool,
    #[serde(default)]
    file_prefix: Option<String>,
    /// One of trace/debug/info/warn/error. Anything else means info.
    #[serde(default)]
    log_level: Option<String>,
    /// What to run Terminal Authentication with. Left out for nearly every read.
    #[serde(default)]
    terminal: Option<JsonTerminal>,
}

/// Certificates and a private key, as the contents of the files they were in, in hex.
///
/// No `Debug`, and nothing here is ever logged: one of them is a private key.
#[derive(Deserialize)]
struct JsonTerminal {
    certificates: Vec<String>,
    key: String,
}

impl JsonTerminal {
    /// The error finishes the sentence "These cannot be used, because ...".
    fn credentials(&self) -> Result<TerminalCredentials, String> {
        let decode = |text: &String| from_hex(text).ok_or("they did not arrive in one piece");
        let certificates: Vec<Vec<u8>> = self
            .certificates
            .iter()
            .map(decode)
            .collect::<Result<_, _>>()?;
        return TerminalCredentials::new(&certificates, &decode(&self.key)?);
    }
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    return text
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let digit = |byte: u8| (byte as char).to_digit(16);
            return Some((digit(pair[0])? * 16 + digit(pair[1])?) as u8);
        })
        .collect();
}

/// What the app shows about the certificates it was given, before using them.
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct TerminalCheck {
    /// Why they cannot be used. Finishes the sentence "These cannot be used, because ...".
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
    certificates: Vec<CertificateReport>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertificateReport {
    holder: String,
    /// "CVCA", "Document Verifier" or "terminal".
    role: String,
    authority: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    valid_until: Option<String>,
}

fn check_terminal(json: &str) -> TerminalCheck {
    let failure = |problem: String| TerminalCheck {
        problem: Some(problem),
        ..Default::default()
    };
    // The error is not passed on, since it can quote its input.
    let Ok(terminal) = serde_json::from_str::<JsonTerminal>(json) else {
        return failure("they did not arrive in one piece".to_string());
    };
    return match terminal.credentials() {
        Ok(credentials) => TerminalCheck {
            problem: None,
            certificates: credentials
                .certificates()
                .iter()
                .map(|certificate| CertificateReport {
                    holder: certificate.holder(),
                    role: certificate.role.to_string(),
                    authority: certificate.authority(),
                    valid_from: certificate.valid_from.clone(),
                    valid_until: certificate.valid_until.clone(),
                })
                .collect(),
        },
        Err(problem) => failure(problem),
    };
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum JsonAccessKey {
    #[serde(rename_all = "camelCase")]
    Mrz {
        document_number: String,
        date_of_birth: String,
        date_of_expiry: String,
    },
    #[serde(rename_all = "camelCase")]
    Can { value: String },
}

impl From<JsonAccessKey> for AccessKey {
    fn from(access_key: JsonAccessKey) -> AccessKey {
        return match access_key {
            JsonAccessKey::Mrz {
                document_number,
                date_of_birth,
                date_of_expiry,
            } => AccessKey::Mrz {
                document_number,
                date_of_birth,
                date_of_expiry,
            },
            JsonAccessKey::Can { value } => AccessKey::Can(value),
        };
    }
}

/// How talkative to be, as far as the app is allowed to ask.
///
/// **`trace` is deliberately not reachable from here.** That level carries session keys,
/// the MRZ-derived seed and the decrypted contents of every file, and the app can hand
/// its log to a share sheet. Nothing an app user is diagnosing needs a key: the level
/// exists for the CLI, where the person running it is holding the document and reading
/// their own terminal.
///
/// Refused at the parse rather than by leaving it out of a picker, because a picker is a
/// suggestion — this string arrives as JSON from the other side of the boundary, and
/// anything that can build that JSON could ask for trace.
fn log_level(name: &Option<String>) -> LevelFilter {
    return match name.as_deref().unwrap_or("info").to_lowercase().as_str() {
        "debug" => LevelFilter::Debug,
        "warn" => LevelFilter::Warn,
        "error" => LevelFilter::Error,
        "off" => LevelFilter::Off,
        // Includes "trace", which lands here rather than being honoured.
        _ => LevelFilter::Info,
    };
}

/// Read a document over a tag the app has already connected to.
///
/// `transceiver` implements `PassaufNative.Transceiver`, `progress` implements
/// `PassaufNative.ProgressListener` or is null. Returns the report as JSON;
/// a null return means the JVM is in no state to be given a string.
#[no_mangle]
pub extern "system" fn Java_zone_ave_passauf_PassaufNative_nativeReadDocument<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    options_json: JString<'local>,
    transceiver: JObject<'local>,
    progress: JObject<'local>,
    receiver: JObject<'local>,
) -> jstring {
    return entry_point(&mut unowned_env, |env| {
        read_document(env, &options_json, &transceiver, &progress, &receiver)
    });
}

fn read_document<'local>(
    env: &mut Env<'local>,
    options_json: &JString<'local>,
    transceiver: &JObject<'local>,
    progress: &JObject<'local>,
    receiver: &JObject<'local>,
) -> jstring {
    logger::install();

    let options_json: String = match options_json.try_to_string(env) {
        Ok(text) => text,
        Err(error) => {
            return to_java_string(
                env,
                &Report::failure(format!("Could not read the options: {}", error)),
            )
        }
    };

    let options: Options = match serde_json::from_str(&options_json) {
        Ok(options) => options,
        Err(error) => {
            return to_java_string(
                env,
                &Report::failure(format!("Could not understand the options: {}", error)),
            )
        }
    };

    logger::begin_capture(log_level(&options.log_level));

    // The closures below need the environment to call back into Kotlin, and
    // they are handed out to two different places, so it lives in a cell they
    // can share. Only one of them is ever running at a time.
    let env_cell = RefCell::new(env);

    // A panic below this point would otherwise unwind straight through the JNI
    // boundary, which is undefined behaviour. A card leaving the field comes back
    // as an error now, but plenty of the layers underneath still assert rather
    // than return, and a chip answering something malformed can trip them.
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        read(&env_cell, transceiver, progress, options)
    }));

    let env = env_cell.into_inner();
    let log = logger::take_capture();

    let report = match outcome {
        Ok(Ok(read)) => hand_over(env, receiver, &read, log),
        Ok(Err((kind, error))) => Report {
            log,
            error_kind: Some(kind),
            ..Report::failure(error)
        },
        Err(payload) => Report {
            log,
            ..Report::failure(format!(
                "passauf crashed while reading: {}",
                panic_message(&payload)
            ))
        },
    };

    return to_java_string(env, &report);
}

/// Decode a JPEG 2000 or WSQ image so the app can draw it.
///
/// Android's BitmapFactory has no decoder for either. A good many issuers encode
/// DG2 as JPEG 2000, and fingerprints are usually WSQ. This has nothing to do with reading or checking a
/// document: it is the app asking for help with a picture it already has.
///
/// Returns an int array of `[width, height, pixels...]`, one packed ARGB_8888
/// pixel each, or null if the data does not decode. The header is an internal
/// arrangement between this function and `PassaufNative.decodeImage`.
#[no_mangle]
pub extern "system" fn Java_zone_ave_passauf_PassaufNative_nativeDecodeImage<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    data: JByteArray<'local>,
) -> jintArray {
    return entry_point(&mut unowned_env, |env| decode_image(env, &data));
}

fn decode_image<'local>(env: &mut Env<'local>, data: &JByteArray<'local>) -> jintArray {
    logger::install();

    let bytes = match env.convert_byte_array(data) {
        Ok(bytes) => bytes,
        Err(error) => {
            log::error!("Could not read the image to decode: {}", error);
            return JObject::null().into_raw();
        }
    };

    // The bytes came off a chip or out of an archive, and a decoder fed something
    // malformed is the likeliest thing in this file to panic. Unwinding out of an
    // extern "system" function aborts the whole app.
    let image = match catch_unwind(AssertUnwindSafe(|| crate::images::decode(&bytes))) {
        Ok(Some(image)) => image,
        Ok(None) => return JObject::null().into_raw(),
        Err(payload) => {
            log::error!("The image decoder crashed: {}", panic_message(&payload));
            return JObject::null().into_raw();
        }
    };

    // Android wants one packed ARGB int per pixel, which is a different byte
    // order from the RGBA the decoder produces.
    let mut packed: Vec<i32> = Vec::with_capacity(2 + image.data.len() / 4);
    packed.push(image.width as i32);
    packed.push(image.height as i32);
    for pixel in image.data.chunks_exact(4) {
        let argb = (u32::from(pixel[3]) << 24)
            | (u32::from(pixel[0]) << 16)
            | (u32::from(pixel[1]) << 8)
            | u32::from(pixel[2]);
        packed.push(argb as i32);
    }

    let array = match env.new_int_array(packed.len()) {
        Ok(array) => array,
        Err(error) => {
            log::error!("Could not allocate room for the decoded image: {}", error);
            return JObject::null().into_raw();
        }
    };
    if let Err(error) = array.set_region(env, 0, &packed) {
        log::error!("Could not return the decoded image: {}", error);
        return JObject::null().into_raw();
    }
    return array.into_raw();
}

/// What a parsed MRZ tells the app.
///
/// The document code and the issuing state are here alongside the three fields that
/// unlock a chip, because together they settle what a document *is* before anything has
/// been read off it. That is the whole reason to scan an MRZ ahead of a read rather than
/// recover the same fields from DG1 afterwards.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScannedMrz {
    document_code: String,
    issuing_state: String,
    document_number: String,
    date_of_birth: String,
    date_of_expiry: String,
}

/// A frame's worth of recognised text, and what became of it.
///
/// A scan that will not land is worth explaining rather than leaving as silence, so
/// exactly one of these is set: the fields, or how far the lines got before something
/// refused them.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MrzScanResult {
    mrz: Option<ScannedMrz>,
    problem: Option<String>,
}

/// Parse a machine readable zone out of text recognised in an image.
///
/// The app hands over everything its recogniser saw, one MRZ line per line of `text`,
/// and gets back the document's identity and access fields — or null, when none of those
/// lines were an MRZ, which for a camera pointed at a document is the ordinary case and
/// not an error. Like the decoder above, this touches no card: it is the app asking for
/// help with text it already holds.
///
/// The parsing is [`crate::types::MRZ::from_recognized_lines`], which the CLI's `--mrz`
/// calls just the same. Nothing about how an MRZ is read lives here.
#[no_mangle]
pub extern "system" fn Java_zone_ave_passauf_PassaufNative_nativeParseMrz<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
) -> jstring {
    return entry_point(&mut unowned_env, |env| parse_mrz(env, &text));
}

fn parse_mrz<'local>(env: &mut Env<'local>, text: &JString<'local>) -> jstring {
    logger::install();

    let text: String = match text.try_to_string(env) {
        Ok(text) => text,
        Err(error) => {
            log::error!("Could not read the text to parse: {}", error);
            return JObject::null().into_raw();
        }
    };

    let lines: Vec<String> = text.lines().map(|line| line.to_string()).collect();
    // This runs on every camera frame, over whatever the recogniser made of it. A panic
    // here would unwind out of an extern "system" function and abort the app, so one
    // misread frame must not be able to do that.
    let parsed = catch_unwind(AssertUnwindSafe(|| MRZ::from_recognized_lines(&lines)));
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(payload) => {
            log::error!(
                "Parsing a recognised MRZ crashed: {}",
                panic_message(&payload)
            );
            let result = MrzScanResult {
                mrz: None,
                problem: Some("passauf could not make sense of those lines.".to_string()),
            };
            return match serde_json::to_string(&result).map(|json| env.new_string(json)) {
                Ok(Ok(text)) => text.into_raw(),
                _ => JObject::null().into_raw(),
            };
        }
    };
    let result = match parsed {
        Ok(mrz) => MrzScanResult {
            mrz: Some(ScannedMrz {
                document_code: mrz.document_code().clone(),
                issuing_state: mrz.issuing_state().clone(),
                document_number: mrz.document_number().clone(),
                date_of_birth: mrz.date_of_birth().clone(),
                date_of_expiry: mrz.date_of_expiry().clone(),
            }),
            problem: None,
        },
        Err(failure) => MrzScanResult {
            mrz: None,
            problem: Some(failure.to_string()),
        },
    };

    let json = match serde_json::to_string(&result) {
        Ok(json) => json,
        Err(error) => {
            log::error!("Could not serialize the parsed MRZ: {}", error);
            return JObject::null().into_raw();
        }
    };

    return match env.new_string(json) {
        Ok(text) => text.into_raw(),
        Err(error) => {
            log::error!("Could not return the parsed MRZ: {}", error);
            JObject::null().into_raw()
        }
    };
}

/// Rebuild a read from files the app unpacked out of an archive.
///
/// Takes their names and, in the same order, their contents. Returns the same report
/// shape a live read produces, with the session part left out because there was none, and
/// hands over the files in the same way. Touches no card, so it is nothing like the read
/// above; it is the app asking what a set of data groups amounts to.
#[no_mangle]
pub extern "system" fn Java_zone_ave_passauf_PassaufNative_nativeReadFiles<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    names: JObjectArray<'local, JString<'local>>,
    contents: JObjectArray<'local, JByteArray<'local>>,
    receiver: JObject<'local>,
) -> jstring {
    return entry_point(&mut unowned_env, |env| {
        read_files(env, &names, &contents, &receiver)
    });
}

fn read_files<'local>(
    env: &mut Env<'local>,
    names: &JObjectArray<'local, JString<'local>>,
    contents: &JObjectArray<'local, JByteArray<'local>>,
    receiver: &JObject<'local>,
) -> jstring {
    logger::install();
    logger::begin_capture(LevelFilter::Info);

    let files = match take_files(env, names, contents) {
        Ok(files) => files,
        Err(error) => {
            return to_java_string(
                env,
                &Report::failure(format!("Could not take in the files: {}", error)),
            )
        }
    };

    // Same guard as the read above: the parsers below assert in places, and a file
    // someone hand-edited is exactly the sort of input that finds one.
    let outcome = catch_unwind(AssertUnwindSafe(|| session::read_from_files(&files)));
    let log = logger::take_capture();

    let report = match outcome {
        Ok(read) => hand_over(env, receiver, &read, log),
        Err(payload) => Report {
            log,
            ..Report::failure(format!(
                "passauf crashed while reading those files: {}",
                panic_message(&payload)
            ))
        },
    };
    return to_java_string(env, &report);
}

/// Copy files out of the two arrays the app put them in.
fn take_files(
    env: &mut Env<'_>,
    names: &JObjectArray<'_, JString<'_>>,
    contents: &JObjectArray<'_, JByteArray<'_>>,
) -> jni::errors::Result<Vec<(String, Vec<u8>)>> {
    let mut files = vec![];
    for index in 0..names.len(env)? {
        // In a frame each, for the reason [`transceive`] gives.
        let file = env.with_local_frame(4, |env| -> jni::errors::Result<_> {
            let name = names.get_element(env, index)?.try_to_string(env)?;
            let data = contents.get_element(env, index)?;
            return Ok((name, env.convert_byte_array(&data)?));
        })?;
        files.push(file);
    }
    return Ok(files);
}

/// Look at certificates and a key for Terminal Authentication, without using them.
///
/// Returns a [`TerminalCheck`] as JSON. Touches no card.
#[no_mangle]
pub extern "system" fn Java_zone_ave_passauf_PassaufNative_nativeCheckTerminal<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    terminal_json: JString<'local>,
) -> jstring {
    return entry_point(&mut unowned_env, |env| {
        let Ok(json) = terminal_json.try_to_string(env) else {
            return JObject::null().into_raw();
        };
        let check = catch_unwind(|| check_terminal(&json)).unwrap_or_else(|_| TerminalCheck {
            problem: Some("passauf could not make sense of them".to_string()),
            ..Default::default()
        });
        let json = serde_json::to_string(&check).unwrap_or_default();
        return match env.new_string(json) {
            Ok(text) => text.into_raw(),
            Err(_) => JObject::null().into_raw(),
        };
    });
}

/// Tell which files are certificates or a key for Terminal Authentication.
///
/// Takes a JSON array of their contents in hex, and returns one of "certificates",
/// "privateKey" and "other" for each, as a JSON array in the same order.
#[no_mangle]
pub extern "system" fn Java_zone_ave_passauf_PassaufNative_nativeTerminalFileKinds<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    files_json: JString<'local>,
) -> jstring {
    return entry_point(&mut unowned_env, |env| {
        let Ok(json) = files_json.try_to_string(env) else {
            return JObject::null().into_raw();
        };
        return match env.new_string(terminal_file_kinds(&json)) {
            Ok(text) => text.into_raw(),
            Err(_) => JObject::null().into_raw(),
        };
    });
}

fn terminal_file_kinds(json: &str) -> String {
    let files: Vec<String> = serde_json::from_str(json).unwrap_or_default();
    let kinds: Vec<&str> = files
        .iter()
        .map(|file| {
            // One file that trips the parser up says nothing about the others.
            let kind = catch_unwind(|| from_hex(file).map(|contents| FileKind::of(&contents)));
            return match kind {
                Ok(Some(FileKind::Certificates)) => "certificates",
                Ok(Some(FileKind::PrivateKey)) => "privateKey",
                _ => "other",
            };
        })
        .collect();
    return serde_json::to_string(&kinds).unwrap_or_default();
}

/// Everything that happens between the two JNI conversions.
fn read<'local>(
    env_cell: &RefCell<&mut Env<'local>>,
    transceiver: &JObject<'local>,
    progress: &JObject<'local>,
    options: Options,
) -> Result<session::DocumentRead, (String, String)> {
    let access_key: AccessKey = options.access_key.into();
    // The app has checked these already, so this is not where anyone finds out.
    let terminal = options
        .terminal
        .map(|terminal| terminal.credentials())
        .transpose()
        .map_err(|problem| {
            let error = format!("The certificates cannot be used, because {}.", problem);
            return ("terminal".to_string(), error);
        })?;
    let read_options = ReadOptions {
        file_prefix: options
            .file_prefix
            .unwrap_or_else(|| session::file_prefix_for(&access_key)),
        access_key,
        read_binary_files: options.read_binary_files,
        // The app gets the files in memory, once the read is done.
        dump_path: None,
        // Nothing here has a terminal to print to.
        print: false,
        require_pace: false,
        terminal,
    };

    let mut smartcard: Box<dyn crate::smartcard_abstractions::Smartcard> =
        Box::new(CallbackSmartcard::new(|apdu: &[u8]| {
            return transceive(env_cell, transceiver, apdu);
        }));

    let mut report_progress = |stage: session::Progress| {
        notify_progress(env_cell, progress, &stage);
    };

    return session::read_document(&mut smartcard, &read_options, &mut report_progress)
        .map_err(|error| (error.kind().to_string(), error.to_string()));
}

/// Hand one APDU to `IsoDep.transceive` and bring the response back.
///
/// Everything here happens inside a local frame, and that is not tidiness. A JNI local
/// reference lives until the *native method* returns, and reading a document is one
/// native method with hundreds of exchanges inside it — every byte array in and every
/// byte array out. Reading a passport with its portrait is comfortably two hundred
/// exchanges, and a document carrying a signature or extra photographs runs to several
/// hundred more.
///
/// ART aborts the process at 512 outstanding local references, with `local reference
/// table overflow` and nothing else useful. The frame gives each exchange its own
/// scope, so the count returns to zero every APDU rather than climbing all read.
fn transceive<'local>(
    env_cell: &RefCell<&mut Env<'local>>,
    transceiver: &JObject<'local>,
    apdu: &[u8],
) -> Option<Vec<u8>> {
    let env = env_cell.borrow_mut();

    // Two references per exchange is the normal case; the rest is headroom.
    let framed: Result<Option<Vec<u8>>, jni::errors::Error> =
        env.with_local_frame(8, |env| Ok(exchange(env, transceiver, apdu)));

    return match framed {
        Ok(response) => response,
        Err(error) => {
            log::error!("Could not make room to talk to the tag: {}", error);
            None
        }
    };
}

/// The exchange itself, running inside the frame [`transceive`] set up.
///
/// The two lifetimes are deliberately unrelated. Inside a local frame the environment
/// is handed over with a fresh, shorter lifetime, while the transceiver object belongs
/// to the frame outside it — tying them together would demand the outer one live as
/// long as the inner, which is backwards.
fn exchange(env: &mut Env<'_>, transceiver: &JObject<'_>, apdu: &[u8]) -> Option<Vec<u8>> {
    let command = match env.byte_array_from_slice(apdu) {
        Ok(command) => command,
        Err(error) => {
            log::error!("Could not hand the APDU to the tag: {}", error);
            return None;
        }
    };

    let response = env.call_method(
        transceiver,
        jni_str!("transceive"),
        jni_sig!("([B)[B"),
        &[JValue::Object(&command)],
    );

    // A tag leaving the field throws, and the exception has to be cleared
    // before anything else touches this environment.
    if env.exception_check() {
        env.exception_clear();
        log::warn!("The tag threw while exchanging an APDU, most likely it moved out of range.");
        return None;
    }

    let response = match response.and_then(|value| value.l()) {
        Ok(response) => response,
        Err(error) => {
            log::error!("The tag returned nothing usable: {}", error);
            return None;
        }
    };
    if response.is_null() {
        return None;
    }

    // Checked: anything but a byte[] here is the app breaking its side of the contract.
    let response = match env.cast_local::<JByteArray>(response) {
        Ok(response) => response,
        Err(error) => {
            log::error!("The tag's response was not a byte array: {}", error);
            return None;
        }
    };
    return match env.convert_byte_array(&response) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            log::error!("Could not read the tag's response: {}", error);
            None
        }
    };
}

/// Tell the app where the read has got to, if it asked to be told.
fn notify_progress<'local>(
    env_cell: &RefCell<&mut Env<'local>>,
    progress: &JObject<'local>,
    stage: &session::Progress,
) {
    if progress.is_null() {
        return;
    }
    let env = env_cell.borrow_mut();

    // Two strings per call, once per file, for the same reason the exchange above is
    // framed: everything made here would otherwise sit in the local reference table
    // until the whole read returns.
    let framed: Result<(), jni::errors::Error> =
        env.with_local_frame(8, |env| Ok(report(env, progress, stage)));
    if let Err(error) = framed {
        log::warn!("Could not report progress: {}", error);
    }
}

/// The call itself, inside the frame [`notify_progress`] set up.
fn report(env: &mut Env<'_>, progress: &JObject<'_>, stage: &session::Progress) {
    // The stage name is for the app to branch on, the message for it to show.
    let name = match stage {
        session::Progress::ReadingCardAccess => "readingCardAccess",
        session::Progress::Authenticating => "authenticating",
        session::Progress::Authenticated(_) => "authenticated",
        session::Progress::ReadingFile(..) => "readingFile",
        session::Progress::CheckingChip(_) => "checkingChip",
        session::Progress::Checking => "checking",
        session::Progress::Done => "done",
    };

    // Zeros where there is nothing to count, which spares the app a boxed null.
    let counts = match stage {
        session::Progress::ReadingFile(_, Some(count))
        | session::Progress::CheckingChip(Some(count)) => [
            count.number,
            count.total,
            count.bytes_read,
            count.file_length,
        ],
        _ => [0; 4],
    };
    let [number, total, bytes_read, file_length] = counts.map(|count| count as i32);

    let (name, message) = match (env.new_string(name), env.new_string(stage.to_string())) {
        (Ok(name), Ok(message)) => (name, message),
        _ => return,
    };

    let called = env.call_method(
        progress,
        jni_str!("onProgress"),
        jni_sig!("(Ljava/lang/String;Ljava/lang/String;IIII)V"),
        &[
            JValue::Object(&name),
            JValue::Object(&message),
            JValue::Int(number),
            JValue::Int(total),
            JValue::Int(bytes_read),
            JValue::Int(file_length),
        ],
    );
    // Progress is decoration; an app that throws from it should not take the
    // read down with it.
    if env.exception_check() {
        env.exception_clear();
    }
    let _ = called;
}

/// Give the app a finished read's files, and make the report that names them.
///
/// Files first, and without them no report: it would name a file the app does not have,
/// which would then be missing from what it saves without anyone being told.
fn hand_over(
    env: &mut Env<'_>,
    receiver: &JObject<'_>,
    read: &session::DocumentRead,
    log: Vec<String>,
) -> Report {
    for file in read.files.iter().flat_map(|file| &file.dumped) {
        let given = env.with_local_frame(8, |env| -> jni::errors::Result<()> {
            let name = env.new_string(&file.name)?;
            let data = env.byte_array_from_slice(&file.data)?;
            env.call_method(
                receiver,
                jni_str!("onFile"),
                jni_sig!("(Ljava/lang/String;[B)V"),
                &[JValue::Object(&name), JValue::Object(&data)],
            )?;
            return Ok(());
        });
        // The app running out of memory arrives here as an exception.
        if env.exception_check() {
            env.exception_clear();
        }
        if let Err(error) = given {
            return Report {
                log,
                ..Report::failure(format!(
                    "Could not pass the document's files to the app: {}",
                    error
                ))
            };
        }
    }
    return build_report(read, log);
}

/// Turn a finished read into its report, without letting a panic out.
///
/// The report walks every parsed structure again, MRZ check digits included, so input
/// that got through the read can still trip something here.
fn build_report(read: &session::DocumentRead, log: Vec<String>) -> Report {
    let outcome = catch_unwind(AssertUnwindSafe(|| report::build(read, log.clone())));
    return match outcome {
        Ok(report) => report,
        Err(payload) => Report {
            log,
            ..Report::failure(format!(
                "passauf crashed while describing the read: {}",
                panic_message(&payload)
            ))
        },
    };
}

/// Serialize the report and hand it to the JVM.
fn to_java_string(env: &mut Env, report: &Report) -> jstring {
    let json = serde_json::to_string(report).unwrap_or_else(|error| {
        // Falling back by hand, since the thing that failed is the serializer.
        // A plain string always serializes, and does its own escaping.
        let message = serde_json::to_string(&format!("Could not serialize the report: {}", error))
            .unwrap_or_else(|_| "\"Could not serialize the report.\"".to_string());
        format!(
            "{{\"ok\":false,\"error\":{},\
             \"files\":[],\"portraits\":[],\"warnings\":[],\"log\":[]}}",
            message
        )
    });

    return match env.new_string(json) {
        Ok(text) => text.into_raw(),
        Err(error) => {
            log::error!("Could not return the report: {}", error);
            JObject::null().into_raw()
        }
    };
}

/// The message a panic carried, for the report and the log.
///
/// Cut off where the standard library starts quoting the value it panicked over: a
/// string slicing panic names the whole string, and here that string is document data.
fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    let message = if let Some(message) = payload.downcast_ref::<&str>() {
        message.to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        return "no message".to_string();
    };
    return match message.find(['`', '\'']) {
        Some(quote) => format!("{}…", message[..quote].trim_end()),
        None => message,
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_document::Issuer;

    /// The app sends the access key as a tagged object, and getting either
    /// variant wrong means a read that cannot possibly succeed.
    #[test]
    fn reads_both_kinds_of_access_key() {
        let options: Options = serde_json::from_str(
            r#"{"accessKey":{"type":"mrz","documentNumber":"A123B234",
                "dateOfBirth":"030201","dateOfExpiry":"350212"},
                "readBinaryFiles":true}"#,
        )
        .unwrap();
        assert!(options.read_binary_files);
        match AccessKey::from(options.access_key) {
            AccessKey::Mrz {
                document_number,
                date_of_birth,
                date_of_expiry,
            } => {
                assert_eq!(document_number, "A123B234");
                assert_eq!(date_of_birth, "030201");
                assert_eq!(date_of_expiry, "350212");
            }
            _ => panic!("expected an MRZ access key"),
        }

        let options: Options =
            serde_json::from_str(r#"{"accessKey":{"type":"can","value":"123456"}}"#).unwrap();
        // Anything the app leaves out has to take a safe default.
        assert!(!options.read_binary_files);
        match AccessKey::from(options.access_key) {
            AccessKey::Can(value) => assert_eq!(value, "123456"),
            _ => panic!("expected a CAN access key"),
        }
    }

    #[test]
    fn checks_the_certificates_for_a_terminal() {
        let root = Issuer::new("UTCVCA00001");
        let terminal = Issuer::new("UTIS00001");
        let certificate = session::hex(&root.certify(&terminal, 0x03));
        let json = |key: &str| format!(r#"{{"certificates":["{certificate}"],"key":"{key}"}}"#);

        let check = check_terminal(&json(&session::hex(&terminal.key_file())));
        assert_eq!(
            serde_json::to_string(&check).unwrap(),
            r#"{"certificates":[{"holder":"UTIS00001","role":"terminal","authority":"UTCVCA00001","validFrom":"2026-01-02","validUntil":"2027-12-31"}]}"#
        );

        let check = check_terminal(&json(&session::hex(&root.key_file())));
        assert_eq!(
            check.problem.as_deref(),
            Some("the key does not belong to any terminal certificate among them")
        );
        for damaged in ["0", "zz", "+1"] {
            assert!(check_terminal(&json(damaged)).problem.is_some());
        }
        // The input is not repeated, since a private key can be in it.
        let check = check_terminal(r#"{"certificates":"5EC2E7"}"#);
        assert!(!check.problem.unwrap().contains("5EC2E7"));
    }

    #[test]
    fn sorts_the_files_for_a_terminal() {
        let root = Issuer::new("UTCVCA00001");
        let files = [root.certify(&root, 0xC3), root.key_file(), b"junk".to_vec()];
        let files: Vec<String> = files.iter().map(|file| session::hex(file)).collect();
        assert_eq!(
            terminal_file_kinds(&serde_json::to_string(&files).unwrap()),
            r#"["certificates","privateKey","other"]"#
        );
        assert_eq!(terminal_file_kinds("not JSON"), "[]");
    }

    #[test]
    fn a_read_takes_certificates_only_when_given_some() {
        let options = |rest: &str| -> Options {
            let key = r#""accessKey":{"type":"can","value":"123456"}"#;
            serde_json::from_str(&format!("{{{key}{rest}}}")).unwrap()
        };
        assert!(options("").terminal.is_none());
        let terminal = options(r#","terminal":{"certificates":["7F21"],"key":"30"}"#).terminal;
        assert_eq!(terminal.unwrap().certificates, ["7F21"]);
    }

    #[test]
    fn a_panic_message_does_not_carry_the_value_it_quoted() {
        let payload = std::panic::catch_unwind(|| {
            let text = String::from("L898902Cé");
            let _ = &text[..text.len() - 1];
        })
        .unwrap_err();
        let message = panic_message(&payload);
        assert!(!message.contains("L898902C"), "{}", message);
        assert!(message.contains("byte index"), "{}", message);
    }

    #[test]
    fn falls_back_to_info_for_an_unknown_log_level() {
        assert_eq!(log_level(&Some("debug".to_string())), LevelFilter::Debug);
        assert_eq!(log_level(&None), LevelFilter::Info);
        assert_eq!(log_level(&Some("shout".to_string())), LevelFilter::Info);
    }

    /// trace prints session keys, the MRZ-derived seed and the decrypted contents of
    /// every file, and the app can hand its log to a share sheet. Leaving the level out
    /// of a picker is not enough, because this string arrives as JSON from the far side
    /// of the boundary: it has to be refused here.
    #[test]
    fn the_app_cannot_ask_for_trace() {
        assert_eq!(log_level(&Some("trace".to_string())), LevelFilter::Info);
        assert_eq!(log_level(&Some("TRACE".to_string())), LevelFilter::Info);
        assert_eq!(log_level(&Some("Trace".to_string())), LevelFilter::Info);
    }

    #[test]
    fn the_levels_the_app_may_ask_for_still_work() {
        assert_eq!(log_level(&Some("warn".to_string())), LevelFilter::Warn);
        assert_eq!(log_level(&Some("error".to_string())), LevelFilter::Error);
        assert_eq!(log_level(&Some("off".to_string())), LevelFilter::Off);
    }
}
