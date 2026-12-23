#!/usr/bin/env python3
"""Write the open-source notices the Android app ships.

The APK carries code from a good many other projects: the Rust crates the native
library is built from, the AndroidX and Kotlin libraries on the Java side, and
Tesseract4Android with the C libraries it bundles. Most of their licences ask for
the licence text and copyright notices to go along with every copy, and an APK is a
copy. This collects them into one text file the app shows under Settings.

What goes in, and from where:

- Rust: every crate the `android` feature set links for aarch64, from `cargo
  metadata`, with the licence and notice files each crate ships.
- Java/Kotlin: every artifact on the release runtime classpath, from Gradle. Gradle's
  cache keeps no POMs here, so licences come from LICENCES_BY_GROUP below, and any
  artifact it does not cover is an error rather than a guess. Licence and notice files
  inside the artifacts themselves are included as they are.
- The two fonts, from android/licenses/ and tesseract-ocrb-passauf/fonts/.
- Tesseract4Android's native libraries, the OCR model, and the full Apache-2.0 text,
  from android/licenses/, where they were copied from the sources named there.

Run from anywhere; needs cargo and a Gradle that can resolve offline:

    python3 tools/third_party_notices.py
"""

import json
import re
import subprocess
import sys
import zipfile
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANDROID = ROOT / "android"
LICENSES = ANDROID / "licenses"
OCR_B_LICENCE = ROOT / "tesseract-ocrb-passauf" / "fonts" / "OCR-B-LICENSE.txt"
OUTPUT = ANDROID / "app" / "src" / "main" / "assets" / "third_party_notices.txt"
GRADLE_CACHE = Path.home() / ".gradle" / "caches" / "modules-2" / "files-2.1"

# Maven groups and the licence their artifacts are under, checked against each
# project's published licence. Longest prefix wins.
LICENCES_BY_GROUP = {
    "androidx.": "Apache-2.0",
    "com.google.auto.value": "Apache-2.0",
    "com.google.code.findbugs": "Apache-2.0",
    "com.google.dagger": "Apache-2.0",
    "com.google.errorprone": "Apache-2.0",
    "com.google.guava": "Apache-2.0",
    "com.google.j2objc": "Apache-2.0",
    "cz.adaptech.tesseract4android": "Apache-2.0",
    "jakarta.inject": "Apache-2.0",
    "javax.inject": "Apache-2.0",
    "org.checkerframework": "MIT",
    "org.jetbrains.kotlin": "Apache-2.0",
    "org.jetbrains.kotlinx": "Apache-2.0",
    "org.jetbrains": "Apache-2.0",
    "org.jspecify": "Apache-2.0",
}

LICENCE_FILE = re.compile(r"(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)", re.IGNORECASE)
# What a licence or notice file is saved as. The name alone is not enough: a
# class called CopyrightKt.class matches it too, and is not text.
LICENCE_FILE_SUFFIXES = ("", ".txt", ".md")

TESSERACT4ANDROID = ("cz.adaptech.tesseract4android", "tesseract4android")
# The C libraries each Tesseract4Android release is built with. They are compiled
# into its .so files, so nothing in the artifact names them: the versions here
# were looked up by hand, and a new release has to be looked up and added the
# same way before its notices can be written.
BUNDLED_BY_TESSERACT4ANDROID = {
    "4.9.0": {
        "tesseract": "5.5.1",
        "leptonica": "1.85.0",
        "libjpeg": "9f",
        "libpng": "1.6.48",
    },
}
RULE = "=" * 78


def rust_crates():
    """(name, version, licence expression, [(file name, text)]) per linked crate."""
    metadata = json.loads(
        subprocess.check_output(
            [
                "cargo", "metadata", "--format-version", "1",
                "--no-default-features", "--features", "android",
                "--filter-platform", "aarch64-linux-android",
            ],
            cwd=ROOT,
        )
    )
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    root = metadata["resolve"]["root"]

    # Only what is linked: normal dependencies, not build or dev ones.
    seen, stack = set(), [root]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        for dependency in nodes[current]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                stack.append(dependency["pkg"])
    seen.discard(root)

    crates = []
    for package_id in seen:
        package = packages[package_id]
        directory = Path(package["manifest_path"]).parent
        files = []
        for path in sorted(directory.iterdir()):
            if path.is_file() and LICENCE_FILE.search(path.name):
                files.append((path.name, path.read_text(errors="replace")))
        crates.append((package["name"], package["version"], package["license"] or "?", files))
    return sorted(crates)


def gradle_artifacts():
    """group:artifact:version for everything on the release runtime classpath."""
    output = subprocess.check_output(
        [
            "./gradlew", "--offline", "-q", ":app:dependencies",
            "--configuration", "releaseRuntimeClasspath",
        ],
        cwd=ANDROID,
        text=True,
    )
    artifacts = set()
    for match in re.finditer(r"([\w.-]+):([\w.-]+):([\w.-]+)(?: -> ([\w.-]+))?", output):
        group, name, version, resolved = match.groups()
        artifacts.add((group, name, resolved or version))
    return sorted(artifacts)


def licence_for_group(group):
    matches = [prefix for prefix in LICENCES_BY_GROUP if group.startswith(prefix)]
    if not matches:
        return None
    return LICENCES_BY_GROUP[max(matches, key=len)]


def files_inside(group, name, version):
    """Licence and notice files shipped inside an artifact, if Gradle has it."""
    files = []
    # Any archive there, not only <name>-<version>: Gradle stores an AAR published
    # through module metadata under the file name the metadata gives it, so
    # ui-android's is ui.aar.
    for archive in sorted(GRADLE_CACHE.glob(f"{group}/{name}/{version}/*/*")):
        if archive.suffix not in (".jar", ".aar"):
            continue
        if archive.stem.endswith(("-sources", "-javadoc")):
            continue
        with zipfile.ZipFile(archive) as outer:
            zips = [outer]
            if "classes.jar" in outer.namelist():
                zips.append(zipfile.ZipFile(BytesIO(outer.read("classes.jar"))))
            for container in zips:
                for entry in container.namelist():
                    if entry.endswith("/") or not is_licence_file(entry):
                        continue
                    found = (entry, container.read(entry).decode(errors="replace"))
                    # The same file often sits in both the AAR and its classes.jar.
                    if found not in files:
                        files.append(found)
    return files


def is_licence_file(entry):
    """Whether an archive entry is a licence or notice, going by its name."""
    base = entry.rsplit("/", 1)[-1]
    return bool(LICENCE_FILE.search(base)) and Path(base).suffix.lower() in LICENCE_FILE_SUFFIXES


def bundled_native_libraries(artifacts):
    """Tesseract4Android's version and those of the C libraries built into it."""
    versions = [
        version for group, name, version in artifacts if (group, name) == TESSERACT4ANDROID
    ]
    if len(versions) != 1:
        sys.exit(f"Expected one Tesseract4Android on the classpath, found {versions}.")
    bundled = BUNDLED_BY_TESSERACT4ANDROID.get(versions[0])
    if bundled is None:
        sys.exit(
            f"Tesseract4Android {versions[0]} is not in BUNDLED_BY_TESSERACT4ANDROID. Add "
            "the Tesseract, Leptonica, libjpeg and libpng versions it is built with, and "
            "check android/licenses/ still holds the texts those versions ship."
        )
    return versions[0], bundled


def main():
    apache = (LICENSES / "Apache-2.0.txt").read_text()
    out = []
    write = out.append

    write("Open-source notices\n")
    write(
        "passauf is MIT licensed; its source is at https://github.com/aveao/passauf.\n"
        "It is built from the projects below, under the licences shown. Where a project\n"
        "offers a choice of licences, it is used under any of them, and the texts\n"
        "included are the ones its authors ship. The full Apache License 2.0 is at the\n"
        "end, once, for every project under it.\n\n"
        "The source of each Rust crate is on crates.io under the name and version given,\n"
        "and the source of each Java or Kotlin library on Maven Central or Google's Maven\n"
        "repository under its coordinates; Tesseract4Android's is on GitHub at\n"
        "https://github.com/adaptech-cz/Tesseract4Android.\n"
    )

    write(f"\n{RULE}\nOCR model\n{RULE}\n")
    write(
        "assets/tessdata/ocrb.traineddata is fine-tuned from the eng model in\n"
        "tessdata_best (https://github.com/tesseract-ocr/tessdata_best), Copyright the\n"
        "Tesseract OCR authors, under the Apache License 2.0. The fine-tuning is\n"
        "described in tesseract-ocrb-passauf/ in passauf's source.\n"
    )

    write(f"\n{RULE}\nFonts\n{RULE}\n")
    write("\n--- Public Sans ---\n" + (LICENSES / "PublicSans-OFL.txt").read_text())
    write("\n--- OCR-B ---\n" + OCR_B_LICENCE.read_text())

    artifacts = gradle_artifacts()
    tesseract4android, bundled = bundled_native_libraries(artifacts)
    write(
        f"\n{RULE}\nNative libraries bundled by Tesseract4Android {tesseract4android}\n{RULE}\n"
    )
    write(
        f"Tesseract OCR {bundled['tesseract']} - Apache-2.0 (see the end of this file)\n"
        f"Leptonica {bundled['leptonica']}, libjpeg {bundled['libjpeg']}, "
        f"libpng {bundled['libpng']} - licences follow.\n"
    )
    write("\n--- Leptonica ---\n" + (LICENSES / "leptonica-license.txt").read_text())
    write(
        "\n--- libjpeg ---\n"
        "This software is based in part on the work of the Independent JPEG Group.\n\n"
        + (LICENSES / "libjpeg-LEGAL-ISSUES.txt").read_text()
    )
    write("\n--- libpng ---\n" + (LICENSES / "libpng-LICENSE.txt").read_text())

    write(f"\n{RULE}\nJava and Kotlin libraries\n{RULE}\n")
    unknown = []
    for group, name, version in artifacts:
        licence = licence_for_group(group)
        if licence is None:
            unknown.append(f"{group}:{name}:{version}")
            continue
        write(f"\n{group}:{name}:{version} - {licence}\n")
        for entry, text in files_inside(group, name, version):
            # The Apache text is included once, at the end.
            if text.strip() == apache.strip() or "Apache License" in text[:200]:
                continue
            write(f"--- {entry} ---\n{text.rstrip()}\n")
    if unknown:
        sys.exit("No licence known for: " + ", ".join(unknown) + ". Add the group to "
                 "LICENCES_BY_GROUP after checking what it is published under.")

    write(f"\n{RULE}\nRust crates in the native library\n{RULE}\n")
    for name, version, licence, files in rust_crates():
        write(f"\n{name} {version} - {licence}\n")
        if not files:
            write("(The crate ships no licence file.)\n")
        for file_name, text in files:
            if "Apache License" in text[:200] and "Version 2.0" in text[:400]:
                write(f"--- {file_name}: the Apache License 2.0, at the end ---\n")
                continue
            write(f"--- {file_name} ---\n{text.rstrip()}\n")

    write(f"\n{RULE}\nApache License 2.0\n{RULE}\n\n{apache.strip()}\n")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text("".join(out))
    print(f"Wrote {OUTPUT.relative_to(ROOT)} ({OUTPUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
