"""Materialize the pinned Heltec V4 OLED inputs without a checkout or network."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE = ROOT / "firmware"
ALPHA = FIRMWARE / "alpha"
OUT = ROOT / "out"
SRC = OUT / "src"
LIB = OUT / "lib"
PROFILE = json.loads((ROOT / "tools/profile.json").read_bytes())
PATCHES = ("integration", "radio-safety", "oled", "first-access", "advert-gate", "name-limit")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract(deps, pin, dest):
    archive = deps / pin["archive"]
    require(sha(archive) == pin["sha256"], f"Wrong archive: {archive.name}")
    with zipfile.ZipFile(archive) as source:
        require(source.comment.decode("ascii") == pin["commit"], "Wrong source revision")
        for entry in source.infolist():
            parts = PurePosixPath(entry.filename).parts
            require(parts and parts[0].endswith(pin["commit"]) and ".." not in parts
                    and ":" not in entry.filename and "\\" not in entry.filename, "Unsafe zip path")
            if not entry.is_dir():
                path = dest.joinpath(*parts[1:])
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as file:
                    file.write(source.read(entry))


def stage_deps(deps):
    pins = json.loads((ALPHA / "upstream.json").read_bytes())
    extract(deps, pins["meshcore"], SRC)
    extract(deps, pins["radiolib"], LIB / "RadioLib")
    shutil.copytree(SRC / "arch/esp32/AsyncElegantOTA", LIB / "AsyncElegantOTA")
    libraries = json.loads((ROOT / "tools/libraries.json").read_bytes())
    for name, spec in libraries.items():
        folder = name.split("/")[1]
        for relative, expected in spec["files"].items():
            file = deps / "lib" / folder / relative
            require(sha(file) == expected, f"Wrong input: {name}/{relative}")
            target = LIB / folder / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, target)


def overlay():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(OUT)
    for name in PATCHES:
        patch = ALPHA / (name + ".patch")
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index", patch],
                       check=True, cwd=SRC, env=env)
    for name in ("alpha", "network", "observer", "storage"):
        folder = SRC / "src" / ("nodus" if name == "observer" else name)
        folder.mkdir()
        for file in (FIRMWARE / name).iterdir():
            if file.suffix in (".cpp", ".c", ".h", ".inc"):
                shutil.copyfile(file, folder / file.name)
    shutil.copytree(ALPHA / "https-sdk", SRC / "src/alpha/https-sdk")
    shutil.copyfile(ALPHA / "partitions.csv", SRC / "alpha-partitions.csv")


def write_assets(folder):
    blob = (OUT / "packed/index.html.gz").read_bytes()
    require(len(blob) <= 98304 and gzip.decompress(blob) == (OUT / "packed/index.html").read_bytes(),
            "Invalid compressed interface")
    rows = "\n".join(",".join(map(str, blob[i:i+32])) + "," for i in range(0, len(blob), 32))
    text = """#pragma once
#include <stddef.h>
#include <stdint.h>
namespace nodus { namespace alpha {
struct WebAsset { const char* path; const char* mime; const uint8_t* data; size_t size; };\x20
static const uint8_t webAsset0[] = {
""" + rows + """
};
static const WebAsset webAssets[] = {
{"/", "text/html; charset=utf-8", webAsset0, sizeof(webAsset0)},
};
static const size_t webAssetCount = 1;
} }
"""
    (folder / "web_assets.h").write_bytes(text.encode("ascii"))
    root = (ALPHA / "publisher-root.json").read_bytes()
    require(hashlib.sha256(root).hexdigest() ==
            "4e31959db1e6bcd378988e17c7a2fc5d3a8f7d82d05e1e2910d7ecf3e3b6f970", "Trust metadata differs")
    text = ("static const uint8_t publisherRoot[] = {" + ",".join(map(str, root)) + "};\n"
            f"static constexpr size_t publisherRootBytes = {len(root)};\n"
            'static constexpr char publisherDefaultSource[] = '
            '"https://raw.githubusercontent.com/VoxMesh/nodus-observer/ota/catalog";\n')
    (folder / "ota_root.h").write_bytes(text.replace("\n", "\r\n").encode("ascii"))


def tool(packages, name):
    return packages / "toolchain-xtensa-esp32s3/bin" / ("xtensa-esp32s3-elf-" + name + ".exe")


def sdk_path(packages):
    return packages / "framework-arduinoespressif32/tools/sdk/esp32s3"


def verify_sdk(packages):
    sdk = sdk_path(packages)
    for name, version in PROFILE["packages"].items():
        info = json.loads((packages / name / "package.json").read_bytes())
        require(info["version"] == version, f"Wrong version of {name}")
    for path, digest in PROFILE["sdkSHA256"].items():
        require(sha(sdk / path) == digest, f"Unexpected SDK input: {path}")


def descriptor(packages, folder):
    # Keep the SDK descriptor accessors and the panic-safe ELF digest.
    source = (folder / "alpha.cpp").read_text("utf-8")
    version = re.search(r'constexpr char kVersion\[\] = "([^"]+)"', source)[1].encode("ascii")
    require(0 < len(version) < 32, "Invalid version")
    obj = OUT / "esp_app_desc.c.obj"
    data = OUT / "descriptor"
    subprocess.run([tool(packages, "ar"), "x", sdk_path(packages) / "lib/libapp_update.a", obj.name],
                   cwd=OUT, check=True)
    copy = tool(packages, "objcopy")
    subprocess.run([copy, "--dump-section", f".rodata_desc={data}", obj], check=True)
    image = bytearray(data.read_bytes())
    require(len(image) == 256 and image[:8] == struct.pack("<II", 0xabcd5432, 0)
            and image[48:80].rstrip(b"\0") == b"arduino-lib-builder", "Unexpected SDK descriptor")
    image[16:48] = version.ljust(32, b"\0")
    image[48:80] = b"Nodus".ljust(32, b"\0")
    data.write_bytes(image)
    subprocess.run([copy, "--update-section", f".rodata_desc={data}", obj, folder / "nodus-app-desc.o"],
                   check=True)


def snapshot():
    entries = [{"path": p.relative_to(SRC).as_posix(), "sha256": sha(p)}
               for p in SRC.rglob("*") if p.is_file() and p != SRC / "src/alpha/build_info.h"]
    entries.sort(key=lambda row: row["path"])
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def build_header():
    # Use a content digest for this source distribution. It has no parent commit.
    files = [p for d in ("firmware", "web", "tools") for p in (ROOT / d).rglob("*")
             if p.is_file() and "__pycache__" not in p.parts]
    inputs = sorted((p.relative_to(ROOT).as_posix(), sha(p)) for p in files)
    base = hashlib.sha256(json.dumps(inputs, separators=(",", ":")).encode()).hexdigest()
    tag = base + "+snapshot." + snapshot()[:12]
    return ('#pragma once\n#define NODUS_ALPHA_SHA "' + tag + '"\n').encode("ascii")


def prepare(deps, packages):
    verify_sdk(packages)
    require(not SRC.exists() and not LIB.exists(), "Use a fresh output directory")
    stage_deps(deps)
    overlay()
    folder = SRC / "src/alpha"
    shutil.copyfile(sdk_path(packages) / "include/mbedtls/esp_crt_bundle/include/esp_crt_bundle.h",
                    folder / "sdk_crt_bundle.h")
    write_assets(folder)
    descriptor(packages, folder)
    (folder / "build_info.h").write_bytes(build_header())
    print("Source snapshot:", snapshot())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--packages", type=Path, default=Path.home() / ".platformio/packages")
    arguments = parser.parse_args()
    prepare(arguments.deps.resolve(), arguments.packages.resolve())
