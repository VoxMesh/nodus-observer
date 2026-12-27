"""Compile the application and its libraries, link an ELF and check its contents."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import struct
import subprocess

from prepare import (LIB, OUT, PROFILE, SRC, build_header, require, sdk_path,
                     sha, tool, verify_sdk)


def response(file, args):
    words = ['"' + str(a).replace("\\", "/").replace('"', '\\"') + '"' for a in args]
    file.write_text("\n".join(words), encoding="ascii")
    return "@" + str(file)


def scope_mqtt(packages, build):
    # Rename two imports in one archive member. Global RTOS calls must not be wrapped.
    lib = sdk_path(packages) / "lib/libmqtt.a"
    source = build / "mqtt_client.c.obj"
    target = build / "mqtt.scoped.o"
    subprocess.run([tool(packages, "ar"), "x", lib, source.name], cwd=build, check=True)
    require(sha(source) == "c1e0a4cfb7432a0e0b4ceddc38b2efcda0f6523278ba0adcf5d519e97137387d",
            "Wrong MQTT member")

    def imports(obj):
        return subprocess.check_output([tool(packages, "nm"), "-u", obj]).decode().split()

    symbols = imports(source)
    args = [tool(packages, "objcopy")]
    for name in ("xTaskCreatePinnedToCore", "vTaskDelete"):
        require(symbols.count(name) == 1, "Unexpected MQTT imports")
        symbols[symbols.index(name)] = "__wrap_" + name
        args.extend(["--redefine-sym", name + "=__wrap_" + name])
    subprocess.run([*args, source, target], check=True)
    require(sorted(symbols) == sorted(imports(target)), "Wrong MQTT symbol changes")
    require(sha(target) == "7a00e7946a68fc38d93f1783fe51c31c3737ad7e2ea3b8516e4f56cfd77e2804",
            "Wrong MQTT object")
    return target


def flags_for_build(packages):
    ini = (SRC / "variants/heltec_v4/platformio.ini").read_text("utf-8")
    defaults = set(re.findall(r"^\s*-D ADMIN_PASSWORD='([^']+)'", ini, re.M))
    require(len(defaults) == 1, "Check Heltec profile")
    paths = dict(arduino=(packages / "framework-arduinoespressif32").as_posix(),
                 lib=LIB.as_posix(), upstream_default=defaults.pop())
    blocks = {"{defines}": PROFILE["defines"], "{sdk_includes}": PROFILE["sdkIncludes"]}
    result = []
    for group in PROFILE["flags"]:
        result.append([option.format(**paths) for key in group for option in blocks.get(key, [key])])
    return paths, result


def compile_all(packages, build, jobs):
    paths, groups = flags_for_build(packages)
    inputs = []
    archives = []
    for lib, units in {"application": PROFILE["application"], **PROFILE["archives"]}.items():
        folder = build / Path(lib).stem
        folder.mkdir()
        objects = []
        for unit in units:
            source = SRC / unit["file"].format(**paths)
            obj = folder / (source.name + ".o")
            require(obj not in objects, "Duplicate object in " + lib)
            objects.append(obj)
            inputs.append((source, obj, unit["flags"], lib == "application"))
        if lib == "application":
            application = objects
        else:
            archives.append((build / lib, objects))

    def compile_unit(entry):
        source, obj, group, app = entry
        cpp = source.suffix == ".cpp"
        driver = tool(packages, "g++" if cpp else "gcc")
        options = list(groups[group])
        if app and cpp:
            options.append('-DFIRMWARE_VERSION="unspecified"')
        for path, replacement in ((SRC, "src"), (LIB, "lib"), (packages, "sdk")):
            options.append(f"-ffile-prefix-map={path}={replacement}")
        spec = response(obj.with_suffix(".rsp"), [*options, "-o", obj, source])
        subprocess.run([driver, spec], cwd=SRC, check=True)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for i, _ in enumerate(pool.map(compile_unit, inputs), 1):
            if i % 50 == 0:
                print(i, "of", len(inputs), "compiled", flush=True)
    for archive, members in archives:
        names = response(archive.with_suffix(".rsp"), members)
        subprocess.run([tool(packages, "ar"), "rcs", archive, names], check=True)
    print(len(inputs), "units and", len(archives), "archives built")
    return application, [p for p, _ in archives]


def segments(image):
    # Debug sections may contain another copy of a constant. Check what the loader sees.
    require(image[:6] == b"\x7fELF\x01\x01", "Expected ELF32 little endian")
    start = struct.unpack_from("<I", image, 28)[0]
    entry_size, count = struct.unpack_from("<HH", image, 42)
    require(entry_size == 32 and start + count * entry_size <= len(image), "Invalid ELF table")
    for i in range(count):
        kind, offset, _, _, size = struct.unpack_from("<IIIII", image, start + i * entry_size)
        if kind == 1:
            require(offset + size <= len(image), "Truncated load segment")
            yield image[offset:offset+size]


def link(packages, build, application, archives, mqtt):
    sdk = sdk_path(packages)
    elf = OUT / "observer.elf"
    link_map = OUT / "observer.map"
    args = [*PROFILE["link"], "-Wl,-Map=" + str(link_map),
            *["-L" + str(sdk / sub) for sub in ("ld", "qio_qspi", "lib")],
            "-o", elf, SRC / "src/alpha/nodus-app-desc.o", *application, mqtt,
            "-Wl,--start-group", *archives, *[sdk / p for p in PROFILE["sdkLink"]], "-Wl,--end-group"]
    subprocess.run([tool(packages, "g++"), response(build / "link.rsp", args)], cwd=SRC, check=True)
    report = link_map.read_text("utf-8", errors="replace")
    require("libmqtt.a(mqtt_client.c.obj)" not in report and "mqtt.scoped.o" in report,
            "Incorrect MQTT selection")
    require(all("__wrap_" + s in report for s in ("xTaskCreatePinnedToCore", "vTaskDelete")),
            "Missing MQTT hooks")
    image = elf.read_bytes()
    source_id = build_header().split(b'"')[1]
    parts = list(segments(image))
    ui = (OUT / "packed/index.html.gz").read_bytes()
    require(sum(s.count(source_id) for s in parts) == 1, "Wrong source ID")
    require(sum(s.count(ui) for s in parts) == 1, "Wrong embedded WebUI")
    print("Source ID:", source_id.decode())
    print("ELF SHA-256:", sha(elf))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path, default=Path.home() / ".platformio/packages")
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    packages = args.packages.resolve()
    verify_sdk(packages)
    require((SRC / "src/alpha/build_info.h").read_bytes() == build_header(), "Inputs changed after preparation")
    build = OUT / "obj"
    build.mkdir()
    mqtt = scope_mqtt(packages, build)
    objects, libraries = compile_all(packages, build, args.jobs)
    link(packages, build, objects, libraries, mqtt)


if __name__ == "__main__":
    main()
