"""Compile the production storage and login logic against a fault-injecting VFS."""
import argparse
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source", type=Path, required=True, help="Patched MeshCore staging directory")
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--compiler", type=Path, required=True)
args = parser.parse_args()
out = args.output.resolve()
out.mkdir(parents=True, exist_ok=True)
helpers = args.source / "src/helpers"
alpha = root / "firmware/alpha"


def part(name, start, end=None):
    text = (helpers / name).read_text(encoding="utf-8")
    return text[text.index(start):text.index(end) if end else None]


for name in ("Arduino.h", "SensorManager.h", "Utils.h"):
    (out / name).write_bytes(b"")
for name in ("ConfigSerializer.h", "CommonRadioPrefs.h", "CommonGpsPrefs.h",
             "DynamicConfigSerializer.h", "KeyValueStore.h"):
    (out / name).write_bytes((helpers / name).read_bytes())
(out / "native.inc").write_text("\n".join((
    '#include "CommonRadioPrefs.h"',
    '#include "CommonGpsPrefs.h"',
    '#include "DynamicConfigSerializer.h"',
    part("CommonCLI.h", "#define ADVERT_LOC_NONE", "class CommonCLICallbacks"),
    part("ClientACL.h", "#define PERM_ACL_ROLE_MASK"),
    part("ClientACL.cpp", "ClientInfo* ClientACL::getClient"),
    part("ConfigSerializer.cpp", '#include "ConfigSerializer.h"'),
    part("DynamicConfigSerializer.cpp", '#include "DynamicConfigSerializer.h"'),
    part("CommonRadioPrefs.cpp", "#if NODUS_ALPHA\n#include <errno.h>", "bool CommonRadioPrefs::handleCommand"),
)), encoding="utf-8")
# Only the platform includes are replaced. Include the same translation unit body.
production = (alpha / "first_access.cpp").read_text(encoding="utf-8")
(out / "first_access.cpp").write_text('#include "first_access.h"\n' +
                                     production[production.index("namespace nodus {"):], encoding="utf-8")
support=Path(__file__).parent/"support"
firmware=root/"firmware"
cli=(helpers/"CommonCLI.cpp").read_text(encoding="utf-8")
def section(start,end):
    return cli[cli.index(start):cli.index(end,cli.index(start)+len(start))]
# Compile the actual name arms and validator of the pinned CommonCLI.
validator=section('static bool isValidName(', '#if NODUS_ALPHA')
assign=section('if (memcmp(config, "name ", 5) == 0)', ' else if (memcmp(config, "repeat ", 7)')
read=section('if (memcmp(config, "name", 4) == 0)', ' else if (memcmp(config, "repeat", 6)')
txt=(helpers/"TxtDataHelpers.cpp").read_text(encoding="utf-8")
strcopy=txt[txt.index('void StrHelper::strncpy'):txt.index('void StrHelper::strzcpy')]
definition = next(x for x in cli.splitlines() if x.startswith("#define MIN_LOCAL_ADVERT_INTERVAL"))
save = section("void CommonCLI::savePrefs() {", "uint8_t CommonCLI::buildAdvertData")
save = save.replace("void CommonCLI::savePrefs()", "auto savePrefs = [&]()").replace("_callbacks->savePrefs()", "nodus::access::captureSave()")
# Use the actual Companion prefix, save request and CommonCLI password branch.
mesh = (args.source / "examples/simple_repeater/MyMesh.cpp").read_text(encoding="utf-8")
entry = mesh.index("void MyMesh::handleCommand(")
prefix = mesh[mesh.index("  while (*command == ' ')", entry):mesh.index("  // handle ACL", entry)]
draft = mesh[mesh.index("    NodePrefs draft;", entry):mesh.index("\n  }\n}", mesh.index("    NodePrefs draft;", entry))]
(out / "companion.inc").write_text(prefix + draft, encoding="utf-8")
guard = section("    if (nodus::alpha::blocksLegacyCommand(", "#endif")
password = section('if (memcmp(command, "password ", 9)', ' else if (memcmp(command, "clear stats",')
(out/'name-cli.inc').write_text(definition + '\n' + "struct StrHelper { static void strncpy(char*,const char*,size_t); };\n"+strcopy+validator + '\nstatic void nativeCommand(NodePrefs* _prefs, char* command, char* reply) {\n'
    'char *config=command+4;\n' + save + ';\n' + guard + password + ' else ' +
    'if(!strncmp(command,"set ",4)) {' + assign + '}\nelse {' + read + '}\n}\n',encoding="utf-8")
method=(alpha/'mesh_settings.cpp').read_text(encoding='utf-8')
branch=method[method.index('    if (request.action == MeshAction::UsbName ||'):method.index('    if (request.action == MeshAction::PerformRestart)')]
(out/'bridge.inc').write_text(branch,encoding='utf-8')
runtime=(alpha/'alpha.cpp').read_text(encoding="utf-8")
queue=runtime[runtime.index("WebChangeResult Runtime::mesh("):runtime.index("\n}",runtime.index("void Runtime::serviceMesh("))+2]
usb=runtime[runtime.index("Status Runtime::usbName("):runtime.index("void Runtime::command(")]
(out/'dispatch.inc').write_text(queue+'\n'+usb,encoding='utf-8')
exe = out / "first-access-test.exe"
subprocess.run([args.compiler, "-std=c++11", "-UNDEBUG", "-include","cstring","-include","cstdio", "-O1", "-Wall", "-static", "-I", out, "-I", alpha,
                "-I",support,"-I",firmware,"-I",firmware/"storage","-I",helpers.parent,
                Path(__file__).with_name("first-access.test.cpp"), helpers/"AdvertDataHelpers.cpp",alpha/"settings.cpp",
                firmware/"storage/storage.cpp",firmware/"storage/network_config_codec.cpp",firmware/"storage/record.cpp","-o", exe], check=True)
result = subprocess.run([exe], capture_output=True, text=True, timeout=30)
print(result.stdout, end="")
print(result.stderr, end="")
result.check_returncode()
(out / "native.txt").write_text(result.stdout, encoding="utf-8")
