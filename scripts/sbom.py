"""Describe the six Go binaries in a release using their embedded build metadata."""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

tag, directory = sys.argv[1:]
if not re.fullmatch(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", tag):
    raise SystemExit("Expected a stable vMAJOR.MINOR.PATCH release")

module = "github.com/sbabicz-labs/skilltrail"
go = subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip()
files = []
for system in ("darwin", "linux", "windows"):
    for arch in ("amd64", "arm64"):
        name = f"skilltrail-{system}-{arch}" + (".exe" if system == "windows" else "")
        binary = Path(directory, name)
        info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", binary]))
        settings = {item["Key"]: item.get("Value") for item in info["Settings"]}
        if (info["Path"] != module or info["GoVersion"] != go or info.get("Deps")
                or settings["GOOS"] != system or settings["GOARCH"] != arch
                or settings["CGO_ENABLED"] != "0" or settings["-trimpath"] != "true"):
            raise SystemExit(f"Unexpected build or unlisted dependency in {name}")
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        files.append({"type": "file", "bom-ref": name, "name": name,
                      "hashes": [{"alg": "SHA-256", "content": digest}]})

bom = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {"component": {
        "type": "application", "bom-ref": "skilltrail", "name": "skilltrail", "version": tag,
        "purl": f"pkg:golang/{module}@{tag}", "licenses": [{"license": {"id": "MIT"}}],
    }},
    "components": [
        {"type": "library", "bom-ref": "stdlib", "name": "Go standard library",
         "version": go.removeprefix("go"), "purl": f"pkg:golang/stdlib@{go.removeprefix('go')}",
         "licenses": [{"license": {"id": "BSD-3-Clause"}}]},
        *files,
    ],
    "dependencies": [
        {"ref": "skilltrail", "dependsOn": [file["bom-ref"] for file in files]},
        *({"ref": file["bom-ref"], "dependsOn": ["stdlib"]} for file in files),
        {"ref": "stdlib", "dependsOn": []},
    ],
}
print(json.dumps(bom, indent=2))
