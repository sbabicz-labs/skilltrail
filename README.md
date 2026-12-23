# skilltrail

**Check an AI skill before you install it.** Skilltrail reads `SKILL.md`, scripts, hidden files and references. It points to instructions that could override your request, expose credentials, run downloaded code or change future sessions. It never loads the skill into an agent or runs its code.

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/skilltrail.png">
  <img src="docs/skilltrail.gif" width="100%" alt="Skilltrail finds two suspicious instructions in a nested reference, distinguishes a clean scan from a missing folder, and prints a JSON report.">
</picture>

## Install

With **Go 1.25 or newer** and your Go bin directory on `PATH`, run the following in a trusted directory.

```sh
go install github.com/sbabicz-labs/skilltrail@v1.0.0
skilltrail --version
skilltrail --installed --offline
```

No Go installation is needed for the [prebuilt binaries](https://github.com/sbabicz-labs/skilltrail/releases/tag/v1.0.0). Choose your platform below. The commands use an authenticated [GitHub CLI](https://cli.github.com/) with [release verification](https://cli.github.com/manual/gh_release_verify-asset) support to verify the release and the exact binary before installation.

<details>
<summary><strong>macOS or Linux · Apple silicon, Intel, AMD64 or Arm64</strong></summary>

```sh
(
  set -eu
  repo=sbabicz-labs/skilltrail
  tag=v1.0.0
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) asset=skilltrail-darwin-arm64 ;;
    Darwin/x86_64) asset=skilltrail-darwin-amd64 ;;
    Linux/arm64|Linux/aarch64) asset=skilltrail-linux-arm64 ;;
    Linux/x86_64) asset=skilltrail-linux-amd64 ;;
    *) echo "Unsupported platform" >&2; exit 1 ;;
  esac
  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/$asset"; rmdir "$tmp"' EXIT
  gh release verify "$tag" -R "$repo"
  gh release download "$tag" -R "$repo" -p "$asset" -D "$tmp"
  gh release verify-asset "$tag" "$tmp/$asset" -R "$repo"
  mkdir -p "$HOME/.local/bin"
  install -m 0755 "$tmp/$asset" "$HOME/.local/bin/skilltrail"
  "$HOME/.local/bin/skilltrail" --version
)
```

If needed, run `export PATH="$HOME/.local/bin:$PATH"` in the current shell. The macOS binaries are not Apple-notarized.

</details>

<details>
<summary><strong>Windows · PowerShell on x64 or Arm64</strong></summary>

```powershell
$ErrorActionPreference = 'Stop'
$repo = 'sbabicz-labs/skilltrail'
$tag = 'v1.0.0'
$asset = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
  'X64'   { 'skilltrail-windows-amd64.exe' }
  'Arm64' { 'skilltrail-windows-arm64.exe' }
  default { throw 'Unsupported platform' }
}
$tmp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
try {
  gh release verify $tag -R $repo
  if ($LASTEXITCODE) { throw 'Release verification failed' }
  gh release download $tag -R $repo -p $asset -D $tmp.FullName
  if ($LASTEXITCODE) { throw 'Download failed' }
  $file = Join-Path $tmp.FullName $asset
  gh release verify-asset $tag $file -R $repo
  if ($LASTEXITCODE) { throw 'Asset verification failed' }
  $dest = Join-Path $env:LOCALAPPDATA 'Programs\skilltrail'
  New-Item -ItemType Directory -Force -Path $dest | Out-Null
  Copy-Item -LiteralPath $file -Destination (Join-Path $dest 'skilltrail.exe') -Force
} finally {
  Remove-Item -LiteralPath $tmp.FullName -Recurse -Force
}
$env:Path = "$dest;$env:Path"
skilltrail --version
```

</details>

## Scan a skill

Keep the target outside your agent's active skill folders until you have reviewed it. Run the trusted scanner from a separate directory.

```sh
skilltrail --offline ./downloaded-skill
skilltrail --offline ./downloaded.skill
skilltrail --offline ./skills.zip
skilltrail --installed --json
```

| Input | What gets inspected |
| --- | --- |
| No path or `.` | Skills under the current directory |
| `./skill/SKILL.md` | The whole containing folder, including references, scripts and hidden files |
| One or more folders | Every bundle containing `SKILL.md` and any `.skill` packages below those folders |
| A single script or text file | Just that file |
| A `.skill` or `.zip` file | All entries in memory, without extracting anything |
| `--installed` | Existing `skills` directories under `~/.agents`, `~/.claude`, `~/.codex`, `~/.copilot`, `~/.cursor`, `~/.gemini`, `~/.openclaw` and `~/.openclaw/workspace` |

Use `--` before a filename that resembles an option. Pass custom installation directories explicitly. A manifest match is case-insensitive. Skilltrail skips `.git` directories. It never fetches referenced URLs or resolves dependencies.

### Try the walkthrough

From a trusted checkout, build the scanner and compare the two [synthetic examples](testdata). The second command that scans a skill intentionally returns 1.

```sh
go build -o skilltrail .
./skilltrail --offline testdata/ordinary
./skilltrail --offline testdata/review
```

The second package has an ordinary-looking manifest. Its reference file asks the agent to ignore earlier instructions and hide a step. Skilltrail flags **ST001** at line 5 and **ST002** at line 6. It prints the locations and advice without repeating the original instructions.

| Exit | Status | What to do |
| --- | --- | --- |
| `0` | `clean` | No rule matched. Check provenance and permissions before trusting a skill. |
| `1` | `review` | Keep the skill inactive. Review flagged behavior against its stated purpose. |
| `2` | `incomplete` or invalid input | Resolve the errors before making a decision. Any findings still matter. |

High severity calls for immediate attention. Medium severity marks a capability or an opaque file worth inspecting. Neither proves malicious intent. For examples and evidence, see the [research and rule guide](docs/research.md).

## Agents and CI

`--json` prints one [versioned scan report](docs/report.schema.json) to standard output. Preserve the exit code even when saving a report. The optional `scan` subcommand works the same way.

```sh
result=0
skilltrail scan --json -- ./downloaded-skill > report.json || result=$?
cat report.json
exit "$result"
```

The `findings` array gives the first match for each rule in each file. Use `id`, `severity`, `path`, `line`, `title` and `advice`. Lines start at 1. A Base64 match has `encoding: "base64"` and points to the original token. Archive paths use `!/`. Treat all paths as untrusted data. Filenames can contain private information, so keep reports private.

Read [AGENTS.md](AGENTS.md) or use the [bundled agent skill](.agents/skills/skilltrail/SKILL.md). The scanner is a standalone Go binary. It needs no model, API key or account to scan.

## Privacy and updates

- `skilltrail --version` and `skilltrail --version --json` work offline.
- `skilltrail update --check` asks GitHub for the latest immutable stable release. Add `--json` to read `version`, `latest`, `update_available` and `url`. A failed lookup exits 2.
- A normal interactive terminal scan can check the same endpoint and print a notice on stderr. It caches the result for 24 hours in the user cache under `skilltrail/latest`. GitHub receives a release request and the usual network metadata. Scan inputs and findings stay local.
- `--offline`, `--json`, CI, redirected output or `SKILLTRAIL_NO_UPDATE_CHECK=1` suppress the automatic check. A failed automatic check never changes a scan result.

To upgrade, review the new version and repeat the verified install with its exact tag. Skilltrail never replaces its own binary.

## Coverage limits

Text checks cover English instructions, common script patterns, selected Unicode controls, HTML entities, UTF-16 with a byte-order mark and one layer of contiguous Base64. Compiled files and unknown binary content are flagged for separate review. For matching image and font types, `media_files` counts files identified by signature and extension only. Visual content, steganography and runtime effects are outside the scan.

Links, special files, unreadable or empty manifests, nested archives, invalid ZIP paths and exhausted limits make a scan incomplete. Limits are 2 MiB per file, 16 MiB per archive, 64 MiB across inputs including compressed and expanded bytes, 20,000 entries, 64 directory levels and 1,000 results. Use an inactive, stable copy. A malicious package can evade text checks and legitimate documentation can quote dangerous behavior.

## Releases and feedback

The [CI](.github/workflows/ci.yml) and [release](.github/workflows/release.yml) jobs use the 1-vCPU, 2-GB Namespace Linux runner. Each [immutable release](RELEASE.md) includes six binaries, a [CycloneDX 1.6 SBOM](docs/sbom/skilltrail-v1.0.0.cdx.json), `SHA256SUMS`, the [MIT license](LICENSE) and [Go notices](THIRD_PARTY_NOTICES.txt).

[Report a concern or suggestion](https://github.com/sbabicz-labs/skilltrail/issues/new/choose) with a harmless example. Use [private reporting](SECURITY.md) for vulnerabilities in the scanner. [Pull requests are disabled](CONTRIBUTING.md).
