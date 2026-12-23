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

For a [prebuilt binary](https://github.com/sbabicz-labs/skilltrail/releases/tag/v1.0.0), choose an installer below. The first uses [pinned SHA-256 checksums](#verified-release). The other two use an authenticated [GitHub CLI](https://cli.github.com/) with [release verification](https://cli.github.com/manual/gh_release_verify-asset) support.

<details>
<summary><strong>macOS or Linux · curl and a pinned checksum, no account required</strong></summary>

Use a trusted copy of this page. The command compares your download with the hash for your machine before installation.

```sh
(
  set -eu
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) asset=skilltrail-darwin-arm64; sha=190d1272e570d1825d3584e532cdc3f1be5bd7319d9ece082f85538fef1cf516 ;;
    Darwin/x86_64) asset=skilltrail-darwin-amd64; sha=0c9fcb14d55693b5155cb8591e46827f7f395b8c4c2905c27bc674fb937256a6 ;;
    Linux/arm64|Linux/aarch64) asset=skilltrail-linux-arm64; sha=fa6d8919756e6e27fb6834fba0a8b218582d36703fce2f697d38f532d8b48739 ;;
    Linux/x86_64) asset=skilltrail-linux-amd64; sha=630445e0b0cf6ec39792821187ce5ed5fbf1243f147f29e34d34c24e723d4c70 ;;
    *) echo "Unsupported platform" >&2; exit 1 ;;
  esac
  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/$asset"; rmdir "$tmp"' EXIT
  curl --disable --proto '=https' --proto-redir '=https' -fsSL --retry 3 --retry-connrefused \
    "https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/$asset" -o "$tmp/$asset"
  if command -v sha256sum >/dev/null; then
    printf '%s  %s\n' "$sha" "$tmp/$asset" | sha256sum -c -
  else
    printf '%s  %s\n' "$sha" "$tmp/$asset" | shasum -a 256 -c -
  fi
  mkdir -p "$HOME/.local/bin"
  install -m 0755 "$tmp/$asset" "$HOME/.local/bin/skilltrail"
  "$HOME/.local/bin/skilltrail" --version
)
```

If needed, run `export PATH="$HOME/.local/bin:$PATH"` in the current shell.

</details>

<details>
<summary><strong>macOS or Linux · verify with GitHub CLI</strong></summary>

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

From a trusted checkout, build the scanner and compare the two [synthetic examples](testdata). The last command intentionally returns 1. Scanning this entire repository will also find that test case.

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
- `skilltrail update --check` asks GitHub for the latest immutable stable release. Add `--json` to read `version`, `latest`, `update_available` and `url`. A failed lookup exits 2. The request uses no credentials, so a shared network can hit GitHub's rate limit. Retry later or check the [releases page](https://github.com/sbabicz-labs/skilltrail/releases).
- A normal interactive terminal scan can check the same endpoint and print a notice on stderr. It caches the result for 24 hours in the user cache under `skilltrail/latest`. GitHub receives a release request and the usual network metadata. Scan inputs and findings stay local.
- `--offline`, `--json`, CI, redirected output or `SKILLTRAIL_NO_UPDATE_CHECK=1` suppress the automatic check. A failed automatic check never changes a scan result.

To upgrade, review the new version and repeat the verified install with its exact tag. Skilltrail never replaces its own binary.

## Coverage limits

Text checks cover English instructions, common script patterns, selected Unicode controls, HTML entities, UTF-16 with a byte-order mark and one layer of contiguous Base64. Compiled files and unknown binary content are flagged for separate review. For matching image and font types, `media_files` counts files identified by signature and extension only. Visual content, steganography and runtime effects are outside the scan.

Links, special files, unreadable or empty manifests, nested archives, invalid ZIP paths and exhausted limits make a scan incomplete. Limits are 2 MiB per file, 16 MiB per archive, 64 MiB across inputs including compressed and expanded bytes, 20,000 entries, 64 directory levels and 1,000 results. Use an inactive, stable copy. A malicious package can evade text checks and legitimate documentation can quote dangerous behavior.

## Verified release

[v1.0.0](https://github.com/sbabicz-labs/skilltrail/releases/tag/v1.0.0) comes from commit [`59d96b89c9712f1ea2f950d1f80e0f88e05c13a8`](https://github.com/sbabicz-labs/skilltrail/commit/59d96b89c9712f1ea2f950d1f80e0f88e05c13a8). The [CI build](https://github.com/sbabicz-labs/skilltrail/actions/runs/51443761997) and [release build](https://github.com/sbabicz-labs/skilltrail/actions/runs/51444643521) matched a clean local build. All ten downloads passed `gh release verify-asset`. GitHub's signed release attestation covers the commit and the hashes below.

<details>
<summary><strong>Download individual files and check their SHA-256 values</strong></summary>

| File | SHA-256 |
| --- | --- |
| [LICENSE](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/LICENSE) | `64a2f3eed8347462c46e4b9408e2259995717bbd53707a0804fd316e0f9b6228` |
| [SHA256SUMS](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/SHA256SUMS) | `69bfba7c10a2aca9e8dd2ea739e5ebb91dc990135cb559c3eb26037cf0f7395e` |
| [skilltrail-darwin-amd64](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/skilltrail-darwin-amd64) | `0c9fcb14d55693b5155cb8591e46827f7f395b8c4c2905c27bc674fb937256a6` |
| [skilltrail-darwin-arm64](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/skilltrail-darwin-arm64) | `190d1272e570d1825d3584e532cdc3f1be5bd7319d9ece082f85538fef1cf516` |
| [skilltrail-linux-amd64](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/skilltrail-linux-amd64) | `630445e0b0cf6ec39792821187ce5ed5fbf1243f147f29e34d34c24e723d4c70` |
| [skilltrail-linux-arm64](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/skilltrail-linux-arm64) | `fa6d8919756e6e27fb6834fba0a8b218582d36703fce2f697d38f532d8b48739` |
| [skilltrail-v1.0.0.cdx.json](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/skilltrail-v1.0.0.cdx.json) | `b1729bb23a3be896aff72ef2247491691a6630be4945bef0c02334d4f558b5f8` |
| [skilltrail-windows-amd64.exe](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/skilltrail-windows-amd64.exe) | `3ac17e52162201e33b0d815479ed577303dc28c67617edafa0454e5fde094bbf` |
| [skilltrail-windows-arm64.exe](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/skilltrail-windows-arm64.exe) | `8ff7bd0085248e246342e6040f780205e40f292e5eee0bb378805fcef1a551db` |
| [THIRD_PARTY_NOTICES.txt](https://github.com/sbabicz-labs/skilltrail/releases/download/v1.0.0/THIRD_PARTY_NOTICES.txt) | `f47fdc228ba5f8e62a338829f896fca358b8f99e27c0bea19fd59dfdda19de72` |

```sh
gh release verify v1.0.0 -R sbabicz-labs/skilltrail
gh release verify-asset v1.0.0 SHA256SUMS -R sbabicz-labs/skilltrail
```

The second command expects a local copy of `SHA256SUMS`. Substitute any other downloaded asset to verify it directly.

</details>

The [CI](.github/workflows/ci.yml) and [release](.github/workflows/release.yml) jobs use the 1-vCPU, 2-GB Namespace Linux runner. Each [immutable release](RELEASE.md) includes six binaries, a [CycloneDX 1.6 SBOM](docs/sbom/skilltrail-v1.0.0.cdx.json), `SHA256SUMS`, the [MIT license](LICENSE) and [Go notices](THIRD_PARTY_NOTICES.txt).

## Feedback

[Report a concern or suggestion](https://github.com/sbabicz-labs/skilltrail/issues/new/choose) with a harmless example. Use [private reporting](SECURITY.md) for vulnerabilities in the scanner. [Pull requests are disabled](CONTRIBUTING.md).
