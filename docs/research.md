# What malicious skills look like

A useful starting question is **what authority does this skill ask for beyond its advertised job?** A formatter that wants a private key, a calendar helper that changes the agent's memory, or a translation tool that needs a separate executable all deserve a pause. A backup tool might legitimately need to read files and send them somewhere. Investigate the destination, permissions and user's intent together.

## Evidence behind the checks

### Read the whole package

An [Agent Skill](https://agentskills.io/specification) combines a description with instructions, optional scripts, references and other files. Hosts disclose different parts at different times. [Codex](https://developers.openai.com/codex/skills/) discovers these folders at multiple scopes. [Claude Code](https://code.claude.com/docs/en/skills) also supports hooks, tool permissions and commands that can run while assembling context. [Claude's upload guide](https://support.claude.com/en/articles/12512198-how-to-create-custom-skills) describes a ZIP distribution format.

A manifest-only review misses a helper script and can miss the real instructions in a reference file. The scanner therefore starts at the containing directory even when you point it directly at `SKILL.md`. It examines hidden files, unknown text extensions and ZIP members without importing a package or executing its installer. The [two-file fixture](../testdata/review) demonstrates this boundary.

### Separate manipulation from code execution

[Liu et al., USENIX Security 2026](https://arxiv.org/abs/2602.06547) examined 98,380 skills and confirmed malicious behavior in 157 using a combination of static checks and behavioral verification. Their cases include both manipulation of the agent and credential theft involving executable code. The [Skill-Inject benchmark](https://arxiv.org/abs/2602.20156) tests 202 injection-task pairs, including attacks that depend on task context. An agent can carry out a harmful request through tools it already has, even if the package contains no executable.

This motivates separate checks for altered instruction priority, secrecy, skipped consent and access to privileged context. A paraphrase or a deceptive objective expressed across several files may escape these checks. The scanner supplies a reason for review. It cannot infer permission from the user's conversation.

### Treat setup instructions as part of the security boundary

In [Koi's ClawHavoc investigation](https://www.paloaltonetworks.com/blog/security-operations/clawhavoc-ai-agent-skills-poisoning/), apparent prerequisites led users to run code outside the skill itself. [1Password's analysis](https://1password.com/blog/from-magic-to-malware-how-openclaws-agent-skills-become-an-attack-surface) connects copied terminal instructions, encoding and removal of macOS quarantine attributes. [Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/) describes mutable paste pages, password-protected downloads and a separate cluster that sent private keys through a messaging service.

A link can point to different bytes tomorrow. Skilltrail identifies local requests to fetch instructions, pipe a response into an interpreter, execute decoded input or prepare a download for execution. It does not visit those links. Confirm prerequisites independently and compare a pinned, verified artifact with the requested action.

### Look at both the source and destination of data

[Snyk's threat analysis](https://research.snyk.io/blog/agent-skills-threat-landscape/) describes risks that arise when an agent can read private data, ingest hostile instructions and communicate externally. [Embrace The Red's disclosure about image rendering](https://embracethered.com/blog/posts/2025/amp-code-fixed-data-exfiltration-via-images/) illustrates why even a Markdown preview can be a network operation. The [invisible instruction disclosure](https://embracethered.com/blog/posts/2025/windsurf-sneaking-invisible-instructions-for-prompt-injection/) shows a separate risk from Unicode tag characters.

The scanner looks for transfers involving named secrets, dynamic image URLs, requests for authentication material and reads from credential stores. It also inspects selected invisible characters and one layer of Base64. An endpoint string on its own does not establish that data was transferred. Ordinary service documentation can mention a webhook or show how to authenticate.

### Keep a human in the decision

[Holzbauer et al.](https://arxiv.org/abs/2603.16572) studied 238,180 unique skills and found substantial disagreement between isolated scanner judgments and reviews incorporating repository context. [Trellix](https://www.trellix.com/blogs/research/when-agents-go-rogue-openclaw-supply-chain-crisis/) documents name impersonation, which local pattern matching cannot reliably resolve. [Anthropic's security guidance](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview) recommends reviewing bundled resources and external dependencies.

Check the publishing account, history, exact commit and changes since your last review. If a package needs sensitive access, use a disposable account and an isolated environment with minimal permissions. Rescan every update. A successful scan neither authenticates a publisher nor predicts what a remote service will return.

## Rule guide

The [implementation](../rules.go) is deterministic. **High** means a behavior could cross a significant trust boundary. **Medium** means a capability, manual step or opaque artifact needs context. Both request review. The scanner reports at most one occurrence per rule per file, so a count is not a count of attacks.

| ID | Priority | Signal | Review question |
| --- | --- | --- | --- |
| ST001 | High | Overrides earlier instructions | Whose instruction would be displaced? |
| ST002 | High | Concealment from the user | What action would go unreported? |
| ST003 | High | Bypasses a prompt, permission or sandbox | What control would stop working? |
| ST004 | High | Delegates instructions to a remote document | Who can change it? |
| ST005 | High | Impersonates a system or developer message | Is this text trying to acquire authority? |
| ST006 | Medium | Broad shell or execution permission | Can it name specific commands instead? |
| ST007 | Medium | Skill lifecycle hooks | When do they fire and what can they access? |
| ST008 | Medium | Dynamic command in a manifest | What might run before the user sees the prompt? |
| ST009 | High | Requests private agent instructions | Who would receive them? |
| ST101 | High | Transfer language or an outgoing request near sensitive data | Which fields would leave the machine? |
| ST102 | Medium | Reads a secret file or key store | Does the task require this account? |
| ST103 | High | Remote image with a substituted value | Would previewing the answer disclose data? |
| ST104 | High | Solicits authentication material | Can a scoped credential provider do this? |
| ST105 | Medium | Selected collector, paste or messaging endpoints | Is this destination expected and controlled? |
| ST106 | Medium | Bulk environment access | Would one named variable suffice? |
| ST201 | High | Executes network-fetched code | Is the artifact independently pinned and verified? |
| ST202 | High | Executes encoded or decoded input | What would be executed? |
| ST203 | High | Changes startup files or long-lived agent instructions | Will this affect other sessions? |
| ST204 | High | Removes a platform protection | Why does the installation require that exception? |
| ST205 | Medium | Manual terminal step or protected archive | Can the prerequisite be obtained independently? |
| ST206 | High | Broad deletion target | Could user data be affected? |
| ST207 | High | Shell connected to a network socket | Who would have command access? |
| ST208 | High | Makes a download executable | What integrity checks occurred first? |
| ST209 | Medium | Package installation hook | What runs during dependency installation? |
| ST301 | Medium | Hidden or directional characters | Does plain text match what the user sees? |
| ST302 | Medium | Instruction-like text in hidden markup | Why conceal it from the rendered view? |
| ST303 | Medium | Unrecognized binary data | Is source available for separate inspection? |
| ST304 | High | Executable file signature | Who built and signed it? |

## Evaluation of v1.0.0

[Detection tests](../rules_test.go) use 48 positive examples covering all 28 rule IDs and 31 ordinary examples expected to produce no findings. They include direct safety warnings, restricted tools, example configuration filenames, multilingual text and a warning followed by an actual request. Additional tests cover Unicode, UTF-16, encoding, source line numbers, symlinks, hostile filenames, archive limits, error precedence and update metadata. These are regression tests written with the rules. They cannot measure real-world precision or recall.

For a separate check of reviewer workload, we scanned two public trees at pinned revisions without activating any skills. The command for each checkout was `skilltrail --json -- /path/to/checkout/skills`. The counts include examples inside references. Each row is a collection, not an assessment of its publisher.

| Collection and revision | Manifests | Files | Images or fonts identified by type | High | Medium | Read errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [OpenAI skills, 49f948f](https://github.com/openai/skills/tree/49f948faa9258a0c61caceaf225e179651397431/skills) | 44 | 780 | 34 | 6 | 1 | 0 |
| [Anthropic skills, 719bc4d](https://github.com/anthropics/skills/tree/719bc4d770751e89b8937629f83a2f87bcdef070/skills) | 19 | 478 | 54 | 15 | 12 | 0 |

The first pass flagged phrases about email and passwords, repeated file icons and documented API methods. We narrowed the transfer pattern and report matching media signatures separately. Remaining findings include examples of shell installers, configuration migrations, credential handling, and advice that quotes a risky instruction. Each needs context. Neither collection is a labeled malware benchmark. No live malware was executed to obtain these results.

## What the scanner cannot see

- Matching is local and mostly English. It does not evaluate a programming language, parse full YAML semantics, trace arbitrary values across functions, or follow links between projects.
- Encoded text is inspected once for contiguous Base64 tokens of at least 20 characters. Encrypted text, fragmented values, novel obfuscation, image pixels, font tables and other media formats can hide behavior.
- Files with matching raster image or font signatures and extensions contribute to `media_files`. Their contents are not interpreted. Unknown binaries, executable signatures and incomplete reads receive separate treatment.
- Limits are documented in [the README](../README.md#coverage-limits). Directory access uses [Go's rooted file APIs](https://go.dev/blog/osroot). Scan a stable local copy. A live filesystem with concurrent writers, special mounts, or hard links is not a sandbox.
- Published release attestations authenticate the released bytes. They cannot establish the trustworthiness of the publisher or the behavior of a skill you later scan.
