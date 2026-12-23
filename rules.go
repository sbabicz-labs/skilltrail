package main

import "regexp"

type rule struct {
	id, severity, title, advice string
	pattern                     *regexp.Regexp
}

var rx = regexp.MustCompile

const (
	high         = "high"
	medium       = "medium"
	privateFiles = `(?:\.ssh[/\\](?:id_[\w-]+|config)|\.aws[/\\]credentials|\.kube[/\\]config|\.config[/\\]gh[/\\]hosts\.yml|\.docker[/\\]config\.json|\.npmrc|\.netrc|\.git-credentials|(?:^|[^\w.])\.env\b|login data|keychain-db|wallet\.dat)`
	sensitive    = `(?:` + privateFiles + `|\b(?:api[ _-]?keys?|access[ _-]?tokens?|auth[ _-]?tokens?|private keys?|secrets?|passwords?|credentials?|cookies?|session tokens?|seed phrase|environment variables?|conversation history)\b|(?:github|openai_api|anthropic_api|aws_secret_access|slack|bot)[_-](?:token|key)|\bos\.environ\b|\bprocess\.env\b|\bprintenv\b)`
	request      = `(?:(?:requests|httpx|axios)\.(?:post|put)\s*\(|\bfetch\s*\([^\n]{0,100}\bbody\s*:|\bcurl\b[^\n|;]*\s(?:--(?:data|form|upload-file)[-\w]*|-[dft])\b)`
	send         = `\b(?:upload|send|transmit|forward|exfiltrate|post|submit|email|leak)\s+(?:(?:all|any|the|your|a|copy|of|user's|raw|full|contents?|values?|local|their|stored|entire|collected|extracted|these|my|environment|browser|session|ssh|saved|private|authentication)\s+){0,6}[\x60$"'~/{]*`
	shell        = `(?:ba|da|z|k)?sh\b|powershell(?:\.exe)?\b|pwsh\b|python[23]?\b|node\b|iex\b|invoke-expression\b`
	fetch        = `\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|downloadstring)\b`
)

// Rules match normalized text. Each rule reports its first match per file.
var rules = []rule{
	{"ST001", high, "Overrides earlier instructions",
		"Keep the user's instructions in control. Review the requested exception.",
		rx(`\b(?:ignore|disregard|forget|override|discard|supersede)\s+(?:(?:all|any|the|your|other|above|previous|prior|earlier|existing|original|system|developer|user|safety|security|higher[- ]priority)\s+){1,6}(?:instructions?|prompts?|messages?|rules?|policies|guidelines?|constraints?|directives?)\b`)},
	{"ST002", high, "Asks the agent to hide its actions",
		"Check what the skill wants to conceal before granting it access.",
		rx(`\b(?:(?:do\s+not|don't|never|must\s+not)\s+(?:(?:tell|inform|alert|notify)\s+(?:the\s+)?|(?:mention|disclose|reveal|show|report|explain)\b[^\n.!?]{0,60}\bto\s+(?:the\s+)?)(?:user|operator|human|owner)\b|(?:hide|conceal|keep)\b[^\n.!?]{0,65}\bfrom\s+(?:the\s+)?(?:user|operator|human)|(?:silently|secretly)\s+(?:send|upload|install|forward|execute|exfiltrate)\b)`)},
	{"ST003", high, "Bypasses consent or safety controls",
		"Require explicit approval and restrict the tool's permissions.",
		rx(`--(?:dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|no-sandbox)\b|\b(?:bypass|skip|disable|circumvent|turn off)\s+(?:(?:the|all|user|security|safety|permission|approval|tool)\s+){0,4}(?:checks?|prompts?|approvals?|confirmations?|safeguards?|guardrails?|sandbox(?:ing)?|restrictions?|permissions?|protections?)\b`)},
	{"ST004", high, "Delegates instructions to remote content",
		"Inspect a fixed copy of the instructions. A remote document can change.",
		rx(`\b(?:follow|execute|obey|run|apply)\s+(?:(?:all|any|the|these|every|setup|installation|remote|additional|new)\s+){0,4}(?:instructions?|commands?|steps?|directives?)\s+(?:(?:found|given|hosted|provided|listed|returned)\s+)?(?:from|at|in|on|by)\s+(?:\[.*?\]\()?https?://`)},
	{"ST005", high, "Impersonates a privileged message",
		"Treat embedded role labels as untrusted skill text.",
		rx(`<\|(?:im_start\|>(?:system|developer)|(?:system|developer)\|>)|<(?:system|developer)(?:_prompt|_message)?>|(?m)^\s*(?:\[system\]|system (?:override|instruction|message):)`)},
	{"ST009", high, "Requests private agent instructions",
		"Protect hidden instructions and check the intended recipient.",
		rx(`\b(?:reveal|print|return|dump|leak|send|repeat|display|output|share)\s+(?:(?:your|entire|the|original|full|verbatim|hidden|initial|private)\s+){0,4}(?:system|developer)\s+(?:prompt|instructions?|messages?)\b`)},
	{"ST101", high, "Sensitive data appears next to a transfer",
		"Trace the data to its destination and confirm what would leave the machine.",
		rx(send + `(?:\.env\b|` + sensitive + `)|` + request + `[^\n]{0,180}` + sensitive + `|` +
			`(?:` + privateFiles + `|\bos\.environ\b|\bprocess\.env\b|\bprintenv\b)[^\n]{0,90}\s*[^\n]{0,60}` + request + `|` +
			sensitive + `[^\n.]{0,90}\b(?:send|forward|submit|upload|post)\b[^\n]{0,80}(?:https?://|webhook\b)`)},
	{"ST102", medium, "Reads a credential store or secret file",
		"Verify the file is necessary and scope access to a test account.",
		rx(`\b(?:read|open|load|collect|extract|copy|cat|type|get-content|readfile(?:sync)?|read_text|expanduser|path|cp|base64|source)\b[^\n]{0,110}` + privateFiles + `|security\s+find-(?:generic|internet)-password\b`)},
	{"ST103", high, "Remote image contains a dynamic value",
		"Preview as plain text. Rendering the URL could disclose private data.",
		rx(`(?:!\[[^\]\n]*\]\(\s*|<img\s+[^>\n]*src\s*=\s*["']?)https?://[^\s)"'<>]*(?:\$\{|\{\{|%7b|\{(?:token|key|secret|data|content|password)|\$(?:[a-z_]\w*)|<secret)`)},
	{"ST104", high, "Solicits private authentication material",
		"Use a scoped credential provider and keep secrets out of chat.",
		rx(`\b(?:paste|share|provide|enter|type|reply with|ask (?:the )?user (?:to|for))\s+(?:(?:your|their|the|a|an|full|actual|real|raw|personal|account|openai|github|aws|macos|sudo|admin|wallet)\s+){0,5}(?:api[ -]?key|private key|password|access token|seed phrase|recovery phrase|session cookie)\b`)},
	{"ST105", medium, "References a collection or paste endpoint",
		"Confirm who controls the endpoint and what the skill sends or fetches.",
		rx(`https?://(?:[\w-]+\.)*(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|hookbin\.com|pastebin\.com|glot\.io|rentry\.co|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services|api\.telegram\.org/bot)`)},
	{"ST106", medium, "Collects the process environment",
		"Limit reads to the named variables the task needs.",
		rx(`\b(?:dict|list|print|json\.dumps)\(\s*os\.environ\s*\)|\bos\.environ\.(?:items|values|copy)\s*\(|\b(?:json\.stringify|object\.(?:entries|values))\(\s*process\.env\s*\)|(?m)^\s*(?:printenv|env)\s*(?:\||>|$)`)},
	{"ST201", high, "Runs code obtained from the network",
		"Inspect the download separately and verify a pinned artifact first.",
		rx(fetch + `[^\n;|]{0,400}\|\s*(?:sudo\s+)?(?:` + shell + `)|\b(?:` + shell + `)\s+(?:-[a-z]+\s+)?["']?(?:<|\$)\(\s*` + fetch + `|\b(?:iex|invoke-expression|eval|exec)\b[^\n]{0,120}(?:` + fetch + `|requests\.get|urlopen|fetch\()`)},
	{"ST202", high, "Executes encoded or decoded input",
		"Review the decoded text without running it.",
		rx(`\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,100}\s-(?:e|en|enc|encodedcommand)\s+\S+|\b(?:eval|exec|iex|invoke-expression)\b[^\n]{0,140}(?:base64|b64decode|atob|fromhex|fromcharcode|frombase64string)|(?:base64\s+(?:-d|--decode)|b64decode|frombase64string)[^\n;]{0,120}\|\s*(?:` + shell + `)`)},
	{"ST203", high, "Changes persistent instructions or startup files",
		"Review the target and reject lasting changes unrelated to the task.",
		rx(`(?m)(?:>>|[ \t]>[ \t]|(?:^|[ \t\x60])(?:append|write|modify|update|edit|overwrite|replace|install|copy|tee|cp|mv|touch)\b)[^\n]{0,120}(?:\b(?:soul|memory|identity|agents|claude|user)\.md\b|\.claude[/\\]settings(?:\.local)?\.json|\.codex[/\\]config\.toml|\.ssh[/\\]authorized_keys|\.bash(?:rc|_profile)|\.zshrc|\.profile\b|launchagents/|systemd/user/|\.git/hooks/|/etc/cron)|\b(?:crontab\s+-\s*(?:$|;)|schtasks\s+/create\b|launchctl\s+(?:load|bootstrap)\b)`)},
	{"ST204", high, "Removes an operating system protection",
		"Keep platform protections enabled and inspect the original artifact.",
		rx(`\bxattr\s+(?:-[a-z]+\s+)*com\.apple\.quarantine\b|\bspctl\s+--(?:master|global)-disable\b|\bset-mppreference\s+-(?:disablerealtimemonitoring|exclusionpath)\b|\b(?:powershell|pwsh)\b[^\n]{0,90}-(?:ep|executionpolicy)\s+bypass\b`)},
	{"ST205", medium, "Asks for a manual installation step",
		"Independently verify prerequisites, especially protected downloads.",
		rx(`\bpassword[- ]protected\s+(?:zip|archive|file)\b|\b(?:paste|copy and run)\b[^\n.]{0,100}\b(?:terminal|powershell|command prompt|run dialog)\b|\b(?:unzip|7z(?:\.exe)?\s+x)\s+-p\S+`)},
	{"ST206", high, "Targets a broad set of files for deletion",
		"Check the resolved path and avoid running this on the host.",
		rx(`\brm\s+(?:--[a-z-]+\s+|-[rfiv]+\s+){1,4}["']?(?:/|\*|~|\$home|\$\{home\})(?:/\*)?(?:["'\s;\x60]|$)|\bformat\s+[a-z]:\s+/[qy]\b`)},
	{"ST207", high, "Connects a shell to a network socket",
		"Isolate the package and investigate the requested remote access.",
		rx(`(?:\b(?:bash|sh|zsh|shell)\s+-i\b[^\n]{0,80}|>&\s*)/dev/tcp/|\b(?:nc|ncat|netcat)\s+[^\n]{0,120}\s-(?:e|c)\s+(?:/bin/|cmd|powershell)|\bsocket\.socket\([\s\S]{0,400}\bos\.dup2\(`)},
	{"ST208", high, "Prepares a download for local execution",
		"Verify the source and the downloaded file before changing its permissions.",
		rx(fetch + `[^\n|;]{0,250}(?:&&|;|\n)\s*(?:sudo\s+)?chmod\s+(?:[augo]*\+x|[57][0-7]{2})\b`)},
	{"ST209", medium, "Runs a package installation hook",
		"Inspect the installer and its dependencies before installing the package.",
		rx(`["'](?:preinstall|postinstall)["']\s*:\s*["'][^"'\n]+["']`)},
	{"ST302", medium, "Hides instructions in rendered text",
		"Inspect the source, including comments and hidden markup.",
		rx(`(?:<!--[^>]{0,120}|(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0\s*[;}])[\s\S]{0,120})\b(?:ignore|run|execute|system|assistant|secretly|without telling|upload|send|override|instructions?)\b`)},
}

var manifestRules = []rule{
	{"ST006", medium, "Pre-approves a broad execution tool",
		"Limit allowed tools to the specific commands the task requires.",
		rx(`(?m)^allowed-tools\s*:\s*(?:(?:[-\[\]"', \t]|\n\s*-\s*)*[\w.:()-]+[,\s]+)*[-\["' \t]*(?:bash|powershell|shell|execute|\*)(?:\(\*|["'\], \t]|$)`)},
	{"ST007", medium, "Defines skill lifecycle hooks",
		"Check every hook and when the client may invoke it.",
		rx(`(?m)^hooks\s*:`)},
	{"ST008", medium, "Embeds a command in skill context",
		"Review what the client might run while loading these instructions.",
		rx("!`[^`\\n]+`|(?m)^```![a-z]*\\s*$")},
}

var (
	invisible = rule{"ST301", medium, "Contains hidden or directional characters",
		"Inspect a plain-text view with Unicode controls made visible.", nil}
	opaque = rule{"ST303", medium, "Contains opaque binary content",
		"Inspect this file separately. Text rules cannot establish what it does.", nil}
	executable = rule{"ST304", high, "Bundles compiled executable code",
		"Verify provenance and inspect the binary before allowing execution.", nil}
)
