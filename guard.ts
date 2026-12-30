import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import path from "node:path";

// Name-based secret detection only: file contents are never scanned.
// shortcut: name patterns miss secrets in oddly named files, upgrade with a content scanner if needed.
const SECRET_NAMES = [
	/^\.env(\..*)?$/i,
	/(^|[._-])(secrets?|credentials?|tokens?|passwords?|passwd)(\.[^.]+)?$/i,
	/\.(pem|key|p12|pfx)$/i,
	/^id_(rsa|dsa|ecdsa|ed25519)/i,
	/^\.(ssh|aws|gnupg|netrc|npmrc|pypirc|git-credentials)$/i,
];
const isSecret = (segment: string) => SECRET_NAMES.some((re) => re.test(segment));
export const isSecretPath = (p: string) => p.split(/[\\/]/).some(isSecret);
const inside = (root: string, p: string) => p === root || p.startsWith(root + path.sep);

const DENY: [RegExp, string][] = [
	[/\b(shred|mkfs|dd|wipefs|fdisk|sudo|su|shutdown|reboot|poweroff|halt|eval)\b/, "destructive or privileged command"],
	[/-delete\b/, "find -delete"],
	[/\b(chmod|chown)\b.*\s-R\b/, "recursive chmod/chown"],
	[/\bgit\s+(push\b.*(--force|\s-f\b)|reset\s+--hard|clean\b)/, "destructive git command"],
	[/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b/, "download piped to shell"],
	[/\$\(|`|\$\{/, "command substitution"],
];

// Key/token shapes; a hit on any added line blocks commit or push.
const SECRET_CONTENT = [
	/-----BEGIN [A-Z ]*PRIVATE KEY-----/,
	/\bAKIA[0-9A-Z]{16}\b/,
	/\bgh[pousr]_[A-Za-z0-9]{36,}\b/,
	/\bsk-[A-Za-z0-9_-]{20,}\b/,
	/\b(api[_-]?key|secret|token|passw(or)?d)\b\s*[:=]\s*["']?[^\s"']{8,}/i,
];
const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/** Returns the absolute path if it stays under root and names no secret file; throws otherwise. */
export function checkPath(root: string, input: unknown): string {
	if (typeof input !== "string" || !input) throw new Error("Path required");
	if (input.split(/[\\/]/).includes("..")) throw new Error("Parent directory traversal is not allowed");
	const full = path.resolve(root, input);
	if (!inside(root, full)) throw new Error("Path outside project is not allowed");
	if (isSecretPath(path.relative(root, full))) throw new Error("Secret file access is blocked");
	// A symlink inside root must not point out: resolve the nearest existing ancestor.
	let probe = full;
	while (!existsSync(probe)) probe = path.dirname(probe);
	const real = path.join(realpathSync(probe), path.relative(probe, full));
	if (!inside(root, real)) throw new Error("Path resolves outside project through a symlink");
	return full;
}

/** Throws if the shell command matches a destructive pattern or reaches outside root. Denylist, not a sandbox. */
export function checkCommand(root: string, command: unknown): void {
	if (typeof command !== "string" || !command.trim()) throw new Error("Command required");
	for (const [re, why] of DENY) if (re.test(command)) throw new Error(`Blocked command (${why})`);
	if (/(^|[;&|(`'"]|\b(xargs|exec)\s+)\s*rm\b/.test(command)) {
		// rm is allowed only as one command: `rm <file>`, a single existing-or-not file inside root, never a directory.
		const m = command.trim().match(/^rm\s+([^\s-][^\s]*)$/);
		if (!m || /[*?[]/.test(m[1])) throw new Error("rm is allowed only as `rm <file>`: no flags, globs, chains or multiple files");
		const abs = checkPath(root, m[1]);
		if (existsSync(abs) && statSync(abs).isDirectory()) throw new Error("rm of a directory is blocked");
	}
	for (const token of command.split(/[\s;&|<>()=`'"]+/).filter(Boolean)) {
		const segments = token.split(/[\\/]/);
		if (segments.includes("..")) throw new Error("Parent directory traversal is not allowed");
		if (segments.some(isSecret)) throw new Error("Secret file access is blocked");
		if (token.startsWith("~") || token.includes("$")) throw new Error("Home and variable paths are not allowed");
		if (token.startsWith("/") && token !== "/dev/null" && !inside(root, path.resolve(token)))
			throw new Error("Absolute path outside project is not allowed");
	}
}

/**
 * Before git commit/push: fail if the changes about to leave the machine contain a secret file
 * or a key shape. Commit covers the whole working tree (so `git add -A && git commit` is checked
 * before staging happens); push covers the commits not yet on the upstream, or all of HEAD.
 */
export function checkGitSecrets(root: string, command: string): void {
	const isCommit = /\bgit\b.*\bcommit\b/.test(command);
	const isPush = /\bgit\b.*\bpush\b/.test(command);
	if (!isCommit && !isPush) return;
	// The repo is the last `cd` target in the command, else the session root.
	const cds = [...command.matchAll(/\bcd\s+("[^"]*"|'[^']*'|[^\s;&|]+)/g)];
	const repo = cds.length ? path.resolve(root, cds[cds.length - 1][1].replace(/^["']|["']$/g, "")) : root;
	const git = (args: string[]) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", maxBuffer: 256 << 20 });
	const lines = (text: string) => text.split(/\r?\n/);

	let names: string[];
	let added: string[];
	if (isCommit) {
		const base = (() => { try { git(["rev-parse", "--verify", "-q", "HEAD"]); return "HEAD"; } catch { return EMPTY_TREE; } })();
		const untracked = lines(git(["ls-files", "--others", "--exclude-standard"])).filter(Boolean);
		names = lines(git(["diff", "--name-only", base])).concat(untracked);
		added = lines(git(["diff", "-U0", base])).filter((l) => l.startsWith("+") && !l.startsWith("+++"));
		for (const f of untracked) {
			const abs = path.join(repo, f);
			if (existsSync(abs) && statSync(abs).size < 1 << 20) added.push(...readFileSync(abs, "utf8").split("\n").map((l) => "+" + l));
		}
	} else {
		let range = "HEAD";
		try { git(["rev-parse", "--verify", "-q", "@{u}"]); range = "@{u}..HEAD"; } catch { /* no upstream: scan all of HEAD */ }
		names = lines(git(["log", "--name-only", "--format=", range]));
		added = lines(git(["log", "-p", "-U0", "--format=", range])).filter((l) => l.startsWith("+") && !l.startsWith("+++"));
	}
	if (names.some((n) => n && isSecretPath(n))) throw new Error("Secret file in git changes: commit/push blocked");
	if (added.some((l) => SECRET_CONTENT.some((re) => re.test(l))))
		throw new Error("Possible credential in git changes: commit/push blocked. Remove it and rotate the key.");
}
