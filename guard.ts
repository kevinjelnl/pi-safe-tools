import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

// Name rules, matched per path segment. Entries in a repo's .safe-tools.json skip these (never the content scan).
const SECRET_NAMES = [
    /^\.env(?!\.(example|sample|template)$)(\..*)?$/i,
    /(^|[._-])(secrets?|credentials?|tokens?|passwords?|passwd)(\.(?!(ts|tsx|js|mjs|cjs|py|go|rs|java)$)[^.]+)?$/i,
    /\.(pem|key|p12|pfx)$/i,
    /^id_(rsa|dsa|ecdsa|ed25519)/i,
    /^\.(ssh|aws|gnupg|netrc|npmrc|pypirc|git-credentials)$/i,
    /^(auth|trust)\.json$/i, // pi's own credential and trust stores, blocked in any project too
];
const SAFE_CONFIG = ".safe-tools.json"; // the agent may not read or write it: the user edits the allowlist by hand
const TMP = "/tmp"; // scratch space, read and write
const AGENT = path.join(homedir(), ".pi", "agent"); // read-only, except AGENT_WRITABLE
const AGENT_WRITABLE = path.join(AGENT, "git", "github.com", "kevinjelnl", "pi-safe-tools");
// Credential-like names under ~/.pi/agent: blocked for reads and writes (matched on the basename).
const AGENT_SECRET_NAMES = [/^auth\.json$/i, /^trust\.json$/i, /token/i, /credential/i, /secret/i, /\.key$/i];
// Session history may hold pasted secrets: no reads or writes from the agent.
const AGENT_SESSIONS = path.join(AGENT, "sessions");
// The agent may not change its own guard: a loosened guard would apply at the next load.
const LOCKED = ["guard.ts", "index.ts", "test.ts"];
const EXEC = /\b(python3?|node|perl|ruby|awk|patch|ed|nano|vim?)\b|\bgit\b[^;&|]*\b(apply|checkout|restore|stash)\b/;
const WRITES = /(>|\btee\b|\b(rm|mv|cp|touch|mkdir|rmdir|ln|install|truncate|chmod|chown|unlink|rsync)\b|\bsed\s+-i)/;
// Read-only commands that expand directories and globs: every secret file under what they reach is checked.
const READS = /(?:^|[\s;&|(`])(grep|egrep|fgrep|rg|find|ls|tree|cat|head|tail|less|more|du|sed|awk)(?![\w.-])/;
const WALK_CAP = 20000; // more entries than this: refused, name the files instead
// Quoted text that reads as prose (spaces, no shell syntax) can skip the checks; markers keep it checked.
const PROSE = /^[^;&|()<>{}$`=]*\s[^;&|()<>{}$`=]*$/;
const MARKER = /[\/\\]|(^|\s)\.\w|\.env|secret|credential|token|passw/i;

const inside = (root: string, p: string) => p === root || p.startsWith(root + path.sep);
const real = (p: string) => (existsSync(p) ? realpathSync(p) : p);
// Resolves symlinks in the longest existing prefix of p, so a path that does not exist yet is still checked.
const resolveReal = (p: string) => {
    let probe = p;
    while (!existsSync(probe)) probe = path.dirname(probe);
    return path.join(realpathSync(probe), path.relative(probe, p));
};

function loadAllow(root: string): string[] {
    const file = path.join(root, SAFE_CONFIG);
    if (!existsSync(file)) return [];
    let allow: unknown;
    try {
        allow = JSON.parse(readFileSync(file, "utf8")).allow;
    } catch {
        throw new Error(`blocked: ${SAFE_CONFIG} is not valid JSON`);
    }
    if (!Array.isArray(allow) || !allow.every((g) => typeof g === "string"))
        throw new Error(`blocked: ${SAFE_CONFIG} must be {"allow": ["path or glob", ...]}`);
    return allow;
}

/** The first segment of rel that matches a secret-name rule, unless rel is allowlisted. */
function secretSegment(rel: string, allow: string[]): string | undefined {
    if (allow.some((g) => path.matchesGlob(rel, g))) return undefined;
    return rel.split(/[\\/]/).find((seg) => SECRET_NAMES.some((re) => re.test(seg)));
}

/** The first secret-named entry under dir, relative to root. Symlinks are not followed; fails closed past WALK_CAP. */
function secretUnder(root: string, dir: string, allow: string[]): string | undefined {
    const stack = [dir];
    let seen = 0;
    while (stack.length) {
        const d = stack.pop() as string;
        for (const e of readdirSync(d, { withFileTypes: true })) {
            if (++seen > WALK_CAP) throw new Error(`blocked: "${path.relative(root, dir) || "."}" has more than ${WALK_CAP} entries: name the files explicitly`);
            const full = path.join(d, e.name);
            const rel = path.relative(root, full);
            if (secretSegment(rel, allow)) return rel;
            if (e.isDirectory()) stack.push(full);
        }
    }
    return undefined;
}

/** Returns the absolute path if it is inside the project (or /tmp, or ~/.pi/agent for reads) and names no secret file; throws otherwise. */
export function checkPath(root: string, input: unknown, mode: "read" | "write" = "write"): string {
    if (typeof input !== "string" || !input) throw new Error("blocked: empty path");
    if (input.split(/[\\/]/).includes("..")) throw new Error(`blocked: ".." traversal in path "${input}"`);
    const full = path.resolve(root, input);
    if (inside(AGENT_SESSIONS, full)) throw new Error(`blocked: "${input}" is agent session history (~/.pi/agent/sessions)`);
    let base: string | undefined;
    if (inside(AGENT, full)) {
        if (mode === "read") base = AGENT;
        else if (inside(AGENT_WRITABLE, full)) base = AGENT_WRITABLE;
        if (!base) throw new Error(`blocked: "${input}" is read-only (~/.pi/agent; writes only under ${AGENT_WRITABLE})`);
    } else base = inside(root, full) ? root : inside(TMP, full) ? TMP : undefined;
    if (!base) throw new Error(`blocked: "${input}" is outside the project root`);
    // Resolve symlinks before any name rule, so an alias cannot hide its target.
    const resolved = resolveReal(full);
    const rbase = real(base);
    if (!inside(rbase, resolved))
        throw new Error(`blocked: "${input}" resolves outside ${base === root ? "the project root" : base} through a symlink`);
    if (inside(real(AGENT_SESSIONS), resolved)) throw new Error(`blocked: "${input}" is agent session history (~/.pi/agent/sessions)`);
    const rel = path.relative(rbase, resolved);
    if (mode === "write" && rbase === real(AGENT_WRITABLE) && LOCKED.includes(rel))
        throw new Error(`blocked: "${input}" is locked: the agent cannot change its own guard`);
    if (rel.split(/[\\/]/).includes(SAFE_CONFIG)) throw new Error(`blocked: "${SAFE_CONFIG}" is the allowlist; edit it by hand`);
    const seg = secretSegment(rel, base === root ? loadAllow(root) : []);
    if (seg) throw new Error(`blocked: "${seg}" matched secret-name rule in argument "${input}"`);
    if (inside(real(AGENT), resolved) && AGENT_SECRET_NAMES.some((re) => re.test(path.basename(resolved))))
        throw new Error(`blocked: "${path.basename(resolved)}" matched credential-name rule under ~/.pi/agent`);
    return full;
}

// Command position: start of command, after ; & | ( or a quote (sh -c '...'), or after a wrapper.
const CMD = /(?:^|[;&|(`'"]|\b(?:xargs|exec|env|nohup|nice|command)\s+)\s*/.source;
const DENY: [RegExp, string][] = [
    [new RegExp(`${CMD}(?<cmd>shred|mkfs(?:\\.\\w+)?|dd|wipefs|fdisk|sudo|su|shutdown|reboot|poweroff|halt|eval)(?![\\w.-])`), "privileged or destructive command"],
    [/-delete\b/, "find -delete"],
    [/\b(chmod|chown)\b.*\s-R\b/, "recursive chmod/chown"],
    [/\bgit\s+(push\b.*(--force|\s-f\b)|reset\s+--hard|clean\b)/, "destructive git command"],
    [/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b/, "download piped to shell"],
];

/** Commit messages and quoted prose are not commands or paths: blank them. `-c '...'` payloads stay. */
function stripProse(command: string): string {
    let s = command;
    if (/\bgit\b.*\bcommit\b/.test(s)) s = s.replace(/(\s-[a-zA-Z]*m\s*|\s--message[= ]\s*)("[^"\n]*"|'[^'\n]*')/g, '$1""');
    return s.replace(/(\s-[ce]\s*|^|[\s;&|(=])("[^"\n]*"|'[^'\n]*')(?=$|[\s;&|)])/g, (m, pre, q) =>
        /^\s-[ce]\s*$/.test(pre) || !PROSE.test(q.slice(1, -1)) || MARKER.test(q.slice(1, -1)) ? m : `${pre}""`,
    );
}

/** Throws if the shell command matches a destructive pattern or reaches outside root. Denylist, not a sandbox. */
export function checkCommand(root: string, command: unknown): void {
    if (typeof command !== "string" || !command.trim()) throw new Error("blocked: empty command");
    // Substitution runs even inside quotes, so these are checked on the raw text.
    const sub = command.match(/\$\(|`|\$\{/);
    if (sub) throw new Error(`blocked: "${sub[0]}" command substitution or \${} expansion is not allowed`);
    const ansi = command.match(/\$['"]/);
    if (ansi) throw new Error(`blocked: "${ansi[0]}" quoting is not allowed`);

    const bare = stripProse(command);
    for (const [re, why] of DENY) {
        const m = bare.match(re);
        if (m) throw new Error(`blocked: "${(m.groups?.cmd ?? m[0]).trim()}" matched destructive-command rule (${why})`);
    }
    if (/(^|[;&|(`'"]|\b(xargs|exec)\s+)\s*rm\b/.test(bare)) {
        // rm is allowed only as one command: `rm <file>`, a single existing-or-not file inside root, never a directory.
        const m = command.trim().match(/^rm\s+("[^"]*"|'[^']*'|[^\s"'-][^\s]*)$/);
        if (!m) throw new Error('blocked: rm must be one plain "rm <file>" (no flags, globs, chains or several files)');
        const arg = m[1].replace(/^["']|["']$/g, "");
        if (/[*?[]/.test(arg)) throw new Error(`blocked: rm glob "${arg}"`);
        const abs = checkPath(root, arg, "write");
        if (existsSync(abs) && statSync(abs).isDirectory()) throw new Error(`blocked: rm of directory "${arg}"`);
    }
    // An unquoted glob in a for-loop list is expanded by the shell, where no check sees the files: refuse it.
    const loop = bare.match(/\bfor\s+\w+\s+in\s+([^;&|]*)/);
    if (loop && /[*?[]/.test(loop[1])) throw new Error(`blocked: glob in for-loop list "${loop[1].trim()}": list the files explicitly`);

    // Assignments in the same command resolve $VAR; unknown variables ($f loop vars, $@) stay as written.
    const vars = new Map<string, string>();
    for (const m of bare.matchAll(/(?:^|[\s;&|(])([A-Za-z_]\w*)=([^\s;&|()]*)/g)) vars.set(m[1], m[2].replace(/["']/g, ""));
    const forVars = new Set([...bare.matchAll(/\bfor\s+([A-Za-z_]\w*)\s+in\b/g)].map((m) => m[1]));
    // Unknown named variables are refused: their value is invisible to the checks. Positionals and $@ stay as written.
    const expand = (t: string) =>
        t.replace(/\$(\w+|[@*#?])/g, (v, n: string) => {
            if (/^([@*#?]|\d+)$/.test(n)) return v;
            const val = vars.get(n) ?? process.env[n];
            if (val !== undefined) return val;
            if (forVars.has(n)) return v; // loop variable: its list is checked as tokens
            throw new Error(`blocked: unresolved variable "$${n}" in argument "${t}"`);
        });

    const allow = loadAllow(root);
    const rr = { root: real(root), tmp: real(TMP), agent: real(AGENT), writable: real(AGENT_WRITABLE), sessions: real(AGENT_SESSIONS) };
    const words = bare.split(/[\s;&|<>()=`'"]+/).filter(Boolean);
    const writing = WRITES.test(bare) || EXEC.test(bare);
    // The command touches the checkout: a writing command naming a locked file there is refused, whatever its path form.
    const touchesCheckout = inside(rr.writable, rr.root) || bare.includes(AGENT_WRITABLE) || words.some((w) => inside(rr.writable, resolveReal(path.resolve(root, w))));
    const reads = READS.test(bare);
    const walks = new Set<string>(); // directories a read command reaches through a directory argument or a glob
    for (const raw of words) {
        const word = expand(raw);
        const segments = word.split(/[\\/]/);
        if (segments.includes("..")) throw new Error(`blocked: ".." traversal in argument "${raw}"`);
        if (segments.includes(SAFE_CONFIG)) throw new Error(`blocked: "${SAFE_CONFIG}" is the allowlist; edit it by hand`);
        if (word.startsWith("~") && !word.startsWith("~/")) throw new Error(`blocked: "${raw}": write the full path, ~user is not expanded`);
        const abs = word.startsWith("~/") ? path.join(homedir(), word.slice(2)) : word;
        // Follow symlinks before the name rules: an alias must not hide its target.
        const target = resolveReal(path.resolve(root, abs));
        // A venv's python is a symlink to the system interpreter: allow that one exec path, nothing else outside.
        const interpreter = inside(rr.root, path.resolve(root, abs)) && /^\/(usr\/(local\/)?)?bin\/python[\d.]*$/.test(target);
        if (word !== "/dev/null" && !interpreter && !inside(rr.root, target) && !inside(rr.tmp, target) && !inside(rr.agent, target))
            throw new Error(`blocked: "${raw}" is outside the project root`);
        if (inside(rr.sessions, target)) throw new Error(`blocked: "${raw}" is agent session history (~/.pi/agent/sessions)`);
        const rel = inside(rr.root, target) ? path.relative(rr.root, target) : target;
        const seg = secretSegment(rel, allow);
        if (seg) throw new Error(`blocked: "${seg}" matched secret-name rule in argument "${raw}"`);
        if (writing && (touchesCheckout || inside(rr.writable, target)) && LOCKED.includes(path.basename(target)))
            throw new Error(`blocked: "${raw}" is locked: the agent cannot change its own guard`);
        if (inside(rr.agent, target)) {
            const name = path.basename(target);
            if (AGENT_SECRET_NAMES.some((re) => re.test(name))) throw new Error(`blocked: "${name}" matched credential-name rule under ~/.pi/agent`);
            if (!inside(rr.writable, target) && WRITES.test(bare))
                throw new Error(`blocked: "${raw}" is read-only (~/.pi/agent) and this command writes`);
        }
        if (reads) {
            // A glob walks its directory part; a directory argument walks itself. Plain files are already checked above.
            const glob = abs.search(/[*?[]/);
            const start = path.resolve(root, glob < 0 ? abs : abs.slice(0, glob).replace(/[^/]*$/, ""));
            if (existsSync(start) && statSync(start).isDirectory()) walks.add(resolveReal(start));
        }
    }
    // Recursive search or find with no directory argument searches the project root.
    if (reads && !walks.size && /\bfind\b|(^|\s)--recursive\b|(^|\s)-[a-zA-Z]*[rR]/.test(bare)) walks.add(rr.root);
    for (const dir of walks) {
        const hit = secretUnder(rr.root, dir, allow);
        if (hit) throw new Error(`blocked: recursive or glob read reaches "${hit}" under "${path.relative(rr.root, dir) || "."}": name the file explicitly`);
    }
}

const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
// Key/token shapes; a hit on any added line blocks commit or push.
const SECRET_CONTENT: [string, RegExp][] = [
    ["private key header", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
    ["AWS access key", /\bAKIA[0-9A-Z]{16}\b/],
    ["GitHub token", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/],
    ["sk- API key", /\bsk-[A-Za-z0-9_-]{20,}\b/],
    ["token/password assignment", /\b(api[_-]?key|secret|token|passw(or)?d)\b\s*[:=]\s*["']?(?!<|\$|\{|your|example|placeholder|changeme|xxx|[\w.]+\()[^\s"']{8,}/i],
];

/**
 * Before git commit/push: fail if the changes about to leave the machine contain a secret file
 * or a key shape. Plain commit checks the staged changes only; `git add -A`, `git add .` and `commit -a`
 * check the whole tree (before staging happens). Push checks the commits not yet on the upstream, or all of HEAD.
 * Each commit or push is scanned in the repo it runs in: the last cd or git -C before it, else the session root.
 */
export function checkGitSecrets(root: string, command: string): void {
    if (/--(git-dir|work-tree)\b/.test(command)) throw new Error("blocked: --git-dir and --work-tree are not allowed with commit or push");
    const ops = [...command.matchAll(/\bgit\b[^;&|]*?\b(commit|push)\b/g)];
    if (!ops.length) return;
    const targets = [
        ...[...command.matchAll(/\bcd\s+("[^"]*"|'[^']*'|[^\s;&|]+)/g)],
        ...[...command.matchAll(/\bgit\s+-C\s+("[^"]*"|'[^']*'|[^\s;&|]+)/g)],
    ].sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
    for (const op of ops) {
        const end = (op.index ?? 0) + op[0].length;
        const last = targets.filter((t) => (t.index ?? 0) < end).at(-1);
        const repo = last ? path.resolve(root, last[1].replace(/^["']|["']$/g, "")) : root;
        scanRepo(repo, op[1] === "commit", command);
    }
}

function scanRepo(repo: string, isCommit: boolean, command: string): void {
    const git = (args: string[]) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", maxBuffer: 256 << 20 });
    const lines = (text: string) => text.split(/\r?\n/).filter(Boolean);
    const allow = loadAllow(git(["rev-parse", "--show-toplevel"]).trim());

    // Added lines with their file. Headers only come before a hunk, so a content line like "+++ x" is still scanned.
    const addedOf = (diff: string) => {
        const out: { file: string; text: string }[] = [];
        let file = "";
        let inHunk = false;
        for (const l of lines(diff)) {
            if (l.startsWith("diff --git")) inHunk = false;
            else if (l.startsWith("@@")) inHunk = true;
            else if (!inHunk && l.startsWith("+++ ")) file = l.slice(4).replace(/^b\//, "");
            else if (inHunk && l.startsWith("+")) out.push({ file, text: l.slice(1) });
        }
        return out;
    };

    let names: string[];
    let added: { file: string; text: string }[];
    if (isCommit) {
        const base = (() => {
            try {
                git(["rev-parse", "--verify", "-q", "HEAD"]);
                return "HEAD";
            } catch {
                return EMPTY_TREE;
            }
        })();
        const wholeTree = /\badd\b[^;&|]*(\s-A\b|\s--all\b|\s\.(?=\s|$))|\bcommit\b[^;&|]*\s-\w*a/.test(command);
        const scope = wholeTree ? [base] : ["--cached", base];
        const untracked = wholeTree ? lines(git(["ls-files", "--others", "--exclude-standard"])) : [];
        names = lines(git(["diff", "--name-only", ...scope])).concat(untracked);
        added = addedOf(git(["diff", "-U0", ...scope]));
        for (const f of untracked) {
            const abs = path.join(repo, f);
            if (existsSync(abs) && statSync(abs).size < 1 << 20)
                added.push(...readFileSync(abs, "utf8").split("\n").map((text) => ({ file: f, text })));
        }
    } else {
        let range = "HEAD";
        try {
            git(["rev-parse", "--verify", "-q", "@{u}"]);
            range = "@{u}..HEAD";
        } catch {
            /* no upstream: scan all of HEAD */
        }
        names = lines(git(["log", "--name-only", "--format=", range]));
        added = addedOf(git(["log", "-p", "-U0", "--format=", range]));
    }
    for (const n of names) {
        const seg = secretSegment(n, allow);
        if (seg) throw new Error(`blocked: "${seg}" matched secret-name rule in changed file "${n}": commit/push blocked`);
    }
    for (const a of added)
        for (const [name, re] of SECRET_CONTENT)
            if (re.test(a.text))
                throw new Error(`blocked: ${name} matched an added line in "${a.file}": commit/push blocked. Remove it and rotate the key.`);
}
