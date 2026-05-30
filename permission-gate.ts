/**
 * Permission Gate Extension (Global)
 *
 * Asks for user confirmation before:
 * 1. Running high-risk bash commands (rm -rf, sudo, chmod 777, dd, mkfs, fdisk, format,
 *    git push --force, git reset --hard, git clean, etc.)
 * 2. Editing or writing files inside dot-directories (names starting with .)
 *    or well-known config files
 *
 * Low-risk / common tools (read, ls, grep, find, non-destructive bash) are allowed through.
 */

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

// ---------- Bash: high-risk command patterns ----------

const dangerousBashPatterns: RegExp[] = [
	// Recursive / force delete
	/\brm\s+(-[a-zA-Z]*f[a-zA-Z]*r|[a-zA-Z]*-[a-zA-Z]*recursive)/,
	/\brm\s+--recursive\b/,
	/\brm\s+-[a-zA-Z]*r[a-zA-Z]*f/,

	// sudo / elevated privileges
	/\bsudo\b/,

	// Permission wide-open
	/\bchmod\b.*777/,
	/\bchown\b/,

	// Destructive disk / partition commands
	/\bdd\s+/,
	/\bmkfs\b/,
	/\bfdisk\b/,
	/\bformat\s+[A-Z]:/i,

	// Destructive git operations
	/\bgit\s+push\s+.*--force\b/,
	/\bgit\s+reset\s+.*--hard\b/,
	/\bgit\s+clean\s+/,

	// Package manager global removes (npm uninstall -g, pip uninstall)
	/\b(npm|yarn|pnpm)\s+(uninstall|remove)\s+.*-g\b/,
	/\bpip\s+uninstall\b/,

	// Kill / terminate system processes
	/\bkill\s+-9\s+1\b/,
	/\bkillall\b/,

	// Shutdown / reboot
	/\b(shutdown|reboot|poweroff)\b/,
];

// ---------- File path: sensitive locations ----------

const configFileNames = new Set([
	// Version control
	".gitignore",
	".gitattributes",
	".gitmodules",
	".gitconfig",

	// Environment & secrets
	".env",
	".env.local",
	".env.production",
	".env.development",
	".env.test",
	".env.staging",

	// Linting & formatting
	".eslintrc",
	".eslintrc.js",
	".eslintrc.json",
	".eslintrc.cjs",
	".eslintrc.yml",
	".prettierrc",
	".prettierrc.js",
	".prettierrc.json",
	".prettierrc.yml",
	".editorconfig",

	// TypeScript / JS config
	"tsconfig.json",
	"jsconfig.json",
	"package.json",
	"package-lock.json",
	"yarn.lock",
	"pnpm-lock.yaml",
	"bun.lockb",

	// Build & bundler config
	"webpack.config.js",
	"webpack.config.ts",
	"vite.config.ts",
	"vite.config.js",
	"next.config.js",
	"next.config.ts",
	"next.config.mjs",
	"tailwind.config.js",
	"tailwind.config.ts",
	"postcss.config.js",
	"postcss.config.ts",
	"babel.config.js",
	"babel.config.json",

	// Docker
	"Dockerfile",
	"docker-compose.yml",
	"docker-compose.yaml",
	".dockerignore",

	// CI/CD
	".travis.yml",
	".gitlab-ci.yml",
	"Jenkinsfile",

	// Deploy & hosting
	"vercel.json",
	"netlify.toml",
	"firebase.json",

	// Misc config
	".npmrc",
	".yarnrc",
	".yarnrc.yml",
	".nvmrc",
	".node-version",
	".python-version",
	"Makefile",
	"CMakeLists.txt",
	".clang-format",
	".clang-tidy",

	// Security
	".htaccess",
	"authorized_keys",
	"known_hosts",
	".ssh_config",

	// Database
	".pgpass",
	".my.cnf",

	// Pi config
	"AGENTS.md",
	"CLAUDE.md",
]);

/**
 * Check if a file path targets a dot-directory or a well-known config file.
 * Matches on any path segment starting with "." or ending with a config filename.
 */
function isSensitivePath(filePath: string): boolean {
	// Normalize separators
	const normalized = filePath.replace(/\\/g, "/");
	const segments = normalized.split("/");

	for (const seg of segments) {
		// Any segment starting with "." (dot-directories like .env/, .git/, .pi/, etc.)
		if (seg.startsWith(".")) return true;
	}

	// Check the filename itself
	const fileName = segments[segments.length - 1];
	if (fileName && configFileNames.has(fileName)) return true;

	return false;
}

export default function (pi: ExtensionAPI) {
	// ---------- Gate: bash ----------
	pi.on("tool_call", async (event, ctx) => {
		if (event.toolName !== "bash") return undefined;

		const command: string = event.input.command ?? "";
		const isDangerous = dangerousBashPatterns.some((p) => p.test(command));

		if (!isDangerous) return undefined;

		if (!ctx.hasUI) {
			return { block: true, reason: `Blocked dangerous command (no UI for confirmation): ${command}` };
		}

		const choice = await ctx.ui.select(
			`⚠️  Dangerous command:\n\n    ${command}\n\nAllow execution?`,
			["Yes, allow", "No, block"],
		);

		if (choice !== "Yes, allow") {
			return { block: true, reason: "Blocked by user" };
		}

		return undefined;
	});

	// ---------- Gate: edit / write to sensitive paths ----------
	pi.on("tool_call", async (event, ctx) => {
		if (event.toolName !== "edit" && event.toolName !== "write") return undefined;

		const path: string = event.input.path ?? "";
		if (!path) return undefined;

		if (!isSensitivePath(path)) return undefined;

		if (!ctx.hasUI) {
			return {
				block: true,
				reason: `Blocked write to sensitive path (no UI for confirmation): ${path}`,
			};
		}

		const choice = await ctx.ui.select(
			`🔒 Sensitive file:\n\n    ${path}\n\nAllow modification?`,
			["Yes, allow", "No, block"],
		);

		if (choice !== "Yes, allow") {
			return { block: true, reason: "Blocked by user" };
		}

		return undefined;
	});
}
