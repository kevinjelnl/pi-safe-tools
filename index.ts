import {
	createBashToolDefinition,
	createEditToolDefinition,
	createReadToolDefinition,
	createWriteToolDefinition,
	type ExtensionAPI,
} from "@earendil-works/pi-coding-agent";
import { realpathSync } from "node:fs";
import { checkCommand, checkGitSecrets, checkPath } from "./guard.ts";

// Wraps a built-in tool definition: run the check, then delegate to the original (keeps schema, renderers, behaviour).
function guarded(def: any, check: (params: any) => void) {
	return {
		...def,
		execute(id: string, params: any, signal: any, onUpdate: any, ctx: any) {
			check(params);
			return def.execute(id, params, signal, onUpdate, ctx);
		},
	};
}

export default function (pi: ExtensionAPI) {
	const root = realpathSync(process.cwd());
	const path = (p: any) => checkPath(root, p.path);
	pi.registerTool(guarded(createReadToolDefinition(root), path));
	pi.registerTool(guarded(createWriteToolDefinition(root), path));
	pi.registerTool(guarded(createEditToolDefinition(root), path));
	pi.registerTool(
		guarded(createBashToolDefinition(root), (p) => {
			checkCommand(root, p.command);
			checkGitSecrets(root, p.command);
		}),
	);
}
