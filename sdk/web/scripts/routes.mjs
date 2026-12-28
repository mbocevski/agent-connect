// Writes src/routes.gen.ts: the request and the answer of each route that a
// browser member has, from the runtime's own table
// (runtime/src/api_server/routes.json). The package's code uses these types, so
// a field that changes in the runtime fails the build here.
//
// usage: node scripts/routes.mjs [--check] [<routes.json> <browser-routes.json>]
// --check writes nothing and fails if the file isn't what it would write.

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const args = process.argv.slice(2);
const check = args[0] === "--check";
if (check) args.shift();
const [
  table = here("../../../runtime/src/api_server/routes.json"),
  mine = here("../browser-routes.json"),
] = args;
const out = here("../src/routes.gen.ts");

const SIMPLE = { str: "string", int: "number", bool: "boolean", object: "Record<string, unknown>" };

// The TypeScript for a shape of the table (runtime/src/api_server/routes.rs):
// a type's name, `[shape]`, `{"$opt": shape}` for one that may be null, or an
// object whose `field?` may be missing.
export function typeOf(shape, indent = "") {
  if (shape === null) return "null";
  if (typeof shape === "string") {
    if (!Object.hasOwn(SIMPLE, shape)) throw new Error(`no type for ${JSON.stringify(shape)}`);
    return SIMPLE[shape];
  }
  if (Array.isArray(shape)) {
    if (shape.length !== 1) throw new Error(`a list of ${shape.length} shapes`);
    return `Array<${typeOf(shape[0], indent)}>`;
  }
  const fields = Object.entries(shape);
  if (fields.length === 1 && fields[0][0] === "$opt") return `${typeOf(fields[0][1], indent)} | null`;
  const inner = `${indent}  `;
  const lines = fields.map(([name, value]) => {
    const [, plain, maybe] = /^(\w+)(\??)$/.exec(name) ?? [];
    if (!plain) throw new Error(`no field name: ${JSON.stringify(name)}`);
    return `${inner}${plain}${maybe}: ${typeOf(value, inner)};`;
  });
  return `{\n${lines.join("\n")}\n${indent}}`;
}

function generated() {
  const routes = new Map(
    JSON.parse(readFileSync(table, "utf8")).map((r) => [`${r.method} ${r.path}`, r]),
  );
  const lists = JSON.parse(readFileSync(mine, "utf8"));
  const parts = [
    ["AgentRoutes", "The agent's routes.", lists.agent],
    ["PersonRoutes", "The routes that only the person's handle opens.", lists.person],
  ].map(([name, what, list]) => {
    const members = list.map((route) => {
      const entry = routes.get(route);
      if (!entry) throw new Error(`the runtime has no route ${route}`);
      const pair = { request: entry.request, response: entry.response };
      const body = Object.entries(pair)
        .map(([k, shape]) => `    ${k}: ${typeOf(shape, "    ")};`)
        .join("\n");
      return `  ${JSON.stringify(route)}: {\n${body}\n  };`;
    });
    return `/** ${what} */\nexport interface ${name} {\n${members.join("\n")}\n}\n`;
  });
  return (
    "// Written by scripts/routes.mjs from the runtime's table of routes. Don't edit:\n" +
    "// `npm run routes` writes it anew.\n\n" +
    parts.join("\n")
  );
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const text = generated();
  if (!check) writeFileSync(out, text);
  else if (readFileSync(out, "utf8") !== text) {
    console.error(
      "sdk/web: src/routes.gen.ts isn't what the runtime's routes give. Run `npm --prefix sdk/web run routes`, commit the file, then look at what changed for the package's code.",
    );
    process.exit(1);
  }
}
