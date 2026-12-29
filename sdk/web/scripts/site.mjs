// Makes the folder of the example page that a web server can serve:
//   node scripts/site.mjs wss://relay.example.org <new folder>
// `site` in it is what is served, `headers.txt` what the server sends with each file.
// The package has to be built already.
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const EXAMPLE = "relay.example.org";
const [relay = "", out = ""] = process.argv.slice(2);

function stop(why) {
  console.error(`site: ${why}`);
  process.exit(1);
}

// The address goes into a header and into the page, so only this form gets through.
const [, protocol, host] = /^(wss?):\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)*(?::\d{1,5})?)$/.exec(relay) ?? [];
if (!host || !URL.canParse(relay)) stop("the relay has to be like wss://relay.example.org, without a path");
if (protocol === "ws" && !/^(localhost|127\.0\.0\.1)(:|$)/.test(host)) stop("a relay on another machine needs wss://");
if (!out) stop("name a new folder");
if (existsSync(out) && readdirSync(out).length) stop(`${out} isn't empty`);
if (!existsSync(join(root, "dist/index.js"))) stop("build the package first: just web");

// Each place exactly once: a page that changed must not go out with half of it.
function changed(name, from, to) {
  const text = readFileSync(join(root, "example", name), "utf8");
  if (text.split(from).length !== 2) stop(`example/${name} doesn't have this once: ${from}`);
  return text.replace(from, () => to);
}
const page = changed("index.html", `name="relay" required value="wss://${EXAMPLE}"`, `name="relay" readonly required value="${relay}"`);
const script = changed("main.js", `from "@agentconnect/web"`, `from "./pkg/index.js"`);
const web = protocol === "wss" ? "https" : "http";
const headers = changed("headers.txt", `https://${EXAMPLE} wss://${EXAMPLE}`, `${web}://${host} ${relay}`);

const site = join(out, "site");
mkdirSync(site, { recursive: true });
cpSync(join(root, "dist"), join(site, "pkg"), { recursive: true, filter: (from) => !from.endsWith(".d.ts") });
for (const name of ["LICENSE", "NOTICE", "THIRD-PARTY-LICENCES.txt"]) cpSync(join(root, name), join(site, name));
cpSync(join(root, "example/style.css"), join(site, "style.css"));
writeFileSync(join(site, "index.html"), page);
writeFileSync(join(site, "main.js"), script);
writeFileSync(join(out, "headers.txt"), headers);
console.log(`site: serve ${site} with the headers in ${join(out, "headers.txt")}`);
