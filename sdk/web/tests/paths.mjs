// What tells about the machine that built a file: its directories, and with them
// who its user is. The module gets them from the compiler (scripts/web.sh).
import { homedir, userInfo } from "node:os";
import { fileURLToPath } from "node:url";

const checkout = fileURLToPath(new URL("../../..", import.meta.url));
const TELLS = ["/home/", "/Users/", "/root/", "\\Users\\", `${homedir()}/`, checkout, `/${userInfo().username}/`];

/** Those that are in `content`, a file's bytes. The project's own address can have
 * the builder's name. */
export function machinePaths(content) {
  const said = content.toString("latin1").replaceAll(/github\.com\/[\w-]+\//g, "");
  return TELLS.filter((path) => said.includes(path));
}
