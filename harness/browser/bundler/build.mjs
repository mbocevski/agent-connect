// Bundles the page in page/ as its bundler does by itself: no rule for the
// package, its worker or its module. What needs one here needs one in every
// application, and the package's guide would have to say so.
import { fileURLToPath } from "node:url";

import { rspack } from "@rspack/core";

const context = fileURLToPath(new URL(".", import.meta.url));
const compiler = rspack({
  context,
  mode: "production",
  entry: "./page/main.js",
  // Only a hint about the module's size, which scripts/wasm.sh limits.
  performance: false,
});
compiler.run((error, stats) => {
  if (error) throw error;
  console.log(stats.toString({ colors: false }));
  // A warning too: it can say that a file wasn't found.
  if (stats.hasErrors() || stats.hasWarnings()) process.exitCode = 1;
  compiler.close(() => {});
});
