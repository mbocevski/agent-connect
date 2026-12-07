// The browser transport in Node (ADR-011 phase 4c): the relay client runs
// over it against the relay's own server, and it refuses what the native
// transport refuses. Node has the browser's WebSocket and fetch.
//
// usage: node runtime-wasm/tests/transport.mjs <dir of the testing bindings> <relay binary>

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";

const [given, relayBinary] = process.argv.slice(2);
assert.ok(given && relayBinary, "usage: transport.mjs <bindings dir> <relay binary>");
// Against the working directory, as smoke.mjs does.
const dir = resolve(given);
const wasm = createRequire(import.meta.url)(join(dir, "agentconnect_runtime_wasm.js"));
const MAX_BODY = 4 << 20;
const MAX_WS_MESSAGE = 8 << 20;

// -- servers ---------------------------------------------------------------

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

/** One server frame (unmasked): `opcode` and `payload` (a Buffer). */
function frame(opcode, payload) {
  const n = payload.length;
  const head =
    n < 126
      ? Buffer.from([0x80 | opcode, n])
      : n < 65536
        ? Buffer.from([0x80 | opcode, 126, n >> 8, n & 0xff])
        : Buffer.concat([Buffer.from([0x80 | opcode, 127]), bigLength(n)]);
  return Buffer.concat([head, payload]);
}

function bigLength(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
}

const text = (s) => frame(0x1, Buffer.from(s));
const close = () => frame(0x8, Buffer.from([0x03, 0xe8])); // 1000, normal

/** Unmask the client's frames (small ones: enough for an echo). */
function onClientText(socket, handle) {
  socket.on("data", (data) => {
    const len = data[1] & 0x7f;
    if ((data[0] & 0x0f) !== 0x1 || len >= 126) return;
    const mask = data.subarray(2, 6);
    const body = Buffer.from(data.subarray(6, 6 + len).map((b, i) => b ^ mask[i % 4]));
    handle(body.toString());
  });
}

/** A WebSocket server whose every connection `script` drives after the handshake. */
async function wsServer(script) {
  const server = createServer();
  server.on("upgrade", (req, socket) => {
    const accept = createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    socket.on("error", () => {});
    script(socket);
  });
  return { server, port: await listen(server) };
}

async function httpServer(handler) {
  const server = createServer(handler);
  return { server, port: await listen(server) };
}

// -- the relay client over the browser transport ----------------------------

const scratch = mkdtempSync(join(tmpdir(), "ac-wasm-transport-"));
const servers = [];
let relay;
try {
  // A free port: bind one, note it, let it go, then give it to the relay.
  const probe = createServer();
  const port = await listen(probe);
  await new Promise((r) => probe.close(r));
  relay = spawn(relayBinary, [], {
    env: {
      ...process.env,
      AC_RELAY_ADDR: `127.0.0.1:${port}`,
      AC_RELAY_HOST: `127.0.0.1:${port}`,
      AC_RELAY_DB: join(scratch, "relay.db"),
      AC_RELAY_METRICS_ADDR: "127.0.0.1:0",
      RUST_LOG: "info",
      NO_COLOR: "1",
    },
    stdio: ["ignore", "pipe", "inherit"],
  });
  await new Promise((resolve, reject) => {
    relay.on("exit", (code) => reject(new Error(`the relay exited (${code})`)));
    createInterface({ input: relay.stdout }).on("line", (l) => l.includes("relay listening") && resolve());
  });
  const host = `127.0.0.1:${port}`;
  const seen = JSON.parse(await wasm.relayRoundTrip(`ws://${host}/v0/ws`, `http://${host}`, host));
  assert.deepEqual(seen, {
    caught_up: "_caught_up",
    accepted: "accepted",
    refused: "unknown_group",
    rest: { invite_status: "open", uses_left: 2, missing: "invite_not_open" },
  });
  console.log("transport: the relay client ran over the browser transport against the relay");

  // -- what the transport refuses ------------------------------------------

  // Plain ws:// and http:// only to this machine; nothing is sent elsewhere.
  const offHost = JSON.parse(await wasm.transportRead("ws://relay.example.org/v0/ws"));
  assert.match(offHost.connect, /bad_relay_url/);
  const offHostHttp = JSON.parse(await wasm.transportRequest("GET", "http://relay.example.org/v0/x", "{}"));
  assert.match(offHostHttp.error, /bad_relay_url/);

  // Nobody listens on a port just released.
  const gone = createServer();
  const closed = await listen(gone);
  await new Promise((r) => gone.close(r));
  assert.ok(JSON.parse(await wasm.transportRead(`ws://127.0.0.1:${closed}/`)).connect);
  assert.ok(JSON.parse(await wasm.transportRequest("GET", `http://127.0.0.1:${closed}/`, "{}")).error);

  // A binary frame is skipped, a text frame read, a clean close ends it.
  const clean = await wsServer((socket) => {
    socket.write(Buffer.concat([frame(0x2, Buffer.from([2])), text("hello"), close()]));
    socket.end();
  });
  servers.push(clean.server);
  assert.deepEqual(JSON.parse(await wasm.transportRead(`ws://127.0.0.1:${clean.port}/`)), {
    frames: ["hello"],
    end: "closed",
    send_after_end_fails: true,
  });

  // A frame between the relay's limit and the cap is a frame, and the one
  // after it arrives (the link drops the long one and keeps the connection).
  const long = await wsServer((socket) => {
    socket.write(Buffer.concat([text("x".repeat(6 << 20)), text("next"), close()]));
    socket.end();
  });
  servers.push(long.server);
  const longRead = JSON.parse(await wasm.transportRead(`ws://127.0.0.1:${long.port}/`));
  assert.equal(longRead.frames.length, 2, JSON.stringify(longRead).slice(0, 200));
  assert.equal(longRead.frames[1], "next");
  assert.equal(longRead.end, "closed");

  // A frame past the cap is an error, not a frame.
  const big = await wsServer((socket) => socket.write(text("x".repeat(MAX_WS_MESSAGE + 1))));
  servers.push(big.server);
  const capped = JSON.parse(await wasm.transportRead(`ws://127.0.0.1:${big.port}/`));
  assert.deepEqual(capped.frames, []);
  assert.match(capped.end.error, /cap/);

  // Bytes that are no frame, and a connection that just drops: errors.
  for (const script of [(s) => s.write(Buffer.alloc(16, 0xff)), (s) => s.destroy()]) {
    const broken = await wsServer(script);
    servers.push(broken.server);
    const read = JSON.parse(await wasm.transportRead(`ws://127.0.0.1:${broken.port}/`));
    assert.deepEqual(read.frames, []);
    assert.ok(read.end.error, JSON.stringify(read));
  }

  // Frames go both ways.
  const echo = await wsServer((socket) => onClientText(socket, (body) => socket.write(text(`echo:${body}`))));
  servers.push(echo.server);
  assert.equal(await wasm.transportEcho(`ws://127.0.0.1:${echo.port}/`, "ping"), "echo:ping");

  // A connect future dropped before it is polled opens nothing; one
  // dropped while opening leaves no socket registered either.
  assert.deepEqual(JSON.parse(await wasm.transportDroppedConnects(`ws://127.0.0.1:${echo.port}/`)), {
    unpolled: 0,
    polled: 0,
  });

  // Under the cap in UTF-16 units, past it in UTF-8 bytes: still refused.
  const wide = await wsServer((socket) => socket.write(text("é".repeat(MAX_WS_MESSAGE / 2 + 1))));
  servers.push(wide.server);
  const widened = JSON.parse(await wasm.transportRead(`ws://127.0.0.1:${wide.port}/`));
  assert.deepEqual(widened.frames, []);
  assert.match(widened.end.error, /cap/);

  // HTTP: an answer is read, a body past the cap and a redirect are refused,
  // and a header the request can't carry fails the request.
  const http = await httpServer((req, res) => {
    if (req.url === "/big") {
      res.writeHead(200, { "content-length": MAX_BODY + 1 });
      res.end(Buffer.alloc(MAX_BODY + 1, 0x78));
    } else if (req.url === "/moved") {
      res.writeHead(302, { location: "/ok" });
      res.end();
    } else {
      // A field sent twice: read back joined, as natively.
      res.writeHead(201, { "X-Two": ["a", "b"] });
      res.end(req.headers["x-check"] ?? "");
    }
  });
  servers.push(http.server);
  const base = `http://127.0.0.1:${http.port}`;
  assert.deepEqual(JSON.parse(await wasm.transportRequest("GET", `${base}/ok`, '{"x-check":"abc"}')), {
    status: 201,
    length: 3,
    x_two: "a, b",
  });
  assert.match(JSON.parse(await wasm.transportRequest("GET", `${base}/big`, "{}")).error, /cap/);
  assert.ok(JSON.parse(await wasm.transportRequest("GET", `${base}/moved`, "{}")).error);
  assert.ok(JSON.parse(await wasm.transportRequest("GET", `${base}/ok`, '{"bad header":"x"}')).error);
  console.log("transport: it refuses what the native transport refuses");
} catch (e) {
  console.error(e);
  process.exitCode = 1;
} finally {
  // The relay writes its database into `scratch` until it has exited.
  if (relay && relay.exitCode === null && relay.signalCode === null) {
    const exited = once(relay, "exit");
    relay.kill();
    const stuck = setTimeout(() => relay.kill("SIGKILL"), 5000);
    await exited;
    clearTimeout(stuck);
  }
  for (const s of servers) s.closeAllConnections();
  rmSync(scratch, { recursive: true, force: true });
  // Sockets the servers or fetch keep alive would hold the event loop open.
  process.exit();
}
