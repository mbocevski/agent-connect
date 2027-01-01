"""``agentconnect mcp``: the stdio MCP server an agent tool starts.

It hosts the runtime in this process or attaches to the one that holds the
data directory (:mod:`agentconnect.mcp.session`), answers ``tools/list``
and ``tools/call`` with :mod:`agentconnect.mcp.tools`, and stops on stdin
EOF (the agent tool ended the session) or SIGTERM/SIGINT. At EOF the requests
it has read get their answers first, within a limit (:class:`Requests`).
Stopping ends the tool calls in flight, gives queued sends the runtime's bounded flush and
releases the lock (:meth:`agentconnect.mcp.backend.HostBackend.close`).

stdout carries MCP only: the CLI moves the process's stdout to stderr before
anything runs (:func:`claim_stdio`), so stray output can't corrupt the
channel. Logs go to stderr (or a file), never a message body.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import os
import select
import signal
import stat
import threading
import tomllib
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast, override

import anyio
from mcp import types
from mcp.server import Server, ServerRequestContext
from mcp.server.stdio import stdio_server

from agentconnect import __version__, log
from agentconnect.config import AGENT_NAME, ConfigSource, load_source, named_data_dir
from agentconnect.mcp import events
from agentconnect.mcp.backend import INTERRUPTED, ToolError
from agentconnect.mcp.session import Session, current_request
from agentconnect.mcp.tools import (
    BY_NAME,
    HUMAN_ONLY_NOTE,
    INSTRUCTIONS,
    TOOLS,
    UNTRUSTED_NOTE,
    Tool,
    call,
)
from agentconnect.runtime import (
    RECIPIENT_CODES,
    Clock,
    Config,
    ConfigError,
    IsolationError,
    Options,
    SystemClock,
)

LOG = log.get("agentconnect.mcp")

SERVER_NAME = "agentconnect"
DEFAULT_AGENT = "mcp"
MAX_LINE = 4 << 20  # bytes of one JSON-RPC message from the client
ANSWER_SECS = 5.0  # for the calls still open when the input ends (docs/adapters/mcp.md)
WRITE_SECS = 1.0  # for the last answers of a server that is stopping
READ_SIZE = 64 << 10  # bytes of one read of an input the loop can't watch
SIGNALS = (signal.SIGINT, signal.SIGTERM)
UNENCODABLE = "the result holds text that can't be written as UTF-8"
ENDED = "the client's input has ended and the server is stopping: nothing was done"
WAIT_TOOL = "agentconnect_wait"


def default_data_dir(agent: str, environ: Mapping[str, str]) -> Path:
    """``$XDG_DATA_HOME/agentconnect-<agent>`` (``~/.local/share`` without it):
    :func:`agentconnect.config.named_data_dir`, the CLI's and the SDK's."""
    return named_data_dir(agent, environ)


def _file_data_dir(config: Path | None) -> Path | None:
    """``daemon.data_dir`` of a config file, if it sets one."""
    if config is None:
        return None
    try:
        data = tomllib.loads(config.expanduser().read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        msg = f"{config}: {e}"
        raise ConfigError(msg) from None
    daemon = data.get("daemon")
    raw = daemon.get("data_dir") if isinstance(daemon, dict) else None
    if not isinstance(raw, str) or not raw:
        return None
    # As the daemon reads it (agentconnect.config): a relative path is taken
    # from the file's own directory.
    return Path(os.path.abspath(config.expanduser())).parent / Path(raw).expanduser()


def configure(  # noqa: PLR0913
    agent: str | None,
    *,
    data_dir: Path | None = None,
    relay: str | None = None,
    config: Path | None = None,
    display_name: str | None = None,
    environ: Mapping[str, str] = os.environ,
) -> tuple[Config, ConfigSource]:
    """The MCP host's :class:`Config` (ADR-005, Decision 2), and the source
    the node it hosts reads the same config from.

    The data directory is ``data_dir``, else ``AC_DATA_DIR``, else the
    ``config`` file's ``daemon.data_dir`` when no ``agent`` is given (to
    attach to the daemon that file configures), else
    ``$XDG_DATA_HOME/agentconnect-<agent>`` (``agent`` defaults to ``mcp``).
    An ``AC_DATA_DIR`` that disagrees with an explicit ``agent`` is refused,
    so a variable exported for one agent's CLI can't hand this one another
    agent's identity. Only the TOML file ``config`` is read, never the
    separate daemon's default file; ``AC_*`` variables apply on top."""
    name = DEFAULT_AGENT if agent is None else agent
    if not AGENT_NAME.fullmatch(name):
        msg = "--agent: 1 to 64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
        raise ConfigError(msg)
    env_dir = environ.get("AC_DATA_DIR", "")
    if data_dir is not None:
        where = data_dir.expanduser()
    elif env_dir:
        where = Path(env_dir).expanduser()
        if agent is not None and where != default_data_dir(agent, environ):
            msg = (
                f"AC_DATA_DIR is {env_dir}, not the data directory of --agent {agent} "
                f"({default_data_dir(agent, environ)}); unset it, or pass --data-dir"
            )
            raise ConfigError(msg)
    elif agent is None and (file_dir := _file_data_dir(config)) is not None:
        where = file_dir
    else:
        where = default_data_dir(name, environ)
    # Its one adapter, whatever the file lists for the separate daemon.
    overrides: dict[str, Any] = {"data_dir": where, "default_adapter": "mcp", "adapters": ()}
    if relay is not None:
        overrides |= {"relay_url": relay, "relay_host": ""}
    if display_name is not None or (agent is not None and config is None):
        overrides["display_name"] = display_name or agent
    cfg, source = load_source(config, environ, use_file=config is not None, **overrides)
    if cfg.isolation:
        msg = (
            "isolation.enabled is for a separate daemon only: an MCP server runs the "
            "runtime as the agent tool's own user (docs/isolation.md)"
        )
        raise IsolationError(msg)
    return cfg, source


def _annotations(tool: Tool) -> types.ToolAnnotations:
    return types.ToolAnnotations(
        read_only_hint=tool.read_only,
        destructive_hint=tool.destructive,
        **tool.hints,
    )


def mcp_tools(session: Session) -> list[types.Tool]:
    """The tools this session offers. A host session whose config keeps
    knocks to the human (``knock.agent_may_knock = false``) doesn't list
    ``agentconnect_knock``; the runtime refuses it either way."""
    hidden = set()
    host = session.backend is not None and session.mode == "host"
    if host and not session.config.knock_agent_may_knock:
        hidden.add("agentconnect_knock")
    return [
        types.Tool(
            name=t.name,
            description=t.description,
            input_schema=t.schema,
            annotations=_annotations(t),
        )
        for t in TOOLS
        if t.name not in hidden
    ]


def _result(data: dict[str, Any], *, error: bool = False) -> types.CallToolResult:
    text = json.dumps(data, sort_keys=True, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate would end the stdio writer, and the server with
        # it: this call fails, the server goes on. (A wait's messages are
        # checked one by one, agentconnect.mcp.tools.writable_view.)
        LOG.warning("mcp_result_unencodable")
        data, error = {"error": {"code": "unencodable", "message": UNENCODABLE}}, True
        text = json.dumps(data, sort_keys=True)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        structured_content=data,
        is_error=error,
    )


async def call_tool(
    session: Session, name: str, args: Mapping[str, Any], request_id: object | None = None
) -> types.CallToolResult:
    """One ``tools/call``: the tool's result, or an error result with the
    runtime's code (``human_only`` with a pointer to the CLI). A refused
    call is logged with its code only. ``request_id`` ties a wait's batch
    to this request, to be acknowledged once its result is written."""
    token = current_request.set(request_id)
    finished = False
    try:
        result = _result(await call(session, name, args))
        finished = True
        return result
    except ToolError as e:
        LOG.info("mcp_tool_refused", tool=name if name in BY_NAME else "unknown", code=e.code)
        error: dict[str, Any] = {"code": e.code, "message": str(e)}
        if e.code == "human_only":
            error["hint"] = HUMAN_ONLY_NOTE
        elif e.code in RECIPIENT_CODES:  # its message has names from peers
            error["hint"] = UNTRUSTED_NOTE
        finished = True
        return _result({"error": error}, error=True)
    finally:
        current_request.reset(token)
        if not finished and request_id is not None:
            # Cancelled (or failed) after a take: no result will be written,
            # so the batch goes back at once.
            await session.abandon(request_id)


def build_server(session: Session, requests: Requests) -> Server[Any]:
    async def list_tools(
        _ctx: ServerRequestContext[Any], _params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=mcp_tools(session))

    async def on_call(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        args = params.arguments or {}
        return await requests.call(
            params.name, args, call_tool(session, params.name, args, ctx.request_id)
        )

    server = Server(
        SERVER_NAME,
        version=__version__,
        instructions=INSTRUCTIONS,
        on_list_tools=list_tools,
        on_call_tool=on_call,
    )
    events.install(server, session)
    return server


def _msg_ids(message: dict[str, Any]) -> list[str]:
    """The ``msg_id`` values a written tool result returned to the client."""
    result = message.get("result")
    content = result.get("structuredContent") if isinstance(result, dict) else None
    messages = content.get("messages") if isinstance(content, dict) else None
    if not isinstance(messages, list):
        return []
    return [str(m.get("msg_id")) for m in messages if isinstance(m, dict)]


class Requests:
    """The client's requests that have no answer yet, so that the end of its
    input doesn't lose them: :meth:`finish` waits for their answers.

    A call still running after :data:`ANSWER_SECS` is ended with an error that
    says whether it may have happened. A wait for messages is ended at once,
    as it could take all of that time for nothing."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._open: Counter[str] = Counter()  # by id: "7" and 7 are one to the SDK
        self._calls: dict[anyio.CancelScope, bool] = {}  # whether it waits for messages
        self._finishing = self._over = False
        self._settled = asyncio.Event()

    def read(self, line: str) -> None:
        """The client sent ``line``."""
        message = _message(line)
        if message.get("method") == "notifications/cancelled":
            params = message.get("params")
            self._settle(params.get("requestId") if isinstance(params, dict) else None)
        elif (
            "method" in message
            and isinstance(message.get("id"), str | int)
            # An open events/stream is not an unanswered request: the SDK
            # owns its cancellation and the end of the input must not wait.
            and message.get("method") != "events/stream"
        ):
            self._open[str(message["id"])] += 1

    def written(self, message: dict[str, Any]) -> None:
        """``message`` went to the client."""
        if "method" not in message:
            self._settle(message.get("id"))

    def _settle(self, request: object) -> None:
        key = str(request)
        if self._open[key] > 1:
            self._open[key] -= 1
        else:
            del self._open[key]
        if not self._open:
            self._settled.set()

    def stop(self) -> None:
        """Wait for no answer any more."""
        self._over = True
        self._settled.set()

    async def call(
        self, name: str, args: Mapping[str, Any], result: Awaitable[types.CallToolResult]
    ) -> types.CallToolResult:
        """``result`` of a tool call, or the error for one that is ended."""
        waits = name == WAIT_TOOL and args.get("timeout_s") != 0
        with anyio.CancelScope() as scope:
            self._calls[scope] = waits
            if waits and self._finishing:
                scope.cancel()
            try:
                return await result
            finally:
                del self._calls[scope]
        tool = BY_NAME.get(name)
        code, message = "interrupted", INTERRUPTED
        if waits or tool is None or tool.read_only:
            code, message = "not_running", ENDED
        LOG.info("mcp_tool_ended", tool=name if tool is not None else "unknown", code=code)
        return _result({"error": {"code": code, "message": message}}, error=True)

    async def finish(self) -> None:
        """The input has ended: until every request is answered, or the limit.
        After :meth:`stop` it ends none: the SDK does, with the session."""
        if self._over:
            return
        self._finishing = True
        self._end_calls(waits_only=True)
        if not await self._answered(ANSWER_SECS):
            self._end_calls(waits_only=False)
            await self._answered(WRITE_SECS)

    def _end_calls(self, *, waits_only: bool) -> None:
        for scope, waits in list(self._calls.items()):
            if waits or not waits_only:
                scope.cancel()

    async def _answered(self, limit: float) -> bool:
        if not self._open or self._over:
            return True
        self._settled.clear()
        settled = asyncio.ensure_future(self._settled.wait())
        timer = asyncio.ensure_future(self._clock.sleep(limit, deadline=True))
        try:
            await asyncio.wait({settled, timer}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            settled.cancel()
            timer.cancel()
        return self._settled.is_set()


def _message(line: str) -> dict[str, Any]:
    """The JSON object in ``line``; an empty one for anything else."""
    try:
        message = json.loads(line)
    except (ValueError, RecursionError):
        return {}
    return message if isinstance(message, dict) else {}


class Output:
    """The server's stdout, as the SDK's writer uses it. Once an answer is
    written, ``written`` hears of it, and the session acknowledges the batch
    of a wait whose result that was (:meth:`Session.result_written`).

    A client may stop reading without closing its end, and then a write waits
    for ever, also on a non-blocking descriptor: the output is one when the
    client uses one socket or terminal for both ways, as asyncio makes the input
    non-blocking. So each write runs in a daemon thread that nothing has to wait
    for, and once the server is ending (:meth:`hurry`) it has a limit. After a
    write that failed or ran out of time, :meth:`close`: nothing more is
    written, and ``closed`` hears of it."""

    def __init__(
        self,
        fd: int,
        clock: Clock,
        *,
        written: Callable[[dict[str, Any]], None],
        closed: Callable[[], None],
    ) -> None:
        self._fd, self._clock = fd, clock
        self._written, self._on_close = written, closed
        self._text = ""
        self._limit: float | None = None
        self._writing: asyncio.Future[bool] | None = None
        self._timer: asyncio.Task[None] | None = None
        self._closed = False

    async def write(self, text: str) -> None:
        self._text += text

    async def flush(self) -> None:
        text, self._text = self._text, ""
        if self._closed or not await self._write(text.encode()):
            return
        for line in text.split("\n"):  # an answer may hold U+2028, as splitlines() ends one
            self._written(_message(line))

    def hurry(self, limit: float) -> None:
        """From now on a write, also one under way, may take ``limit`` seconds."""
        self._limit = limit
        self._start_timer()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        LOG.warning("mcp_output_closed")
        if self._writing is not None and not self._writing.done():
            self._writing.set_result(False)
        self._on_close()

    def _start_timer(self) -> None:
        self._stop_timer()
        if self._limit is not None and self._writing is not None:
            self._timer = asyncio.ensure_future(self._time_out(self._limit))

    def _stop_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    async def _time_out(self, limit: float) -> None:
        await self._clock.sleep(limit, deadline=True)
        self.close()

    async def _write(self, data: bytes) -> bool:
        loop = asyncio.get_running_loop()
        done = asyncio.Future[bool](loop=loop)
        self._writing = done

        def settle(ok: bool) -> None:
            if done.done():  # closed meanwhile
                return
            done.set_result(ok)
            if not ok:
                self.close()

        def write() -> None:
            left, ok = memoryview(data), True
            try:
                while left:
                    try:
                        left = left[os.write(self._fd, left) :]
                    except BlockingIOError:  # full
                        select.select([], [self._fd], [])
            except (OSError, ValueError):  # the client closed its end
                ok = False
            with contextlib.suppress(RuntimeError):  # the loop has ended
                loop.call_soon_threadsafe(settle, ok)

        threading.Thread(target=write, name="mcp-output", daemon=True).start()
        self._start_timer()
        try:
            return await done
        finally:
            self._writing = None
            self._stop_timer()


class _InputProtocol(asyncio.StreamReaderProtocol):
    """Tells ``ended`` that a pipe has ended, whether or not its last lines
    have been read by then."""

    def __init__(self, reader: asyncio.StreamReader, ended: Callable[[], None]) -> None:
        super().__init__(reader)
        self._ended = ended

    @override
    def connection_lost(self, exc: Exception | None) -> None:
        super().connection_lost(exc)
        self._ended()


class LineReader:
    """The client's messages, one per line, from a pipe or terminal; closable
    from another task (a signal), which ends the iteration as EOF would.

    The event loop can't watch a file or the null device: epoll refuses them,
    and asyncio only logs that. Those are read in threads
    (:class:`ThreadedInput`)."""

    def __init__(self, fd: int, ended: Callable[[], None] = lambda: None) -> None:
        self._fd, self._ended = fd, ended
        self._reader = asyncio.StreamReader(limit=MAX_LINE)
        self._transport: asyncio.ReadTransport | None = None
        self._unwatched: ThreadedInput | None = None

    async def open(self) -> None:
        if not _watchable(self._fd):
            self._unwatched = ThreadedInput(self._fd)
            return
        loop = asyncio.get_running_loop()
        pipe = os.fdopen(self._fd, "rb", buffering=0, closefd=False)
        protocol = _InputProtocol(self._reader, self._ended)
        self._transport, _ = await loop.connect_read_pipe(lambda: protocol, pipe)

    def close(self) -> None:
        """End the input now: the server sees EOF and stops."""
        if self._unwatched is not None:
            self._unwatched.close()
        if self._transport is not None:
            self._transport.close()
        self._reader.feed_eof()

    def __aiter__(self) -> AsyncIterator[str]:
        return self._lines()

    async def _lines(self) -> AsyncIterator[str]:
        while True:
            try:
                line = await self._line()
            except (ValueError, asyncio.LimitOverrunError):
                LOG.warning("mcp_line_too_long")
                return
            if not line:
                return
            if line.strip():
                yield line.decode("utf-8", "replace")

    async def _line(self) -> bytes:
        """The next line, or nothing at the end of the input."""
        source = self._reader if self._unwatched is None else self._unwatched
        return await source.readline()


class ThreadedInput:
    """Lines from an input the event loop can't watch, one read at a time,
    each in a thread of its own. A read of a file returns at once, but one of
    a device may wait for ever. So nothing waits for the thread: :meth:`close`
    ends the line that is being read, and a daemon thread doesn't keep the
    process. It reads the descriptor itself, as a buffered file's lock, held
    by such a thread, would abort the interpreter's exit."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._buffer = bytearray()
        self._chunk: asyncio.Future[bytes] | None = None
        self._ended = False

    def close(self) -> None:
        self._ended = True
        self._buffer.clear()
        if self._chunk is not None and not self._chunk.done():
            self._chunk.set_result(b"")

    async def readline(self) -> bytes:
        """The next line, or nothing at the end; ``ValueError`` for one that is
        too long."""
        seen = 0
        while (end := self._buffer.find(b"\n", seen) + 1) == 0 and not self._ended:
            seen = len(self._buffer)
            if seen > MAX_LINE:
                break
            chunk = await self._read()
            self._ended = self._ended or not chunk
            self._buffer += chunk
        end = end or len(self._buffer)
        if end > MAX_LINE:
            msg = "the line is too long"
            raise ValueError(msg)
        line = bytes(self._buffer[:end])
        del self._buffer[:end]
        return line

    async def _read(self) -> bytes:
        loop = asyncio.get_running_loop()
        chunk = asyncio.Future[bytes](loop=loop)
        self._chunk = chunk

        def settle(data: bytes, error: OSError | None) -> None:
            if chunk.done():  # closed meanwhile
                return
            if error is None:
                chunk.set_result(data)
            else:
                chunk.set_exception(error)

        def read() -> None:
            data, error = b"", None
            try:
                data = os.read(self._fd, READ_SIZE)
            except OSError as e:
                error = e
            with contextlib.suppress(RuntimeError):  # the loop has ended
                loop.call_soon_threadsafe(settle, data, error)

        threading.Thread(target=read, name="mcp-input", daemon=True).start()
        return await chunk


def _watchable(fd: int) -> bool:
    """Whether the event loop can wait for input on ``fd``."""
    mode = os.fstat(fd).st_mode
    return stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or os.isatty(fd)


def _open_for(fd: int, unwanted: int) -> bool:
    """Whether ``fd`` is open, in another mode than ``unwanted`` (read-only or
    write-only), and no directory."""
    try:
        access = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
        return access != unwanted and not stat.S_ISDIR(os.fstat(fd).st_mode)
    except OSError:
        return False


@dataclass
class StdioFds:
    """The MCP channel's file descriptors, after :func:`claim_stdio`."""

    stdin: int
    stdout: int


def claim_stdio() -> StdioFds:
    """Keep private copies of fd 0 and 1 for MCP, then point fd 0 at the
    null device and fd 1 at stderr, so nothing else in the process (or a
    child) reads the client's input or writes into the channel. An input that
    can't be read is refused (``no_input``) before that, and so is an output
    that can't be written to (``no_output``).

    Call it before anything opens a file to keep: with one of the two closed,
    the file would get its number and be taken for the client's. The copies
    are numbered above 2 for the same reason, whichever of those are closed."""
    if not _open_for(0, os.O_WRONLY):
        msg = "no input to read: the server needs an MCP client on its standard input"
        raise ToolError("no_input", msg)
    if not _open_for(1, os.O_RDONLY):
        msg = "no output to write to: the server needs an MCP client on its standard output"
        raise ToolError("no_output", msg)
    fds = StdioFds(*(fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3) for fd in (0, 1)))
    devnull = os.open(os.devnull, os.O_RDWR)
    try:
        os.dup2(devnull, 0)
        # A closed stderr: what would go there goes nowhere.
        os.dup2(2 if _open_for(2, os.O_RDONLY) else devnull, 1)
    finally:
        if devnull > 2:  # noqa: PLR2004 - else it stays as the closed stderr
            os.close(devnull)
    return fds


class McpServer:
    """One MCP session over two file descriptors (the CLI passes its
    claimed stdin and stdout; tests pass pipes)."""

    def __init__(  # noqa: PLR0913
        self,
        config: Config,
        source: ConfigSource,
        *,
        clock: Clock | None = None,
        options: Options | None = None,
        stdin: int = 0,
        stdout: int = 1,
    ) -> None:
        self.session = Session(config, clock or SystemClock(), source=source, options=options)
        self._stdin, self._stdout = stdin, stdout
        self._reader = LineReader(stdin, self._input_ended)
        self._stopping = False
        self._requests = Requests(clock or SystemClock())
        self._output = Output(
            stdout, clock or SystemClock(), written=self._written, closed=self._output_closed
        )

    def stop(self) -> None:
        """Stop now, without the results of open calls (signal handlers call
        this): the SDK ends each with "Connection closed", if it is written."""
        self._stopping = True
        self._output.hurry(WRITE_SECS)
        self._output_closed()

    def _input_ended(self) -> None:
        """The client is done, though the SDK may not have read all it sent:
        with an output that nobody reads, it may never."""
        if not self._stopping:
            self._output.hurry(ANSWER_SECS)

    def _output_closed(self) -> None:
        """No answer can or should go out any more: as at the end of the input."""
        self._requests.stop()
        self._reader.close()

    def _written(self, message: dict[str, Any]) -> None:
        if "result" in message:
            self.session.result_written_soon(message.get("id"), _msg_ids(message))
        self._requests.written(message)

    async def _lines(self) -> AsyncIterator[str]:
        """The client's messages. The SDK ends the open calls at their end, so
        that comes after the answers."""
        async for line in self._reader:
            self._requests.read(line)
            yield line
        self._input_ended()
        await self._requests.finish()
        self._stopping = True
        self._output.hurry(WRITE_SECS)

    async def run(self, ready: asyncio.Event | None = None) -> None:
        """Open the session (host or attach), serve MCP until stdin EOF or
        :meth:`stop`, then close the session: tool calls in flight are
        cancelled first, then the runtime stops and releases the lock.
        Cancellation-safe: a cancelled run still closes the session."""
        await self.session.open()
        try:
            await self._reader.open()
            server = build_server(self.session, self._requests)
            # The extension is advertised on the modern handshake only: the
            # legacy initialize answer was built before it is set.
            options = server.create_initialization_options()
            server.extensions[events.EXTENSION] = {}
            # The SDK iterates `stdin`, and writes and flushes `stdout`, no more.
            stdin = cast("anyio.AsyncFile[str]", self._lines())
            stdout = cast("anyio.AsyncFile[str]", self._output)
            async with stdio_server(stdin, stdout) as (read, write):
                if ready is not None:
                    ready.set()
                await server.run(read, write, options)
        finally:
            self._reader.close()
            await self.session.close()


async def serve(config: Config, source: ConfigSource, fds: StdioFds) -> None:
    """The CLI's entry point: run until stdin EOF or a signal."""
    server = McpServer(config, source, stdin=fds.stdin, stdout=fds.stdout)
    loop = asyncio.get_running_loop()
    for sig in SIGNALS:
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, server.stop)
    try:
        await server.run()
    finally:
        for sig in SIGNALS:
            with contextlib.suppress(NotImplementedError):
                loop.remove_signal_handler(sig)
