"""The channel where SSH clients reach the agent.

On Windows it is a named pipe of its own, ``\\\\.\\pipe\\msp-ssh-agent`` (the
OpenSSH agent of Windows keeps the default name), open only to the user who
runs the application. On Linux it is a Unix socket in the runtime folder
of the user, with mode 0600 and a check of the user id on the other side.

The messages are framed as the protocol says: a 4-byte length and the
message. The channel serves at most ``MAX_CLIENTS`` clients at a time, drops
a client that is idle for ``IDLE_SECONDS`` and a message above ``MAX_MESSAGE``,
and calls ``handler(message, peer)`` for every message; the answer goes back
to the client. Nothing is logged.
"""

import contextlib
import os
import socket
import struct
import sys
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path

from my_secure_passwords.core.ssh_agent import MAX_MESSAGE

PIPE_NAME = r"\\.\pipe\msp-ssh-agent"
SOCKET_NAME = "msp-ssh-agent.sock"
MAX_CLIENTS = 4
IDLE_SECONDS = 60

# Answers a message: ``(message, peer) -> answer``.
Handler = Callable[[bytes, str], bytes]
# Makes the answerer of one client, which keeps that client's state: a
# callable ``message -> answer`` that may also have ``close()`` (called when
# the client leaves) and a ``closed`` flag (true ends the client).
Factory = Callable[[str], Callable[[bytes], bytes]]


class ChannelError(OSError):
    """The channel could not be opened."""


def default_location() -> str:
    """Return where the channel is: the pipe name or the socket path."""
    if sys.platform == "win32":
        return PIPE_NAME
    return str(_socket_dir() / SOCKET_NAME)


def _socket_dir() -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        return Path(runtime)
    return Path(tempfile.gettempdir()) / f"msp-{os.getuid()}"


def open_channel(
    handler: Handler | None,
    location: str | None = None,
    *,
    factory: Factory | None = None,
    max_message: int = MAX_MESSAGE,
    idle_seconds: float = IDLE_SECONDS,
    name: str = "msp-ssh-agent",
):
    """Return the channel for this system (not started yet).

    Give either ``handler`` (one function for every client) or
    ``factory`` (one answerer per client). ``location`` is the pipe name
    or the socket path; ``max_message`` and ``idle_seconds`` limit a
    client; ``name`` labels the threads.
    """
    options = {
        "factory": factory,
        "max_message": max_message,
        "idle_seconds": idle_seconds,
        "name": name,
    }
    if sys.platform == "win32":
        return PipeChannel(handler, location or PIPE_NAME, **options)
    return UnixChannel(handler, location or default_location(), **options)


class _Base:
    """What both channels share: the clients and the stop flag."""

    def __init__(
        self,
        handler: Handler | None,
        location: str,
        *,
        factory: Factory | None = None,
        max_message: int = MAX_MESSAGE,
        idle_seconds: float = IDLE_SECONDS,
        name: str = "msp-ssh-agent",
    ) -> None:
        if (handler is None) == (factory is None):
            raise ValueError("give a handler or a factory, not both")
        self._handler = handler
        self._factory = factory
        self._max_message = max_message
        self._idle = idle_seconds
        self._name = name
        self.location = location
        self._stop = threading.Event()
        self._slots = threading.BoundedSemaphore(MAX_CLIENTS)
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        """Tell whether the channel is open."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Open the channel and serve in the background."""
        if self.running:
            return
        self._stop.clear()
        self._open()
        self._thread = threading.Thread(
            target=self._accept_loop, name=self._name, daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Close the channel and drop every client."""
        self._stop.set()
        self._close()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(2)

    def _serve(
        self,
        read: Callable[[int], bytes],
        write: Callable[[bytes], None],
        peer: str,
        flush: Callable[[], None] | None = None,
    ) -> None:
        """Answer the messages of one client until it leaves."""
        if self._factory is not None:
            answerer = self._factory(peer)
        else:
            handler = self._handler
            answerer = lambda body: handler(body, peer)  # noqa: E731
        try:
            while not self._stop.is_set():
                header = read(4)
                if len(header) < 4:
                    return
                (size,) = struct.unpack(">I", header)
                if size == 0 or size > self._max_message:
                    return
                body = read(size)
                if len(body) < size:
                    return
                answer = answerer(body)
                write(struct.pack(">I", len(answer)) + answer)
                if getattr(answerer, "closed", False):
                    # Let the client read the last answer before the
                    # connection is cut (a pipe drops unread data).
                    if flush is not None:
                        flush()
                    return
        finally:
            closer = getattr(answerer, "close", None)
            if closer is not None:
                closer()

    def _spawn(self, target: Callable[[], None]) -> bool:
        """Run a client in its own thread, if a slot is free."""
        if not self._slots.acquire(blocking=False):
            return False

        def run() -> None:
            try:
                target()
            finally:
                self._slots.release()

        threading.Thread(
            target=run, name=f"{self._name}-client", daemon=True
        ).start()
        return True

    # To be given by each channel.
    def _open(self) -> None:
        raise NotImplementedError

    def _close(self) -> None:
        raise NotImplementedError

    def _accept_loop(self) -> None:
        raise NotImplementedError


class UnixChannel(_Base):
    """A Unix socket open only to the user who runs the application."""

    def __init__(self, handler: Handler | None, location: str, **kw) -> None:
        super().__init__(handler, location, **kw)
        self._server: socket.socket | None = None
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()

    def _open(self) -> None:
        path = Path(self.location)
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(path.parent, 0o700)
            # A socket left by a program that died; a live one is refused.
            if path.exists() or path.is_socket():
                probe = socket.socket(socket.AF_UNIX)
                try:
                    probe.settimeout(1)
                    probe.connect(str(path))
                except OSError:
                    path.unlink()
                else:
                    raise ChannelError("the channel is already in use")
                finally:
                    probe.close()
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(path))
        except OSError as error:
            raise ChannelError(str(error)) from error
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
        server.listen(MAX_CLIENTS)
        server.settimeout(0.5)
        self._server = server

    def _close(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
        with contextlib.suppress(OSError):
            Path(self.location).unlink()
        # Drop the clients that are connected: stopping the channel (the
        # vault was locked) must not leave a conversation open.
        with self._clients_lock:
            clients = list(self._clients)
        for client in clients:
            with contextlib.suppress(OSError):
                client.shutdown(socket.SHUT_RDWR)

    def _accept_loop(self) -> None:
        server = self._server
        while server is not None and not self._stop.is_set():
            try:
                client, _address = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            peer = self._peer(client)
            if peer is None or not self._spawn(
                lambda c=client, p=peer: self._client(c, p)
            ):
                client.close()

    @staticmethod
    def _peer(client: socket.socket) -> str | None:
        """Return the program on the other side, or ``None`` to refuse.

        Where the system tells who is there, only the same user is served.
        """
        option = getattr(socket, "SO_PEERCRED", None)
        if option is None:
            return ""
        try:
            data = client.getsockopt(
                socket.SOL_SOCKET, option, struct.calcsize("3i")
            )
            pid, uid, _gid = struct.unpack("3i", data)
        except OSError:
            return None
        if uid != os.getuid():
            return None
        try:
            return Path(os.readlink(f"/proc/{pid}/exe")).name
        except OSError:
            return ""

    def _client(self, client: socket.socket, peer: str) -> None:
        client.settimeout(self._idle)
        with self._clients_lock:
            self._clients.add(client)
        if self._stop.is_set():  # stopped while this client was accepted
            client.close()
            with self._clients_lock:
                self._clients.discard(client)
            return

        def read(count: int) -> bytes:
            data = b""
            while len(data) < count:
                chunk = client.recv(count - len(data))
                if not chunk:
                    break
                data += chunk
            return data

        try:
            self._serve(read, client.sendall, peer)
        except OSError:
            pass
        finally:
            with self._clients_lock:
                self._clients.discard(client)
            client.close()


class PipeChannel(_Base):
    """A named pipe open only to the user who runs the application."""

    def __init__(self, handler: Handler | None, location: str, **kw) -> None:
        super().__init__(handler, location, **kw)
        self._handles: set[int] = set()
        self._first: int | None = None
        self._lock = threading.Lock()
        self._api = _WindowsApi() if sys.platform == "win32" else None

    def _open(self) -> None:
        if self._api is None:
            raise ChannelError("named pipes need Windows")
        self._api.prepare()
        # The first instance must be the first of the name: if another
        # program (or another run of this one) owns it, say so.
        self._first = self._api.create(self.location, first=True)
        if self._first is None:
            raise ChannelError("the channel is already in use")

    def _close(self) -> None:
        with self._lock:
            handles = list(self._handles)
        for handle in handles:
            self._api.cancel(handle)
        # Wake the accept loop, which waits for a client.
        with contextlib.suppress(OSError):
            self._api.poke(self.location)

    def _accept_loop(self) -> None:
        api = self._api
        while not self._stop.is_set():
            handle, self._first = self._first, None
            if handle is None:
                handle = api.create(self.location)
            if handle is None:
                return
            with self._lock:
                self._handles.add(handle)
            if not api.connect(handle) or self._stop.is_set():
                self._release(handle)
                continue
            peer = api.peer_name(handle)
            if not self._spawn(lambda h=handle, p=peer: self._client(h, p)):
                self._release(handle)

    def _release(self, handle: int) -> None:
        with self._lock:
            self._handles.discard(handle)
        self._api.close(handle)

    def _client(self, handle: int, peer: str) -> None:
        api = self._api

        def read(count: int) -> bytes:
            data = b""
            while len(data) < count:
                chunk = api.read(handle, count - len(data))
                if not chunk:
                    break
                data += chunk
            return data

        try:
            self._serve(
                read,
                lambda data: api.write(handle, data),
                peer,
                lambda: api.flush(handle),
            )
        except OSError:
            pass
        finally:
            self._release(handle)


class _WindowsApi:
    """The few Windows calls the pipe needs, through ``ctypes``."""

    PIPE_ACCESS_DUPLEX = 0x3
    PIPE_TYPE_BYTE = 0x0
    PIPE_WAIT = 0x0
    FIRST_PIPE_INSTANCE = 0x00080000
    PIPE_REJECT_REMOTE_CLIENTS = 0x8
    OPEN_EXISTING = 3
    GENERIC_RW = 0xC0000000
    ERROR_PIPE_CONNECTED = 535

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.wintypes = wintypes
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        handle = wintypes.HANDLE
        k = self.kernel32
        k.CreateNamedPipeW.restype = handle
        k.CreateNamedPipeW.argtypes = (
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        )
        k.ConnectNamedPipe.argtypes = (handle, ctypes.c_void_p)
        k.ReadFile.argtypes = (
            handle,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        )
        k.WriteFile.argtypes = k.ReadFile.argtypes
        k.CloseHandle.argtypes = (handle,)
        k.FlushFileBuffers.argtypes = (handle,)
        k.CancelIoEx.argtypes = (handle, ctypes.c_void_p)
        k.DisconnectNamedPipe.argtypes = (handle,)
        k.CreateFileW.restype = handle
        k.CreateFileW.argtypes = (
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            handle,
        )
        k.GetNamedPipeClientProcessId.argtypes = (
            handle,
            ctypes.POINTER(wintypes.ULONG),
        )
        k.OpenProcess.restype = handle
        k.OpenProcess.argtypes = (
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        )
        k.QueryFullProcessImageNameW.argtypes = (
            handle,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        )
        self._descriptor = None
        self._invalid = ctypes.c_void_p(-1).value

    def prepare(self) -> None:
        """Build the security descriptor: full access for this user only."""
        ctypes = self.ctypes
        sid = self._user_sid()
        sddl = f"D:P(A;;GA;;;{sid})"
        descriptor = ctypes.c_void_p()
        ok = (
            self.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None
            )
        )
        if not ok:
            raise ChannelError("could not restrict the pipe to this user")
        self._descriptor = descriptor

    def _user_sid(self) -> str:
        ctypes, wintypes = self.ctypes, self.wintypes
        k, a = self.kernel32, self.advapi32
        k.GetCurrentProcess.restype = wintypes.HANDLE
        token = wintypes.HANDLE()
        a.OpenProcessToken.argtypes = (
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        )
        if not a.OpenProcessToken(
            k.GetCurrentProcess(), 0x8, ctypes.byref(token)
        ):
            raise ChannelError("could not read the user")
        try:
            size = wintypes.DWORD()
            a.GetTokenInformation.argtypes = (
                wintypes.HANDLE,
                ctypes.c_int,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            )
            a.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            buffer = ctypes.create_string_buffer(size.value)
            if not a.GetTokenInformation(
                token, 1, buffer, size, ctypes.byref(size)
            ):
                raise ChannelError("could not read the user")
            sid_pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[
                0
            ]
            text = wintypes.LPWSTR()
            a.ConvertSidToStringSidW.argtypes = (
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.LPWSTR),
            )
            if not a.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
                raise ChannelError("could not read the user")
            value = text.value
            k.LocalFree.argtypes = (ctypes.c_void_p,)
            k.LocalFree(ctypes.cast(text, ctypes.c_void_p))
            return value
        finally:
            k.CloseHandle(token)

    def create(self, name: str, first: bool = False) -> int | None:
        """Make one instance of the pipe, for the next client."""
        ctypes = self.ctypes

        class Attributes(ctypes.Structure):
            _fields_ = (
                ("length", self.wintypes.DWORD),
                ("descriptor", ctypes.c_void_p),
                ("inherit", self.wintypes.BOOL),
            )

        attributes = Attributes(
            ctypes.sizeof(Attributes), self._descriptor, False
        )
        handle = self.kernel32.CreateNamedPipeW(
            name,
            self.PIPE_ACCESS_DUPLEX
            | (self.FIRST_PIPE_INSTANCE if first else 0),
            self.PIPE_TYPE_BYTE
            | self.PIPE_WAIT
            | self.PIPE_REJECT_REMOTE_CLIENTS,
            MAX_CLIENTS + 1,
            65536,
            65536,
            0,
            ctypes.byref(attributes),
        )
        if handle is None or handle == self._invalid:
            return None
        return handle

    def connect(self, handle: int) -> bool:
        """Wait for a client on an instance."""
        if self.kernel32.ConnectNamedPipe(handle, None):
            return True
        return self.ctypes.get_last_error() == self.ERROR_PIPE_CONNECTED

    def read(self, handle: int, count: int) -> bytes:
        buffer = self.ctypes.create_string_buffer(count)
        done = self.wintypes.DWORD()
        if not self.kernel32.ReadFile(
            handle, buffer, count, self.ctypes.byref(done), None
        ):
            return b""
        return buffer.raw[: done.value]

    def write(self, handle: int, data: bytes) -> None:
        done = self.wintypes.DWORD()
        if not self.kernel32.WriteFile(
            handle, data, len(data), self.ctypes.byref(done), None
        ) or done.value != len(data):
            raise OSError("write failed")

    def flush(self, handle: int) -> None:
        """Wait until the client has read what was written."""
        self.kernel32.FlushFileBuffers(handle)

    def cancel(self, handle: int) -> None:
        self.kernel32.CancelIoEx(handle, None)

    def close(self, handle: int) -> None:
        self.kernel32.DisconnectNamedPipe(handle)
        self.kernel32.CloseHandle(handle)

    def poke(self, name: str) -> None:
        """Connect and leave at once, to end a wait for a client."""
        handle = self.kernel32.CreateFileW(
            name, self.GENERIC_RW, 0, None, self.OPEN_EXISTING, 0, None
        )
        if handle is not None and handle != self._invalid:
            self.kernel32.CloseHandle(handle)

    def peer_name(self, handle: int) -> str:
        """Return the program name of the client, or an empty text."""
        ctypes, wintypes = self.ctypes, self.wintypes
        pid = wintypes.ULONG()
        if not self.kernel32.GetNamedPipeClientProcessId(
            handle, ctypes.byref(pid)
        ):
            return ""
        process = self.kernel32.OpenProcess(0x1000, False, pid.value)
        if not process:
            return ""
        try:
            size = wintypes.DWORD(1024)
            buffer = ctypes.create_unicode_buffer(1024)
            if self.kernel32.QueryFullProcessImageNameW(
                process, 0, buffer, ctypes.byref(size)
            ):
                return Path(buffer.value).name
            return ""
        finally:
            self.kernel32.CloseHandle(process)
