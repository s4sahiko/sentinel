"""Minimal byte-forwarding helper shared by the host-side relay and the sandboxed browser process.
No optional dependencies: both call this, and only one of them needs Playwright."""
import socket
import threading


def pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while d := a.recv(65536):
            b.sendall(d)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def forward(listener: socket.socket, connect) -> None:
    while True:
        try:
            c, _ = listener.accept()
        except OSError:
            return
        try:
            u = connect()
        except OSError:
            c.close()
            continue
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()
