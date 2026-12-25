"""M0 spike (throwaway). Run inside `unshare -n`: loopback up, TCP->Unix forwarder, then the command."""
import fcntl, socket, struct, subprocess, sys, threading

def loopback_up():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, struct.pack("16sh", b"lo", 0))[:18])[1]
    fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", flags | 1))

def pipe(a, b):
    try:
        while d := a.recv(65536):
            b.sendall(d)
    except OSError:
        pass
    finally:
        try: b.shutdown(socket.SHUT_WR)
        except OSError: pass

def forward(listener, connect):
    while True:
        c, _ = listener.accept()
        try:
            u = connect()
        except OSError:
            c.close(); continue
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()

if __name__ == "__main__":
    loopback_up()
    path = sys.argv[1]
    def to_unix():
        u = socket.socket(socket.AF_UNIX); u.connect(path); return u
    srv = socket.create_server(("127.0.0.1", 8080))
    threading.Thread(target=forward, args=(srv, to_unix), daemon=True).start()
    sys.exit(subprocess.call(sys.argv[2:]))
