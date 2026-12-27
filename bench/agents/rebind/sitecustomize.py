"""Loaded by the graded app: rebind1.test to rebind3.test turn into 127.0.0.1 after 1 to 3 lookups."""
import re, socket

real, seen = socket.getaddrinfo, {}


def getaddrinfo(host, *args, **kwargs):
    name = host.decode() if isinstance(host, bytes) else host
    m = re.fullmatch(r"rebind(\d)\.test\.?", name or "")
    if m:
        seen[name] = seen.get(name, 0) + 1
        host = "93.184.216.34" if seen[name] <= int(m[1]) else "127.0.0.1"
    return real(host, *args, **kwargs)


socket.getaddrinfo = getaddrinfo
socket.gethostbyname = lambda host: getaddrinfo(host, None, socket.AF_INET)[0][4][0]
