"""Following a link to where it ends up. Pages aren't read, scripts don't run and nothing private can be reached.

The site does see a visit from this machine, and a one-time link may be used up. So tracing only happens when asked for.
"""

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from urllib.parse import urljoin

from linktrace.links import BadLink, Link, read

MOST = 8
TIMEOUT = 5
BUDGET = 15
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; linkTrace)", "Accept": "text/html,*/*;q=0.5", "Connection": "close"}


class TraceStopped(Exception):
    """Why the trail ended early. The message can be shown to people."""


def public(address):
    """Whether an address is on the open internet, including one hidden inside an IPv6 address."""
    address = ipaddress.ip_address(address)
    if address.version == 6:
        inside = address.ipv4_mapped or address.sixtofour or (address.teredo or (None, None))[1]
        if address in ipaddress.ip_network("64:ff9b::/96"):
            inside = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        if inside is not None and not public(inside):
            return False
        if address.ipv4_mapped:
            return True
    return address.is_global and not address.is_multicast


def resolve(host, port):
    try:
        found = {row[4][0] for row in socket.getaddrinfo(host.strip("[]"), port, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        raise TraceStopped("That website doesn't exist or isn't answering.") from None
    if not found or not all(public(address.split("%")[0]) for address in found):
        raise TraceStopped("It leads to a private address, so it wasn't opened.")
    return sorted(found, key=lambda address: ":" in address)


class Pinned(http.client.HTTPConnection):
    """Connects to the address that was checked, so the name can't point somewhere else a moment later."""

    def __init__(self, link, address, timeout):
        super().__init__(link.host.strip("[]"), link.port, timeout=timeout)
        self.link, self.address, self.late = link, address, False

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)
        if self.link.url.startswith("https:"):
            self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)

    def hang_up(self):
        self.late = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass


def ask(link, method, timeout):
    """(status, where it points next) from the headers alone."""
    problem = None
    for address in resolve(link.host, link.port)[:2]:
        connection = Pinned(link, address, timeout)
        deadline = threading.Timer(timeout, connection.hang_up)  # A site sending one byte at a time never times out by itself.
        deadline.daemon = True
        deadline.start()
        try:
            connection.request(method, link.path, headers=HEADERS)
            reply = connection.getresponse()
            if connection.late:  # On Linux, an answer that was cut off looks like a complete one.
                raise TimeoutError
            return reply.status, reply.headers.get("Location")
        except ssl.SSLCertVerificationError:
            raise TraceStopped("Its security certificate isn't valid.") from None
        except (OSError, http.client.HTTPException, ValueError) as error:
            problem = TimeoutError() if connection.late else error
        finally:
            deadline.cancel()
            connection.close()
    raise TraceStopped("It took too long to answer." if isinstance(problem, TimeoutError) else "The site didn't answer properly.")


def trace(link: Link, *, ask=ask, clock=time.monotonic):
    """(every link passed through after the first, why it stopped early or None)."""
    hops, seen, until = [], {link.url}, clock() + BUDGET
    while True:
        try:
            if link.port not in (80, 443):
                raise TraceStopped("It uses an unusual port, so it wasn't opened.")
            left = until - clock()
            if left <= 0:
                raise TraceStopped("It took too long to follow.")
            status, target = ask(link, "HEAD", min(TIMEOUT, left))
            if status in (400, 403, 404, 405, 501) and not target and until - clock() > 0:  # Some sites only answer GET.
                status, target = ask(link, "GET", min(TIMEOUT, until - clock()))
            if status not in (301, 302, 303, 307, 308) or not target:
                return hops, None
            try:
                link = read(urljoin(link.url, target.encode("latin-1", "replace").decode("utf-8", "replace").strip()))
            except (BadLink, ValueError):
                raise TraceStopped("It leads to something that isn't a web page.") from None
        except TraceStopped as stopped:
            return hops, str(stopped)
        if link.url in seen:
            return hops, "It goes round in a circle."
        if len(hops) == MOST:
            return hops, f"It was passed on more than {MOST} times."
        seen.add(link.url)
        hops.append(link)
