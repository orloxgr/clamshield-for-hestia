"""Bounded DNS A lookups through the server resolver, without query-name logging.

No dependency on a public DNS service, shell expansion, NSS search domains or
unbounded getaddrinfo threads. Positive answers require the exact query and a
reachable answer owner. DNS transport errors remain separate from not-listed.
"""
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import time


class DnsError(Exception):
    """Only a controlled error code; never include a query name/provider key."""


@dataclass(frozen=True)
class Answer:
    state: str
    addresses: tuple = ()
    ttl: int | None = None
    reason: str | None = None


def _resolver_owner(source,info):
    if info.st_uid==0:return True
    # Ubuntu systemd-resolved owns its generated files as systemd-resolve.
    # Accept only its two canonical outputs behind a root-owned /etc link.
    try:
        import pwd
        uid=pwd.getpwnam('systemd-resolve').pw_uid
        link=source.lstat();target=source.resolve(strict=True)
        if (uid<=0 or info.st_uid!=uid or link.st_uid!=0 or not stat.S_ISLNK(link.st_mode) or
                target not in (Path('/run/systemd/resolve/stub-resolv.conf'),Path('/run/systemd/resolve/resolv.conf'))):return False
        for parent in (Path('/etc'),*target.parents):
            entry=parent.lstat()
            allowed={0,uid} if parent==Path('/run/systemd/resolve') else {0}
            if not stat.S_ISDIR(entry.st_mode) or entry.st_uid not in allowed or entry.st_mode&0o022:return False
        current=target.lstat()
        return stat.S_ISREG(current.st_mode) and (current.st_dev,current.st_ino)==(info.st_dev,info.st_ino)
    except (OSError,KeyError,ImportError,RuntimeError):return False


def name_at(packet, offset):
    labels = []
    visited = set()
    end = None
    while True:
        if offset in visited or offset >= len(packet) or len(visited) > 128:
            raise DnsError('invalid-reply')
        visited.add(offset)
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise DnsError('invalid-reply')
            target = ((length & 63) << 8) | packet[offset + 1]
            if target >= offset:
                raise DnsError('invalid-reply')
            if end is None:
                end = offset + 2
            offset = target
            continue
        if length & 0xC0 or length > 63:
            raise DnsError('invalid-reply')
        offset += 1
        if not length:
            break
        if offset + length > len(packet):
            raise DnsError('invalid-reply')
        try:
            label = packet[offset:offset + length].decode('ascii').lower()
        except UnicodeError:
            raise DnsError('invalid-reply') from None
        if any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-_' for c in label):
            raise DnsError('invalid-reply')
        labels.append(label)
        if sum(len(p) + 1 for p in labels) > 254:
            raise DnsError('invalid-reply')
        offset += length
    return '.'.join(labels), end if end is not None else offset


def question(name, identifier):
    if not isinstance(name, str) or len(name) > 253:
        raise DnsError('invalid-query')
    parts = name.rstrip('.').lower().split('.')
    if any(not p or len(p) > 63 or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-_' for c in p) for p in parts):
        raise DnsError('invalid-query')
    wire = b''.join(bytes([len(p)]) + p.encode('ascii') for p in parts) + b'\0'
    return struct.pack('!HHHHHH', identifier, 0x0100, 1, 0, 0, 0) + wire + struct.pack('!HH', 1, 1)


def parse(packet, name, identifier):
    if not 12 <= len(packet) <= 65535:
        raise DnsError('invalid-reply')
    received, flags, qd, an, ns, ar = struct.unpack('!HHHHHH', packet[:12])
    if received != identifier or flags & 0xF800 != 0x8000 or qd != 1 or an + ns + ar > 128:
        raise DnsError('invalid-reply')
    asked, at = name_at(packet, 12)
    if asked != name.rstrip('.').lower() or at + 4 > len(packet) or packet[at:at + 4] != b'\0\1\0\1':
        raise DnsError('invalid-reply')
    at += 4
    if flags & 0x0200:
        return Answer('truncated', reason='truncated')
    code = flags & 15
    if code not in (0, 3):
        return Answer('failed', reason={1: 'formerr', 2: 'servfail', 4: 'notimp', 5: 'refused'}.get(code, 'dns-error'))
    aliases = {}
    records = []
    for index in range(an + ns + ar):
        owner, at = name_at(packet, at)
        if at + 10 > len(packet):
            raise DnsError('invalid-reply')
        kind, category, ttl, size = struct.unpack('!HHIH', packet[at:at + 10])
        at += 10
        end = at + size
        if end > len(packet):
            raise DnsError('invalid-reply')
        if index < an and category == 1:
            if kind == 1:
                if size != 4:
                    raise DnsError('invalid-reply')
                records.append((owner, str(ipaddress.IPv4Address(packet[at:end])), ttl))
            elif kind == 5:
                target, consumed = name_at(packet, at)
                if consumed != end or owner in aliases and aliases[owner] != (target, ttl):
                    raise DnsError('invalid-reply')
                aliases[owner] = (target, ttl)
        at = end
    if at != len(packet):
        raise DnsError('invalid-reply')
    reached = {asked}
    target = asked
    ttl_values = []
    while target in aliases:
        target, ttl = aliases[target]
        if target in reached or len(reached) >= 16:
            raise DnsError('invalid-reply')
        reached.add(target)
        ttl_values.append(ttl)
    answers = [(address, ttl) for owner, address, ttl in records if owner == target]
    if records and (len(answers) != len(records) or any(owner in aliases for owner, _, _ in records)):
        raise DnsError('invalid-reply')
    if code == 3:
        if records:
            raise DnsError('invalid-reply')
        return Answer('not-listed')
    if not answers:
        return Answer('failed', reason='no-data')
    return Answer('answered', tuple(sorted({address for address, _ in answers})),
                  min(ttl_values + [ttl for _, ttl in answers]))


def _left(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise DnsError('deadline')
    return value


def _read_exact(stream, size, deadline):
    result = bytearray()
    while len(result) < size:
        stream.settimeout(_left(deadline))
        part = stream.recv(size - len(result))
        if not part:
            raise DnsError('invalid-reply')
        result.extend(part)
    return bytes(result)


class Resolver:
    def __init__(self, servers, *, timeout=1.5, maximum_queries=24):
        if not 1 <= len(servers) <= 3 or not 0 < timeout <= 5 or type(maximum_queries) is not int or not 1 <= maximum_queries <= 128:
            raise DnsError('invalid-resolver')
        checked = []
        for address, port in servers:
            try:
                ip = ipaddress.ip_address(address)
            except (ValueError, TypeError):
                raise DnsError('invalid-resolver') from None
            if type(port) is not int or not 1 <= port <= 65535:
                raise DnsError('invalid-resolver')
            checked.append((str(ip), port, socket.AF_INET if ip.version == 4 else socket.AF_INET6))
        self.servers, self.timeout = tuple(checked), timeout
        self.maximum_queries, self.queries = maximum_queries, 0
        self.sent_queries = 0

    @classmethod
    def system(cls, **kwargs):
        # Fixed distro resolver path; root-owned data or verified generated
        # systemd-resolved output, never a browser-supplied file or nameserver.
        try:
            source=Path('/etc/resolv.conf')
            fd=os.open(source,os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC)
            with os.fdopen(fd,'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or not _resolver_owner(source,info) or
                        info.st_mode & 0o022 or info.st_size > 16384):
                    raise DnsError('invalid-resolver')
                content = stream.read(16385).decode('ascii')
                after=os.fstat(stream.fileno())
                if any(getattr(info,key)!=getattr(after,key) for key in ('st_dev','st_ino','st_uid','st_gid','st_mode','st_size','st_mtime_ns','st_ctime_ns')):
                    raise DnsError('invalid-resolver')
            if len(content) > 16384:
                raise DnsError('invalid-resolver')
            servers = []
            for line in content.splitlines():
                fields = line.split('#', 1)[0].split(';', 1)[0].split()
                if len(fields) == 2 and fields[0] == 'nameserver':
                    servers.append((fields[1], 53))
            return cls(servers[:3], **kwargs)
        except (OSError, UnicodeError, ValueError):
            raise DnsError('resolver-unavailable') from None

    def lookup(self, name, *, deadline):
        failure = Answer('failed', reason='resolver-unavailable')
        for address, port, family in self.servers:
            if self.queries >= self.maximum_queries:
                return Answer('failed', reason='query-budget')
            identifier = secrets.randbelow(65536)
            try:
                payload = question(name, identifier)
                limit = min(deadline, time.monotonic() + self.timeout)
                self.queries += 1
                with socket.socket(family, socket.SOCK_DGRAM) as stream:
                    stream.settimeout(_left(limit))
                    stream.connect((address, port))
                    if stream.send(payload) != len(payload):
                        raise DnsError('dns-unavailable')
                    self.sent_queries += 1
                    packet = stream.recv(65536)
                result = parse(packet, name, identifier)
                if result.state == 'truncated':
                    if self.queries >= self.maximum_queries:
                        return Answer('failed', reason='query-budget')
                    self.queries += 1
                    with socket.socket(family, socket.SOCK_STREAM) as stream:
                        stream.settimeout(_left(limit))
                        stream.connect((address, port))
                        stream.sendall(struct.pack('!H', len(payload)) + payload)
                        self.sent_queries += 1
                        size = struct.unpack('!H', _read_exact(stream, 2, limit))[0]
                        result = parse(_read_exact(stream, size, limit), name, identifier)
                    if result.state == 'truncated':
                        raise DnsError('invalid-reply')
                if result.state in ('answered', 'not-listed'):
                    return result
                failure = result
            except DnsError as error:
                failure = Answer('failed', reason=str(error))
            except (socket.timeout, TimeoutError):
                failure = Answer('failed', reason='timeout')
            except OSError:
                failure = Answer('failed', reason='dns-unavailable')
            if time.monotonic() >= deadline:
                return Answer('failed', reason='deadline')
        return failure
