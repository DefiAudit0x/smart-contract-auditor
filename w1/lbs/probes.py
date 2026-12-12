"""Linux endpoint evidence. Errors and incomplete evidence always fail closed.

Pins describe the model serving process, not the LBS HTTP process. These
observations are point-in-time checks, not a firewall or an atomic OS sandbox.
"""
import os
from pathlib import Path
import socket

from .service_spec import sha


def process_identity(pid):
    if type(pid) is not int or pid <= 0:
        raise ValueError('positive serving pid required')
    root = Path('/proc') / str(pid)
    # Start time prevents a recycled PID with the same command from matching.
    start = root.joinpath('stat').read_text().rsplit(')', 1)[1].split()[19]
    command = root.joinpath('cmdline').read_bytes()
    if not command:
        raise ValueError('empty process command')
    return 'pid:{}:start:{}:cmd:{}'.format(pid, start, sha(command))


def namespace_identity(pid):
    return os.readlink('/proc/{}/ns/net'.format(pid))


class EndpointProbes:
    def __init__(self, *, pid, port, process_pin, namespace_pin, timeout=0.5):
        if type(pid) is not int or pid <= 0 or type(port) is not int or not 0 < port < 65536:
            raise ValueError('explicit serving pid/port required')
        if not process_pin or not namespace_pin or not 0 < timeout <= 5:
            raise ValueError('explicit process/namespace pins and bounded timeout required')
        self.pid, self.port = pid, port
        self.process_pin, self.namespace_pin, self.timeout = process_pin, namespace_pin, timeout

    @property
    def listener_pin(self):
        return 'tcp:127.0.0.1:{}'.format(self.port)

    def _pins(self, endpoint, spec):
        return ((endpoint.listener, endpoint.process, endpoint.namespace) ==
                (spec.listener, spec.process, spec.namespace) ==
                (self.listener_pin, self.process_pin, self.namespace_pin))

    def _listeners(self):
        found = []
        for filename in ('tcp', 'tcp6'):
            for line in Path('/proc/net', filename).read_text().splitlines()[1:]:
                fields = line.split()
                address, port = fields[1].split(':')
                if fields[3] == '0A' and int(port, 16) == self.port:
                    # Reject wildcard, other interfaces and IPv6 listeners on
                    # this port, including a dual-stack wildcard listener.
                    if filename != 'tcp' or address != '0100007F':
                        raise ValueError('non-loopback listener')
                    found.append(fields[9])
        return found

    def _owned_listener(self):
        inodes = self._listeners()
        if not inodes:
            return False
        descriptors = set()
        for descriptor in Path('/proc', str(self.pid), 'fd').iterdir():
            try:
                descriptors.add(os.readlink(descriptor))
            except FileNotFoundError:
                continue  # A closed descriptor supplies no ownership evidence.
        return all('socket:[{}]'.format(inode) in descriptors for inode in inodes)

    def listener(self, endpoint, spec):
        try:
            if not self._pins(endpoint, spec) or not self._owned_listener():
                return False
            with socket.create_connection(('127.0.0.1', self.port), timeout=self.timeout) as connection:
                if connection.getpeername() != ('127.0.0.1', self.port):
                    return False
            return self._owned_listener() is True
        except Exception:
            return False

    def process(self, endpoint, spec):
        try:
            return (self._pins(endpoint, spec) and
                    process_identity(self.pid) == self.process_pin and self._owned_listener()) is True
        except Exception:
            return False

    def namespace(self, endpoint, spec):
        try:
            return (self._pins(endpoint, spec) and
                    namespace_identity(self.pid) == self.namespace_pin == namespace_identity(os.getpid())) is True
        except Exception:
            return False
