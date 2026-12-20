#!/usr/bin/env python3
"""
Shared test doubles for MetasploitMCP's external dependencies.

``conftest.py`` installs these into ``sys.modules`` from ``pytest_configure``,
which runs *before* any test module is collected. That guarantees
``MetasploitMCP`` is imported exactly once, against exactly one set of fakes,
no matter which test module happens to be imported first. Test modules must
import them from here instead of defining their own copies: with per-module
copies, the product captured whichever class the alphabetically-first module
installed, and every other module's fakes then failed ``isinstance`` /
``pytest.raises`` checks.
"""

from unittest.mock import Mock


class PassthroughFastMCP:
    """Stand-in for ``mcp.server.fastmcp.FastMCP``.

    Registers nothing: every decorator returns the original function, so tests can
    call the tool functions directly. (A plain ``Mock()`` here makes ``@mcp.tool()``
    turn every tool into a ``Mock``, which cannot be awaited.)
    """

    def __init__(self, *args, **kwargs):
        pass

    @staticmethod
    def _passthrough(*args, **kwargs):
        def decorator(func):
            return func
        return decorator

    tool = resource = prompt = _passthrough


class MockMsfRpcError(Exception):
    """Stand-in for ``pymetasploit3.msfrpc.MsfRpcError`` (must be a real exception class)."""


class MockMsfConsole:
    """Stand-in for ``pymetasploit3.msfrpc.MsfConsole`` (duck-typed: cid/read/write)."""

    def __init__(self, cid='test-console-id'):
        self.cid = cid
        self._command_history = []
        self.next_read = {'data': '', 'prompt': 'msf6 > ', 'busy': False}

    def read(self):
        return dict(self.next_read)

    def write(self, command):
        self._command_history.append(command.strip())
        return True


class _ManagerWithListProperty(Mock):
    """Base for the ``client.sessions`` / ``client.jobs`` fakes.

    In pymetasploit3 ``JobManager.list`` and ``SessionManager.list`` are **properties**
    (unlike, say, ``sessions.session()``, which is a method), and MetasploitMCP reads them
    as such: ``client.sessions.list`` with no call. Assigning a callable here makes every
    read call it, so tests can keep using ``Mock(return_value=...)`` / ``side_effect``;
    assigning a dict is returned as-is. Everything else stays auto-mocked.
    """

    @property
    def list(self):
        value = self.__dict__.get('_list_value', {})
        return value() if callable(value) else value

    @list.setter
    def list(self, value):
        self.__dict__['_list_value'] = value


class MockSessionManager(_ManagerWithListProperty):
    """Stand-in for ``pymetasploit3.msfrpc.SessionManager``."""


class MockJobManager(_ManagerWithListProperty):
    """Stand-in for ``pymetasploit3.msfrpc.JobManager``."""


class ScriptedConsole:
    """Console fake that answers each written command with scripted data, the way msfrpcd's
    console does: ``read()`` drains pending data, and the prompt tracks the 'use'd module.

    ``responses`` maps a full command (or its first word, e.g. 'set') to the data it prints.
    """

    def __init__(self, cid='console-1', responses=None):
        self.cid = cid
        self.responses = responses or {}
        self.prompt = 'msf > '
        self.pending = ''
        self.written = []

    def write(self, command):
        command = command.strip()
        self.written.append(command)
        verb, _, rest = command.partition(' ')
        if verb == 'use':
            # msfconsole shows the module as 'msf <type>(<path>) > ', e.g. 'msf auxiliary(scanner/http/http_version) > '
            mtype, _, path = rest.partition('/')
            self.prompt = f"msf {mtype}({path}) > " if path else f"msf {rest} > "
            # 'use' normally prints nothing (only the prompt changes) unless scripted otherwise
            self.pending = self.responses.get(command, self.responses.get('use')) or ''
            return True
        scripted = self.responses.get(command, self.responses.get(verb))
        if scripted is not None:
            self.pending = scripted
        elif verb == 'set':
            key, _, value = rest.partition(' ')
            self.pending = f"{key} => {value}\n"  # like msfconsole
        else:
            self.pending = ''
        return True

    def read(self):
        data, self.pending = self.pending, ''
        return {'data': data, 'prompt': self.prompt, 'busy': False}


class MockMsfRpcClient:
    """Stand-in for ``pymetasploit3.msfrpc.MsfRpcClient``."""

    def __init__(self):
        self.modules = Mock()
        self.core = Mock()
        self.sessions = MockSessionManager()
        self.jobs = MockJobManager()
        self.consoles = Mock()

        self.core.version = {'version': '6.3.0'}
        # Properties that return lists (tests override these per case)
        self.modules.exploits = ['windows/smb/ms17_010_eternalblue', 'unix/ftp/vsftpd_234_backdoor']
        self.modules.payloads = ['windows/meterpreter/reverse_tcp', 'linux/x86/shell/reverse_tcp']


def install():
    """Replace MetasploitMCP's external dependencies in ``sys.modules`` with fakes.

    Only what the unit tests need faked: FastMCP (so tools stay plain functions) and
    pymetasploit3 (so no Metasploit is needed). fastapi/starlette/uvicorn and the MCP
    transports are imported for real, exactly as in production.
    """
    import sys

    sys.modules['mcp.server.fastmcp'] = Mock(FastMCP=PassthroughFastMCP)
    sys.modules['pymetasploit3.msfrpc'] = Mock(
        MsfRpcClient=MockMsfRpcClient,
        MsfConsole=MockMsfConsole,
        MsfRpcError=MockMsfRpcError,
    )
