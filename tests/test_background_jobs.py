#!/usr/bin/env python3
"""
Tests for the shared module-setup helpers, the console executor built on them, and the
console-backed background jobs (start_module_job / read_job_output / stop_job interplay).
"""

import pytest
from unittest.mock import Mock, patch

from tests.fakes import MockMsfRpcClient, ScriptedConsole

import MetasploitMCP
from MetasploitMCP import (
    _resolve_module_path, _format_option_value, _normalize_payload_spec, _build_setup_commands,
    _execute_module_console, start_module_job, read_job_output, stop_job,
)

JOB_STARTED = "[*] Auxiliary module running as background job 7.\n[+] 127.0.0.1 - scanning\n"
SCAN_OPTIONS = {"RHOSTS": "127.0.0.1", "PORTS": "1-1000"}
SCAN_SETUP = ["use auxiliary/scanner/portscan/tcp", "set RHOSTS 127.0.0.1", "set PORTS 1-1000"]


@pytest.fixture
def client_with_console():
    """MockMsfRpcClient whose consoles.console() returns a scripted console (one per call)."""
    client = MockMsfRpcClient()
    consoles = []

    def make_console():
        con = ScriptedConsole(cid=f"console-{len(consoles) + 1}", responses=client.responses)
        consoles.append(con)
        return con

    client.responses = {}
    client.consoles.console.side_effect = make_console
    with patch('MetasploitMCP.get_msf_client', return_value=client), \
         patch('MetasploitMCP._msf_client_instance', client):
        yield client, consoles


class TestHelpers:
    def test_console_fake_reproduces_the_real_prompt_format(self):
        # Guards the fake itself: the product detects completion via MSF_PROMPT_RE, so a fake
        # whose prompt does not match would silently slow every console test down to its timeouts.
        con = ScriptedConsole()
        con.write('use auxiliary/scanner/http/http_version')

        assert con.read() == {'data': '', 'prompt': 'msf auxiliary(scanner/http/http_version) > ', 'busy': False}
        assert MetasploitMCP.MSF_PROMPT_RE.search(con.prompt.encode())

    @pytest.mark.parametrize("module_type, name, expected", [
        ("auxiliary", "scanner/http/http_version", "auxiliary/scanner/http/http_version"),
        ("auxiliary", "auxiliary/scanner/http/http_version", "auxiliary/scanner/http/http_version"),
        ("exploit", "windows/smb/ms17_010_eternalblue", "exploit/windows/smb/ms17_010_eternalblue"),
        ("post", "multi/gather/hashdump", "post/multi/gather/hashdump"),  # already typed
        ("auxiliary", "mymodule", "auxiliary/mymodule"),  # base name
    ])
    def test_resolve_module_path(self, module_type, name, expected):
        assert _resolve_module_path(module_type, name) == expected

    @pytest.mark.parametrize("value, expected", [
        (5000, "5000"), (True, "true"), (False, "false"),
        ("plain", "plain"), ("with space", "'with space'"), ('q"uote', "'q\"uote'"),
    ])
    def test_format_option_value(self, value, expected):
        assert _format_option_value(value) == expected

    def test_normalize_payload_spec(self):
        assert _normalize_payload_spec("windows/x64/meterpreter/reverse_tcp") == ("windows/x64/meterpreter/reverse_tcp", {})
        assert _normalize_payload_spec({"name": "payload/x", "options": {"LPORT": 4444}}) == ("payload/x", {"LPORT": 4444})
        assert _normalize_payload_spec({"name": "payload/x"}) == ("payload/x", {})
        assert _normalize_payload_spec({"options": {}}) == (None, {})
        assert _normalize_payload_spec(None) == (None, {})

    def test_build_setup_commands_includes_payload_and_its_options(self):
        commands = _build_setup_commands(
            "exploit/multi/handler", {"LHOST": "0.0.0.0"},
            {"name": "payload/windows/meterpreter/reverse_tcp", "options": {"LPORT": 4444, "EXITFUNC": "thread"}},
        )

        assert commands == [
            "use exploit/multi/handler",
            "set LHOST 0.0.0.0",
            "set PAYLOAD windows/meterpreter/reverse_tcp",  # type prefix stripped
            "set LPORT 4444",
            "set EXITFUNC thread",
        ]


class TestExecuteModuleConsole:
    @pytest.mark.asyncio
    async def test_runs_setup_then_command_and_destroys_console(self, client_with_console):
        client, consoles = client_with_console
        client.responses = {"run": "[+] 127.0.0.1:5000 SimpleHTTP/0.6 Python/3.14.10\n[*] Auxiliary module execution completed"}

        result = await _execute_module_console(
            "auxiliary", "scanner/http/http_version", {"RHOSTS": "127.0.0.1", "RPORT": 5000}, "run")

        assert result["status"] == "success"
        assert "[+] 127.0.0.1:5000" in result["module_output"]
        assert result["module"] == "auxiliary/scanner/http/http_version"
        assert consoles[0].written == [
            "use auxiliary/scanner/http/http_version", "set RHOSTS 127.0.0.1", "set RPORT 5000", "run"]
        client.consoles.destroy.assert_called_once_with("console-1")

    @pytest.mark.asyncio
    async def test_setup_failure_returns_error_without_running(self, client_with_console):
        client, consoles = client_with_console
        client.responses = {"use auxiliary/nope/missing": "[-] Failed to load module: auxiliary/nope/missing"}

        result = await _execute_module_console("auxiliary", "nope/missing", {"RHOSTS": "127.0.0.1"}, "run")

        assert result["status"] == "error"
        assert result["message"].startswith("Error during setup command 'use auxiliary/nope/missing'")
        assert "run" not in consoles[0].written
        client.consoles.destroy.assert_called_once_with("console-1")


class TestBackgroundJobs:
    @pytest.mark.asyncio
    async def test_start_read_and_stop_lifecycle(self, client_with_console):
        client, consoles = client_with_console
        client.responses = {"run -j": JOB_STARTED}
        client.jobs.list = {"7": {"name": "Auxiliary: scanner/portscan/tcp"}}

        started = await start_module_job("auxiliary", "scanner/portscan/tcp", SCAN_OPTIONS)

        assert started["status"] == "success"
        assert started["job_id"] == 7
        assert started["module"] == "auxiliary/scanner/portscan/tcp"
        assert "background job 7" in started["initial_output"]
        assert consoles[0].written == SCAN_SETUP + ["run -j"]
        client.consoles.destroy.assert_not_called()  # the console must stay alive for reading

        consoles[0].pending = "[+] 127.0.0.1 - 127.0.0.1:22 - TCP OPEN\n"
        first = await read_job_output(7)
        second = await read_job_output(7)

        assert first["running"] is True
        assert "TCP OPEN" in first["new_output"]
        assert first["output"] == started["initial_output"] + "[+] 127.0.0.1 - 127.0.0.1:22 - TCP OPEN\n"
        assert second["new_output"] == "" and second["output"] == first["output"]

        client.jobs.list = Mock(side_effect=[{"7": {}}, {}])  # present before stop, gone after
        stopped = await stop_job(7)

        assert stopped["status"] == "success"
        client.consoles.destroy.assert_called_once_with("console-1")
        assert MetasploitMCP._bg_jobs == {}
        assert (await read_job_output(7))["status"] == "error"

    @pytest.mark.asyncio
    async def test_read_output_can_wait_for_new_data(self, client_with_console):
        client, consoles = client_with_console
        client.responses = {"run -j": JOB_STARTED}
        client.jobs.list = {"7": {}}
        await start_module_job("auxiliary", "scanner/portscan/tcp", SCAN_OPTIONS)

        result = await read_job_output(7, wait_seconds=0.3)

        assert result["new_output"] == ""  # nothing arrived within the wait

    @pytest.mark.asyncio
    async def test_stopping_a_job_that_already_finished_releases_its_console(self, client_with_console):
        client, consoles = client_with_console
        client.responses = {"run -j": JOB_STARTED}
        client.jobs.list = {"7": {}}
        await start_module_job("auxiliary", "scanner/portscan/tcp", SCAN_OPTIONS)

        client.jobs.list = {}  # finished on its own in the meantime
        stopped = await stop_job(7)

        assert stopped["status"] == "success"
        assert "already finished" in stopped["message"]
        assert stopped["job_name"] == "auxiliary/scanner/portscan/tcp"
        client.consoles.destroy.assert_called_once_with("console-1")
        assert MetasploitMCP._bg_jobs == {}

    @pytest.mark.asyncio
    async def test_read_output_of_unknown_job_lists_known_jobs(self, client_with_console):
        client, _ = client_with_console
        client.responses = {"run -j": JOB_STARTED}
        client.jobs.list = {"7": {}}
        await start_module_job("auxiliary", "scanner/portscan/tcp", SCAN_OPTIONS)

        result = await read_job_output(999)

        assert result["status"] == "error"
        assert "No console-backed job 999" in result["message"]
        assert "'7'" in result["message"].split("Known jobs:")[1]  # lists the jobs it does know

    @pytest.mark.asyncio
    async def test_module_that_leaves_nothing_running_reports_completed(self, client_with_console):
        client, _ = client_with_console
        client.responses = {"run -j": "[*] Auxiliary module execution completed"}  # no job id, nothing listed
        client.jobs.list = {}

        result = await start_module_job("auxiliary", "scanner/http/http_version", {"RHOSTS": "127.0.0.1"})

        assert result["status"] == "completed"
        assert "finished or failed immediately" in result["message"]
        client.consoles.destroy.assert_called_once_with("console-1")
        assert MetasploitMCP._bg_jobs == {}

    @pytest.mark.asyncio
    async def test_job_id_falls_back_to_the_new_entry_in_jobs_list(self, client_with_console):
        client, _ = client_with_console
        client.responses = {"run -j": "[*] Something odd, no id echoed"}
        client.jobs.list = Mock(side_effect=[{}, {"9": {}}])  # before launch: nothing; after: job 9

        result = await start_module_job("auxiliary", "scanner/portscan/tcp", SCAN_OPTIONS)

        assert result["status"] == "success"
        assert result["job_id"] == 9

    @pytest.mark.asyncio
    async def test_exploits_are_launched_with_exploit_j(self, client_with_console):
        client, consoles = client_with_console
        client.responses = {"exploit -j": "[*] Exploit running as background job 5."}
        client.jobs.list = {"5": {}}

        result = await start_module_job("exploit", "multi/handler", {"LHOST": "0.0.0.0"},
                                        {"name": "payload/windows/meterpreter/reverse_tcp", "options": {"LPORT": 4444}})

        assert result["job_id"] == 5
        assert consoles[0].written == [
            "use exploit/multi/handler", "set LHOST 0.0.0.0",
            "set PAYLOAD windows/meterpreter/reverse_tcp", "set LPORT 4444", "exploit -j",
        ]

    @pytest.mark.asyncio
    async def test_oldest_job_is_evicted_beyond_the_limit(self, client_with_console):
        client, consoles = client_with_console
        client.responses = {"run -j": JOB_STARTED}
        client.jobs.list = {"7": {}}
        with patch('MetasploitMCP.BG_JOB_MAX', 1):
            await start_module_job("auxiliary", "scanner/portscan/tcp", SCAN_OPTIONS)
            client.jobs.list = {"8": {}}
            client.responses = {"run -j": "[*] Auxiliary module running as background job 8.\n"}
            await start_module_job("auxiliary", "scanner/http/title", {"RHOSTS": "127.0.0.1"})

        assert sorted(MetasploitMCP._bg_jobs) == ["8"]
        client.consoles.destroy.assert_called_once_with("console-1")  # the first job's console

    @pytest.mark.asyncio
    async def test_rejects_unsupported_module_type(self):
        result = await start_module_job("weaponized", "x")

        assert result["status"] == "error"
        assert "Unsupported module_type" in result["message"]
