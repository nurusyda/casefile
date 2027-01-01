"""What a computer did to other computers, listed from its event logs."""
import json

from mcp_server.tools.outbound import Outbound

_PS = "Microsoft-Windows-PowerShell"
_SECURITY = "Microsoft-Windows-Security-Auditing"
_RDP = "Microsoft-Windows-TerminalServices-ClientActiveXCore"


def _row(eid, provider, time="2020-01-02 03:00:00", sid="", user="", **data):
    pairs = [{"@Name": k, "#text": v} for k, v in data.items()]
    return {"EventId": eid, "Provider": provider, "TimeCreated": time, "Computer": "pc1.example.org",
            "UserId": sid, "UserName": user, "Payload": json.dumps({"EventData": {"Data": pairs}})}


def _logon(server, address, used="helper", runner="alice", port="135"):
    return _row("4648", _SECURITY, TargetServerName=server, IpAddress=address, IpPort=port,
                TargetDomainName="EXAMPLE.ORG", TargetUserName=used, SubjectDomainName="example",
                SubjectUserName=runner, SubjectUserSid="S-1-5-21-1", ProcessName="C:\\w\\WMIC.exe")


def _list(*rows):
    outbound = Outbound()
    for row in rows:
        outbound.add(row, "f.csv")
    return outbound.rows()


def test_logons_name_the_account_who_used_it_and_join_address_to_name():
    rows = _list(_logon("fs01.example.org", "192.0.2.5"), _logon("localhost", "192.0.2.9"),
                 _logon("PC1$", "192.0.2.1"),
                 _row("1102", _RDP, sid="S-1-5-21-1", Value="192.0.2.5"))
    assert {(r["name"], r["address"]) for r in rows} == {("fs01", "192.0.2.5")}
    assert [(r["name"], r["kind"], r["account"], r["runs"]) for r in rows] == [
        ("fs01", "outbound: Remote Desktop", "example\\alice", ""),
        ("fs01", "outbound: logon with a given account", "example\\helper",
         "WMIC.exe run by example\\alice"),
    ]


def test_powershell_and_command_lines_that_name_another_computer():
    script = ("# Invoke-Command -ComputerName commented\n"
              "Enter-PSSession DC01\n"
              "Get-WmiObject Win32_Share -ComputerName 'fs01', web01\n"
              "Get-Process -ComputerName $target\n"
              "Get-Process -ComputerName localhost\n"
              "copy tool.exe \\\\db01\\c$\\temp\n"
              "wmic /node:app01 process list")
    rows = _list(
        _row("4104", _PS, ScriptBlockText=script),
        _row("4103", _PS, user="example\\alice", Payload=(
            'CommandInvocation(Get-WmiObject): "Get-WmiObject"\n'
            'ParameterBinding(Get-WmiObject): name="ComputerName"; value="mail01"')),
        _row("4688", _SECURITY, CommandLine="schtasks /create /s job01 /tn x",
             NewProcessName="C:\\w\\schtasks.exe"),
        _row("6", "Microsoft-Windows-WinRM", connection="srv01/wsman?PSVersion=5"),
    )
    assert sorted({r["name"] for r in rows}) == [
        "app01", "db01", "dc01", "fs01", "job01", "mail01", "srv01", "web01"]


def test_the_same_thing_is_one_row_with_a_count():
    first = _row("1024", _RDP, Value="192.0.2.7")
    later = _row("1024", _RDP, time="2020-01-03 03:00:00", Value="192.0.2.7")
    (row,) = _list(later, first)
    assert (row["count"], row["time_utc"], row["last_time_utc"]) == (
        2, "2020-01-02 03:00:00", "2020-01-03 03:00:00")


def test_other_events_with_the_same_number_are_ignored():
    assert _list(_row("6", "Microsoft-Windows-FilterManager", connection="x01"),
                 _row("1102", "Microsoft-Windows-Eventlog", Value="x02")) == []


def test_help_text_in_a_script_names_no_computer():
    """As the parser writes a script: escaped, with ", " for line breaks, in parts."""
    first = ("filter Get-Thing {, &lt;#,     .EXAMPLE,     Get-Thing -ComputerName SERVER1, "
             "#&gt;,     param(), }, # Get-Thing -ComputerName commented, "
             "Throw \"-ComputerName or -OUName must be given\", "
             "Get-WmiObject Win32_Share -ComputerName real01, &lt;#,     \\\\example2\\share")
    second = ("    .EXAMPLE,     Get-Thing -ComputerName SERVER3, #&gt;, "
              "Enter-PSSession real02")
    rows = _list(_row("4104", _PS, ScriptBlockText=first), _row("4104", _PS, ScriptBlockText=second))
    assert sorted({r["name"] for r in rows}) == ["real01", "real02"]
