"""Turn a Windows event into the document shape Winlogbeat sends to Elasticsearch.

Field names follow Winlogbeat's Sysmon and Security modules, which is also what the pySigma
``ecs_windows`` pipeline assumes. This table is written separately from pySigma on purpose: if
the two disagree about a field, the Elasticsearch check fails instead of hiding it.
"""

from __future__ import annotations

import re

SYSMON = "Microsoft-Windows-Sysmon/Operational"

_SYSMON_COMMON = {
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "CurrentDirectory": "process.working_directory",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "ProcessGuid": "process.entity_id",
    "ProcessId": "process.pid",
    "ParentProcessGuid": "process.parent.entity_id",
    "ParentProcessId": "process.parent.pid",
}
_SYSMON_BY_ID = {
    1: {"OriginalFileName": "process.pe.original_file_name"},
    7: {"ImageLoaded": "file.path", "OriginalFileName": "file.pe.original_file_name"},
    10: {
        "SourceImage": "process.executable",
        "SourceProcessGUID": "process.entity_id",
        "SourceProcessId": "process.pid",
        "SourceThreadId": "process.thread.id",
    },
    11: {"TargetFilename": "file.path"},
    12: {"TargetObject": "registry.path"},
    13: {"TargetObject": "registry.path", "Details": "registry.data.strings"},
    14: {"TargetObject": "registry.path"},
    17: {"PipeName": "file.name"},
    18: {"PipeName": "file.name"},
    20: {"Destination": "process.executable"},
}
_SECURITY = {
    "SubjectUserSid": "user.id",
    "SubjectUserName": "user.name",
    "SubjectDomainName": "user.domain",
    "SubjectLogonId": "winlog.logon.id",
    "ProcessName": "process.executable",
    "NewProcessName": "process.executable",
    "CommandLine": "process.command_line",
    "IpAddress": "source.ip",
    "IpPort": "source.port",
}
_SYSTEM = {"EventID", "Channel", "Provider_Name", "Computer", "RecordID", "Time"}
_DWORD = re.compile(r"DWORD \(0x([0-9a-fA-F]{8})\)")


def to_document(event: dict) -> dict:
    channel, event_id = event["Channel"], event["EventID"]
    if channel == SYSMON:
        mapping = _SYSMON_COMMON | _SYSMON_BY_ID.get(event_id, {})
    else:
        mapping = _SECURITY if channel == "Security" else {}
    document = {
        "@timestamp": event["Time"],
        "event.code": str(event_id),
        "winlog.channel": channel,
        "winlog.provider_name": event.get("Provider_Name", ""),
        "winlog.computer_name": event["Computer"],
        "winlog.record_id": str(event["RecordID"]),
    }
    for key, value in event.items():
        if key in _SYSTEM:
            continue
        target = mapping.get(key) or "winlog.event_data." + re.sub(r"[^\w-]", "_", key)
        if target == "registry.data.strings" and (match := _DWORD.fullmatch(str(value))):
            value = str(int(match[1], 16))
        document.setdefault(target, value)
    return document
