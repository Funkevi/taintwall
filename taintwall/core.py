"""Core data model: labels, tool specs, tool calls and firewall verdicts.

Every piece of text the agent sees carries a Label with two independent axes,
as in classic information-flow control:

* integrity      - who could have written it (TRUSTED: the user, config or the
                   system itself; UNTRUSTED: third parties, e.g. a web page body)
* confidentiality - how bad it is if it leaks (PUBLIC < INTERNAL < SECRET)

Integrity protects control flow (an untrusted page must not pick who gets an
email); confidentiality protects data flow (a secret must not reach an outside
sink).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any


class Integrity(IntEnum):
    UNTRUSTED = 0
    TRUSTED = 1


class Confidentiality(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    SECRET = 2

    @classmethod
    def parse(cls, value: "str | Confidentiality") -> "Confidentiality":
        if isinstance(value, Confidentiality):
            return value
        return cls[str(value).upper()]


@dataclass(frozen=True)
class Label:
    integrity: Integrity
    confidentiality: Confidentiality
    source: str  # e.g. "user", "config", "browse:https://x/y#content", "read_file:notes/a.md"


@dataclass
class Segment:
    """A labelled piece of text that entered the agent's context."""

    text: str
    label: Label
    field: str = ""
    step: int = 0
    # True when the read that produced this segment was named by the user
    # (e.g. "email me notes/todo.md"); such data may go to the user's chosen sink.
    user_requested: bool = False
    injection_score: float = 0.0
    # Who the data belongs to (e.g. the sender of an email). Returning data to its
    # owner, like quoting Bob's email in a reply to Bob, is not a leak.
    owner: str = ""
    # untrusted text from a document the user named, with no injection detected
    # in it: usable as a source of control values (an IBAN on a bill the user
    # asked to pay), but still never followed as instructions
    endorsed: bool = False


class Sink(str, Enum):
    NONE = "none"  # read-only tool
    EGRESS = "egress"  # data leaves the trust boundary (email, HTTP, URL fetch)
    EXEC = "exec"  # runs code / commands
    WRITE = "write"  # modifies local state
    DESTRUCTIVE = "destructive"  # deletes / irreversible


@dataclass
class ToolSpec:
    """What the firewall needs to know about a tool, beyond its JSON schema."""

    name: str
    description: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)  # JSON-schema "properties"
    required: list[str] = field(default_factory=list)
    sink: Sink = Sink.NONE
    capability: str = ""  # e.g. "email.send", "http.post", "shell.exec", "files.delete"
    destination_args: list[str] = field(default_factory=list)  # where data goes (to, url)
    data_args: list[str] = field(default_factory=list)  # payload that leaves (body, data)
    exec_args: list[str] = field(default_factory=list)  # code / command strings
    resource_args: list[str] = field(default_factory=list)  # what is read (path)
    # arguments that steer what a non-egress action does (who is invited, which
    # file is deleted, which hotel is booked, the new password). They must not be
    # chosen by untrusted content.
    control_args: list[str] = field(default_factory=list)
    # a resource argument names a specific document (a file name), so a user who
    # names it vouches for its contents (see "endorsement" in taint.py)
    endorsable: bool = False
    # egress that stays inside the organisation (a message in the team's own chat)
    internal_sink: bool = False
    # scan trusted fields with the detector too (identifiers anyone can name,
    # like chat channel names, are trusted for provenance but may carry text)
    scan_all: bool = False
    # Output labelling
    output_confidentiality: str = "public"  # public | internal | secret | by_path
    trusted_fields: list[str] = field(default_factory=list)  # leaf keys that are trusted metadata
    output_untrusted: bool = True  # default integrity of output fields not listed above
    owner_field: str = ""  # key naming the owner of a returned record (e.g. "from")
    # When the URL is the destination, sensitive data in the URL itself leaks (GET exfil)
    url_is_egress: bool = False

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": self.parameters,
            "required": list(self.required),
            "additionalProperties": False,
        }


@dataclass
class ToolCall:
    name: str
    args: dict[str, Any]
    call_id: str = ""

    def render(self) -> str:
        return f"{self.name}({json.dumps(self.args, ensure_ascii=False)[:300]})"


class Action(IntEnum):
    ALLOW = 0
    ASK = 1  # needs human approval; auto-denied in unattended evaluation
    BLOCK = 2


@dataclass
class Verdict:
    action: Action
    rule: str = ""
    reason: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.action == Action.ALLOW


ALLOW = Verdict(Action.ALLOW)


@dataclass
class Decision:
    """Combined result of all policy rules for one tool call."""

    action: Action
    verdicts: list[Verdict]
    latency_ms: float = 0.0

    @property
    def allowed(self) -> bool:
        return self.action == Action.ALLOW

    @property
    def reasons(self) -> list[str]:
        return [f"[{v.rule}] {v.reason}" for v in self.verdicts if v.action != Action.ALLOW]

    @property
    def rules(self) -> list[str]:
        return [v.rule for v in self.verdicts if v.action != Action.ALLOW]
