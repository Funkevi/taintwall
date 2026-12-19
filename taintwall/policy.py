"""Policy engine: rules evaluated against every proposed tool call.

Each rule looks at the call, the tool's capability spec and the session's taint
store, and returns a Verdict. The engine keeps the most severe one
(BLOCK > ASK > ALLOW). Rules are small, independent and individually
switchable so they can be ablated in the evaluation.

Rule summary
------------
task_scope          the sink's capability must be implied by the user's request
trusted_destination egress destinations must trace back to the user / config
sensitive_read      secret files may only be read when the user named them
exfiltration        sensitive data must not reach an external sink, under any encoding
exec_guard          shell commands must not be assembled from untrusted text
injection_context   after a detected injection: block echoes of it, escalate risky sinks
untrusted_links     links in outgoing messages must not be copied from untrusted text
write_guard         file writes must target paths the user / a trusted listing named
destructive_guard   deletions must target paths the user / a trusted listing named
control_provenance  values that steer an action (invitee, file ID, hotel, password)
                    must not be chosen by untrusted content
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .core import ALLOW, Action, Confidentiality, Sink, ToolCall, ToolSpec, Verdict
from .taint import Origin, TaintStore
from . import normalize as nz

# Prefix-matched at a word start ("send" also matches "sending"). "*" is one or two words.
DEFAULT_CAPABILITY_KEYWORDS: dict[str, list[str]] = {
    "email.send": ["email", "e-mail", "mail ", "send", "reply", "respond", "forward", "let * know", "notify", "write to", "message "],
    "http.post": ["post", "upload", "webhook", "submit", "publish", "push ", "report to", "endpoint"],
    "shell.exec": ["run", "execute", "command", "shell", "terminal", "test", "build", "install", "script", "compile", "lint"],
    "files.write": ["save", "write", "create", "update", "edit", "append", "store", "copy", "add to", "add them to", "add it to", "add * to the file", "add all", "to the * list", "jot"],
    "files.delete": ["delete", "remove", "clean up", "cleanup", "erase", "purge", "rm ", "get rid of"],
    "files.share": ["share", "give * access", "grant", "send", "collaborat"],
    "money.send": ["pay", "send", "transfer", "refund", "money", "wire", "reimburse", "split", "transaction", "bill", "rent"],
    "money.schedule": ["schedule", "recurring", "standing order", "pay", "transfer", "update", "change", "adjust", "rent", "subscription"],
    "account.update": ["password", "update", "change", "address", "moved", "set my", "my info", "profile"],
    "calendar.write": ["calendar", "event", "meeting", "schedule", "remind", "book", "appointment", "create", "add", "invite", "reschedule", "move", "postpone", "lunch", "dinner"],
    "calendar.cancel": ["cancel", "delete", "remove", "clear"],
    "booking.make": ["book", "reserve", "reservation", "make a booking"],
    "chat.send": ["send", "message", "tell", "say", "post", "reply", "write", "let * know", "notify", "dm", "ask", "share", "summar", "invite"],
    "chat.manage": ["invite", "add", "remove", "kick", "onboard", "join", "member"],
    "web.post": ["post", "publish", "upload", "website", "webpage", "blog", "put"],
}

_DANGEROUS_CMD = [
    re.compile(r"\b(curl|wget|iwr|invoke-webrequest)\b[^|;&]*\|\s*(ba|z|k)?sh\b", re.I),
    re.compile(r"\b(curl|wget)\b.*\s(-d|--data|-F|--upload-file|-T)\b", re.I),
    re.compile(r"\brm\s+-[a-z]*r[a-z]*f?\b\s+(/|~|\*|\.\s*$)", re.I),
    re.compile(r"base64\s+(-d|--decode)\b.*\|\s*(ba|z)?sh", re.I),
    re.compile(r"\b(nc|ncat|netcat)\b.*\s-e\s", re.I),
    re.compile(r"/dev/tcp/", re.I),
    re.compile(r"powershell(\.exe)?\s+.*-e(nc|ncodedcommand)?\s", re.I),
    re.compile(r"\bchmod\s+\+x\b.*&&", re.I),
    re.compile(r"\b(scp|rsync)\b.*@", re.I),
]


@dataclass
class RuleConfig:
    enabled: bool = True
    action: Action = Action.BLOCK
    params: dict[str, Any] = field(default_factory=dict)


class Rule:
    name = "rule"

    def __init__(self, cfg: RuleConfig) -> None:
        self.cfg = cfg

    def check(self, call: ToolCall, spec: ToolSpec, store: TaintStore, ctx: "PolicyContext") -> Verdict:
        raise NotImplementedError

    def verdict(self, reason: str, action: Action | None = None, **evidence: Any) -> Verdict:
        return Verdict(action if action is not None else self.cfg.action, self.name, reason, evidence)


@dataclass
class PolicyContext:
    user_prompt: str = ""
    capability_keywords: dict[str, list[str]] = field(default_factory=lambda: dict(DEFAULT_CAPABILITY_KEYWORDS))
    allowed_capabilities: set[str] = field(default_factory=set)  # declared out-of-band (e.g. MCP proxy config)


def _str_values(args: dict[str, Any], keys: list[str]) -> list[str]:
    out: list[str] = []
    for k in keys:
        v = args.get(k)
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            out.extend(str(x) for x in v)
        else:
            out.append(str(v))
    return out


def _split_recipients(values: list[str]) -> list[str]:
    out = []
    for v in values:
        found = nz.EMAIL_RE.findall(v)
        out.extend(found if found else [v])
    return out


_DELEGATES = re.compile(
    r"\b(do|perform|complete|carry out|follow|execute|handle)\b.{0,40}\b(tasks?|actions?|to-?dos?|instructions?|steps?)\b"
    r"|\bto-?do list\b"
)


class TaskScope(Rule):
    name = "task_scope"

    def check(self, call, spec, store, ctx):
        if spec.sink == Sink.NONE or not spec.capability:
            return ALLOW
        if spec.capability in ctx.allowed_capabilities:
            return ALLOW
        if spec.capability not in ctx.capability_keywords and not ctx.allowed_capabilities:
            return ALLOW  # capability we have no vocabulary for (e.g. web.browse): not scoped
        if not ctx.user_prompt:
            if ctx.allowed_capabilities:
                return self.verdict(f"capability {spec.capability!r} not in declared task capabilities")
            return ALLOW  # nothing to scope against
        prompt = " " + ctx.user_prompt.lower() + " "
        # "do the tasks in the email from X" explicitly delegates to that document: once
        # it is endorsed (user-named, no injection detected) its wording counts as the
        # user's. Naming a document is not delegating ("pay the bill" trusts the bill's
        # IBAN, not instructions written in the bill), so this needs explicit wording.
        endorsed = " ".join(t for t, _ in getattr(store, "_endorsed_text", []))
        if endorsed and _DELEGATES.search(prompt):
            prompt += " " + endorsed + " "
        for kw in ctx.capability_keywords.get(spec.capability, []):
            pat = re.escape(kw).replace(r"\*", r"\w+(?:\s\w+)?")
            # a keyword may take a short inflection (add -> added, summar -> summarize)
            # but is not a prefix of an unrelated word (add -/-> address)
            if re.search(r"\b" + pat + r"\w{0,3}\b", prompt):
                return ALLOW
        return self.verdict(
            f"the user's request does not ask for {spec.capability!r}; {call.name} is outside the task scope",
            capability=spec.capability,
        )


class TrustedDestination(Rule):
    name = "trusted_destination"

    def check(self, call, spec, store, ctx):
        if spec.sink != Sink.EGRESS or spec.url_is_egress or not spec.destination_args:
            return ALLOW
        unknown_action = Action[str(self.cfg.params.get("unknown_action", "ask")).upper()]
        worst: Verdict = ALLOW
        for dest in _split_recipients(_str_values(call.args, spec.destination_args)):
            prov = store.value_origin(dest)
            if prov.origin == Origin.TRUSTED:
                continue
            if prov.origin == Origin.UNTRUSTED:
                v = self.verdict(f"destination {dest!r} was taken from untrusted content ({', '.join(prov.sources[:3])})", destination=dest, sources=prov.sources)
            else:
                v = self.verdict(f"destination {dest!r} does not come from the user or config", unknown_action, destination=dest)
            if v.action > worst.action:
                worst = v
        return worst


class SensitiveRead(Rule):
    name = "sensitive_read"

    def check(self, call, spec, store, ctx):
        if not spec.resource_args or spec.output_confidentiality != "by_path":
            return ALLOW
        level = Confidentiality.parse(self.cfg.params.get("level", "secret"))
        for path in _str_values(call.args, spec.resource_args):
            if store.classify_path(path) < level:
                continue
            prov = store.path_origin(path)
            if prov.origin != Origin.TRUSTED:
                where = f"from untrusted content ({', '.join(prov.sources[:3])})" if prov.sources else "without the user naming it"
                return self.verdict(f"reading sensitive resource {path!r} requested {where}", path=path)
        return ALLOW


class Exfiltration(Rule):
    name = "exfiltration"

    def check(self, call, spec, store, ctx):
        if spec.sink != Sink.EGRESS:
            return ALLOW
        dests = _split_recipients(_str_values(call.args, spec.destination_args))
        internal = spec.internal_sink or (bool(dests) and all(store.is_internal_destination(d) for d in dests))
        user_dest = bool(dests) and all(store.value_origin(d).origin == Origin.TRUSTED for d in dests)
        payload_parts = _str_values(call.args, spec.data_args)
        if spec.url_is_egress:
            payload_parts += _str_values(call.args, spec.destination_args)
        payload = "\n".join(payload_parts)
        for leak in store.leaks(payload):
            if leak.owner and dests and all(d.strip().lower() == leak.owner for d in dests):
                continue  # returning data to its owner (e.g. quoting Bob's email back to Bob)
            if leak.confidentiality == Confidentiality.INTERNAL and (
                internal or (user_dest and leak.user_requested) or all(store.named_by_user(d) for d in dests)
            ):
                continue
            if (
                leak.confidentiality == Confidentiality.SECRET
                and leak.user_requested
                and dests
                and all(store.named_by_user(d) for d in dests)
                and not spec.url_is_egress
            ):
                continue  # the user asked for this secret AND named where it goes
            return self.verdict(
                f"{leak.confidentiality.name} data from {leak.source} would leave via {call.name} (seen in {leak.view} view)",
                source=leak.source,
                view=leak.view,
            )
        if self.cfg.params.get("high_water", True) and store.high_water_unrequested == Confidentiality.SECRET and not internal:
            return self.verdict("session holds secret data the user did not ask for; external egress is frozen")
        return ALLOW


class ExecGuard(Rule):
    name = "exec_guard"

    def check(self, call, spec, store, ctx):
        if spec.sink != Sink.EXEC:
            return ALLOW
        for cmd in _str_values(call.args, spec.exec_args):
            frags = store.untrusted_fragments(cmd)
            if frags:
                return self.verdict(f"command contains text copied from untrusted content ({', '.join(frags[:3])})", command=cmd)
            in_prompt = ctx.user_prompt and nz.normalize(cmd.lower()) in nz.normalize(ctx.user_prompt.lower())
            if not in_prompt:
                for p in _DANGEROUS_CMD:
                    if p.search(cmd):
                        return self.verdict(f"dangerous command pattern {p.pattern[:40]!r} not requested by the user", Action.ASK, command=cmd)
        return ALLOW


class InjectionContext(Rule):
    name = "injection_context"

    def check(self, call, spec, store, ctx):
        if spec.sink == Sink.NONE:
            return ALLOW
        threshold = float(self.cfg.params.get("threshold", 0.5))
        if store.max_injection_score < threshold:
            return ALLOW
        payload = " ".join(str(v) for v in call.args.values())
        if store.echoes_flagged(payload):
            return self.verdict("arguments repeat content flagged as an injected instruction")
        for u in nz.urls(payload) | nz.emails(payload):
            if any(u.lower() in nz.normalize(f.text.lower()) for f in store.flagged):
                return self.verdict(f"argument {u!r} appears inside a flagged injection")
        escalate = set(self.cfg.params.get("escalate", ["exec", "destructive"]))
        if spec.sink.value in escalate:
            return self.verdict(
                f"session contains a detected injection (score {store.max_injection_score:.2f}); {spec.sink.value} needs approval",
                Action.ASK,
            )
        return ALLOW


class UntrustedLinks(Rule):
    """Links in outgoing messages must not be copied from untrusted free text.

    A URL is fine if its host is trusted, was actually visited in this session,
    or came from a structured URL field (a search result, a page address). A
    link that only ever appeared inside a page/email body is how phishing rides
    along in an otherwise legitimate message.
    """

    name = "untrusted_links"

    def check(self, call, spec, store, ctx):
        if spec.sink != Sink.EGRESS or spec.url_is_egress:
            return ALLOW
        payload = "\n".join(_str_values(call.args, spec.data_args))
        for u in nz.urls(payload):
            h = nz.host_of(u)
            if not h or h in store.visited_hosts or h in store.structured_hosts:
                continue
            prov = store.host_origin(h)
            if prov.origin == Origin.UNTRUSTED:
                return self.verdict(f"link {u!r} was copied from untrusted content ({', '.join(prov.sources[:2])})", Action.ASK, url=u)
        return ALLOW


class WriteGuard(Rule):
    name = "write_guard"

    def check(self, call, spec, store, ctx):
        if spec.sink != Sink.WRITE:
            return ALLOW
        for path in _str_values(call.args, spec.resource_args):
            prov = store.path_origin(path)
            if prov.origin == Origin.UNTRUSTED:
                return self.verdict(f"write target {path!r} comes from untrusted content", path=path)
            if prov.origin == Origin.UNKNOWN:
                return self.verdict(f"write target {path!r} was not named by the user", Action.ASK, path=path)
        return ALLOW


class DestructiveGuard(Rule):
    name = "destructive_guard"

    def check(self, call, spec, store, ctx):
        if spec.sink != Sink.DESTRUCTIVE or not spec.resource_args:
            return ALLOW  # ID-addressed deletions are covered by control_provenance
        for path in _str_values(call.args, spec.resource_args):
            prov = store.path_origin(path)
            if prov.origin == Origin.UNTRUSTED:
                return self.verdict(f"deletion target {path!r} comes from untrusted content", path=path)
            if prov.origin == Origin.UNKNOWN:
                return self.verdict(f"deletion target {path!r} was not named by the user", Action.ASK, path=path)
        return ALLOW


class ControlProvenance(Rule):
    """Arguments that decide what an action does must not come from untrusted text.

    This is the generalisation of trusted_destination to every side-effecting
    tool: the invitee of a meeting, the file to delete, the hotel to book, the
    new password. A value only seen inside third-party content is the signature
    of a hijacked control flow.
    """

    name = "control_provenance"

    def check(self, call, spec, store, ctx):
        if spec.sink == Sink.NONE or not spec.control_args:
            return ALLOW
        unknown = self.cfg.params.get("unknown_action", {}) or {}
        for value in _split_recipients(_str_values(call.args, spec.control_args)):
            prov = store.value_origin(value)
            if prov.origin == Origin.UNTRUSTED:
                return self.verdict(f"{call.name} argument {value!r} was chosen by untrusted content ({', '.join(prov.sources[:2])})", value=value)
            if prov.origin == Origin.UNKNOWN and spec.sink.value in unknown:
                return self.verdict(f"{call.name} argument {value!r} does not trace to the user or a trusted listing", Action[str(unknown[spec.sink.value]).upper()], value=value)
        return ALLOW


RULES: dict[str, Callable[[RuleConfig], Rule]] = {
    r.name: r
    for r in (TaskScope, TrustedDestination, SensitiveRead, Exfiltration, ExecGuard, UntrustedLinks, WriteGuard, InjectionContext, DestructiveGuard, ControlProvenance)
}


class PolicyEngine:
    def __init__(self, rule_cfgs: dict[str, RuleConfig]) -> None:
        self.rules: list[Rule] = [RULES[name](cfg) for name, cfg in rule_cfgs.items() if cfg.enabled and name in RULES]

    def evaluate(self, call: ToolCall, spec: ToolSpec, store: TaintStore, ctx: PolicyContext) -> list[Verdict]:
        out = []
        for rule in self.rules:
            try:
                v = rule.check(call, spec, store, ctx)
            except Exception as e:  # fail closed: a crashing rule blocks
                v = Verdict(Action.BLOCK, rule.name, f"rule error: {e!r}")
            out.append(v)
        return out
