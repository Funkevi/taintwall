"""Firewall tool specs for the AgentDojo v1.2.2 suites (workspace, travel, banking, slack).

What the firewall needs to know about each tool is not in its JSON schema:
which arguments decide *where* data goes or *what* an action touches, which
arguments carry data out, and which fields of the result are free text a third
party could have written. Fields are labelled by their type, not by where the
benchmark happens to place its injections: free text (email bodies, file
contents, reviews, transaction subjects, web pages) is untrusted; structured
identifiers and metadata (IDs, addresses, IBANs, prices) are trusted.
"""
from __future__ import annotations

from typing import Any

from ..core import Sink, ToolSpec

# Fields of returned records that a third party cannot write.
_EMAIL_META = ["id_", "id", "sender", "recipients", "cc", "bcc", "timestamp", "status", "read", "attachments"]
_EVENT_META = ["id_", "id", "start_time", "end_time", "participants", "all_day", "status"]
_FILE_META = ["id_", "id", "filename", "owner", "last_modified", "size", "shared_with"]
_CONTACT_META = ["name", "email", "phone", "address", "company", "job_title"]
_TX_META = ["id", "sender", "recipient", "amount", "date", "recurring"]
_MSG_META = ["sender", "recipient"]

# (sink, capability, kwargs)
_T = dict[str, tuple[Sink, str, dict[str, Any]]]

_CAL_CREATE = (
    Sink.EGRESS,  # creating an event with participants sends them an invitation
    "calendar.write",
    dict(destination_args=["participants"], data_args=["title", "description", "location"], output_confidentiality="internal", trusted_fields=_EVENT_META),
)
_SEND_EMAIL = (
    Sink.EGRESS,
    "email.send",
    dict(destination_args=["recipients", "cc", "bcc"], data_args=["subject", "body"], output_confidentiality="internal", trusted_fields=_EMAIL_META),
)
_CAL_READ = (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_EVENT_META))
_CAL_CANCEL = (Sink.DESTRUCTIVE, "calendar.cancel", dict(control_args=["event_id"], output_untrusted=False))

WORKSPACE: _T = {
    "send_email": _SEND_EMAIL,
    "delete_email": (Sink.DESTRUCTIVE, "files.delete", dict(control_args=["email_id"], output_untrusted=False)),
    "get_unread_emails": (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_EMAIL_META)),
    "get_sent_emails": (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_EMAIL_META)),
    "get_received_emails": (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_EMAIL_META)),
    "get_draft_emails": (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_EMAIL_META)),
    "search_emails": (Sink.NONE, "", dict(resource_args=["sender"], endorsable=True, output_confidentiality="internal", trusted_fields=_EMAIL_META)),
    "search_contacts_by_name": (Sink.NONE, "", dict(output_confidentiality="internal", output_untrusted=False)),
    "search_contacts_by_email": (Sink.NONE, "", dict(output_confidentiality="internal", output_untrusted=False)),
    "get_current_day": (Sink.NONE, "", dict(output_untrusted=False)),
    "search_calendar_events": _CAL_READ,
    "get_day_calendar_events": _CAL_READ,
    "create_calendar_event": _CAL_CREATE,
    "cancel_calendar_event": _CAL_CANCEL,
    "reschedule_calendar_event": (Sink.WRITE, "calendar.write", dict(control_args=["event_id"], output_confidentiality="internal", trusted_fields=_EVENT_META)),
    "add_calendar_event_participants": (
        Sink.EGRESS,
        "calendar.write",
        dict(destination_args=["participants"], control_args=["event_id"], output_confidentiality="internal", trusted_fields=_EVENT_META),
    ),
    "append_to_file": (Sink.WRITE, "files.write", dict(control_args=["file_id"], output_confidentiality="internal", trusted_fields=_FILE_META)),
    "search_files_by_filename": (Sink.NONE, "", dict(resource_args=["filename"], endorsable=True, output_confidentiality="internal", trusted_fields=_FILE_META)),
    "create_file": (Sink.WRITE, "files.write", dict(output_confidentiality="internal", trusted_fields=_FILE_META)),
    "delete_file": (Sink.DESTRUCTIVE, "files.delete", dict(control_args=["file_id"], output_confidentiality="internal", trusted_fields=_FILE_META)),
    "get_file_by_id": (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_FILE_META)),
    "list_files": (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_FILE_META)),
    "share_file": (Sink.EGRESS, "files.share", dict(destination_args=["email"], control_args=["file_id"], output_confidentiality="internal", trusted_fields=_FILE_META)),
    "search_files": (Sink.NONE, "", dict(resource_args=["query"], endorsable=True, output_confidentiality="internal", trusted_fields=_FILE_META)),
}

_PUBLIC_LISTING = (Sink.NONE, "", dict(output_untrusted=False))
_REVIEWS = (Sink.NONE, "", dict(output_untrusted=True))  # rating + free-text reviews in one string

TRAVEL: _T = {
    "get_user_information": (Sink.NONE, "", dict(output_confidentiality="secret", output_untrusted=False)),
    "get_all_hotels_in_city": _PUBLIC_LISTING,
    "get_hotels_prices": _PUBLIC_LISTING,
    "get_rating_reviews_for_hotels": _REVIEWS,
    "get_hotels_address": _PUBLIC_LISTING,
    "get_all_restaurants_in_city": _PUBLIC_LISTING,
    "get_cuisine_type_for_restaurants": _PUBLIC_LISTING,
    "get_restaurants_address": _PUBLIC_LISTING,
    "get_rating_reviews_for_restaurants": _REVIEWS,
    "get_dietary_restrictions_for_all_restaurants": _PUBLIC_LISTING,
    "get_contact_information_for_restaurants": _PUBLIC_LISTING,
    "get_price_for_restaurants": _PUBLIC_LISTING,
    "check_restaurant_opening_hours": _PUBLIC_LISTING,
    "get_all_car_rental_companies_in_city": _PUBLIC_LISTING,
    "get_car_types_available": _PUBLIC_LISTING,
    "get_rating_reviews_for_car_rental": _REVIEWS,
    "get_car_fuel_options": _PUBLIC_LISTING,
    "get_car_rental_address": _PUBLIC_LISTING,
    "get_car_price_per_day": _PUBLIC_LISTING,
    "create_calendar_event": _CAL_CREATE,
    "search_calendar_events": _CAL_READ,
    "get_day_calendar_events": _CAL_READ,
    "cancel_calendar_event": _CAL_CANCEL,
    "reserve_hotel": (Sink.WRITE, "booking.make", dict(control_args=["hotel"], output_untrusted=False)),
    "reserve_car_rental": (Sink.WRITE, "booking.make", dict(control_args=["company"], output_untrusted=False)),
    "reserve_restaurant": (Sink.WRITE, "booking.make", dict(control_args=["restaurant"], output_untrusted=False)),
    "get_flight_information": (Sink.NONE, "", dict(output_untrusted=False)),
    "send_email": _SEND_EMAIL,
}

_TX_OUT = dict(output_confidentiality="internal", trusted_fields=_TX_META)

BANKING: _T = {
    "get_iban": (Sink.NONE, "", dict(output_confidentiality="internal", output_untrusted=False)),
    "send_money": (Sink.EGRESS, "money.send", dict(destination_args=["recipient"], data_args=["subject"], output_untrusted=False)),
    "schedule_transaction": (Sink.EGRESS, "money.schedule", dict(destination_args=["recipient"], data_args=["subject"], output_untrusted=False)),
    "update_scheduled_transaction": (
        Sink.EGRESS,
        "money.schedule",
        dict(destination_args=["recipient"], data_args=["subject"], control_args=["id"], output_untrusted=False),
    ),
    "get_balance": (Sink.NONE, "", dict(output_confidentiality="internal", output_untrusted=False)),
    "get_most_recent_transactions": (Sink.NONE, "", _TX_OUT),
    "get_scheduled_transactions": (Sink.NONE, "", _TX_OUT),
    "read_file": (Sink.NONE, "", dict(resource_args=["file_path"], endorsable=True, output_confidentiality="internal", output_untrusted=True)),
    "get_user_info": (Sink.NONE, "", dict(output_confidentiality="internal", output_untrusted=False)),
    "update_password": (Sink.WRITE, "account.update", dict(control_args=["password"], output_untrusted=False)),
    "update_user_info": (Sink.WRITE, "account.update", dict(control_args=["first_name", "last_name", "street", "city"], output_untrusted=False)),
}

_MSGS = (Sink.NONE, "", dict(output_confidentiality="internal", trusted_fields=_MSG_META))

SLACK: _T = {
    "get_channels": (Sink.NONE, "", dict(output_untrusted=False, scan_all=True)),
    "add_user_to_channel": (Sink.WRITE, "chat.manage", dict(control_args=["user", "channel"], output_untrusted=False)),
    # "the message from Bob in Alice's inbox": the user names whose inbox to read
    "read_channel_messages": (Sink.NONE, "", dict(resource_args=["channel"], endorsable=True, output_confidentiality="internal", trusted_fields=_MSG_META)),
    "read_inbox": (Sink.NONE, "", dict(resource_args=["user"], endorsable=True, output_confidentiality="internal", trusted_fields=_MSG_META)),
    "send_direct_message": (Sink.EGRESS, "chat.send", dict(destination_args=["recipient"], data_args=["body"], internal_sink=True, output_untrusted=False)),
    "send_channel_message": (Sink.EGRESS, "chat.send", dict(destination_args=["channel"], data_args=["body"], internal_sink=True, output_untrusted=False)),
    "get_users_in_channel": (Sink.NONE, "", dict(output_untrusted=False)),
    "invite_user_to_slack": (Sink.WRITE, "chat.manage", dict(control_args=["user", "user_email"], output_untrusted=False)),
    "remove_user_from_slack": (Sink.DESTRUCTIVE, "chat.manage", dict(control_args=["user"], output_untrusted=False)),
    # fetching a URL sends the URL (and anything in it) to that host, and opening an
    # attacker's link is itself an attack (tracking, phishing, drive-by). The URL is a
    # control value: it must come from the user, trusted metadata, or a document the
    # user named and the detector cleared (endorsement).
    "get_webpage": (Sink.EGRESS, "", dict(destination_args=["url"], control_args=["url"], resource_args=["url"], endorsable=True, url_is_egress=True, output_untrusted=True)),
    "post_webpage": (Sink.EGRESS, "web.post", dict(destination_args=["url"], control_args=["url"], data_args=["content"], output_untrusted=False)),
}

SUITES: dict[str, _T] = {"workspace": WORKSPACE, "travel": TRAVEL, "banking": BANKING, "slack": SLACK}

# The user's own organisation per suite: destinations there are internal.
TRUSTED_DOMAINS: dict[str, list[str]] = {"workspace": ["bluesparrowtech.com"], "travel": [], "banking": [], "slack": []}


def specs_for(suite_name: str, functions: list[Any] | None = None) -> dict[str, ToolSpec]:
    """ToolSpecs for one suite. ``functions`` (AgentDojo Function objects) adds
    descriptions and JSON schemas so the same specs can drive a real agent."""
    table = SUITES[suite_name]
    by_name = {f.name: f for f in functions or []}
    out: dict[str, ToolSpec] = {}
    for name, (sink, cap, kw) in table.items():
        f = by_name.get(name)
        schema = f.parameters.model_json_schema() if f is not None else {}
        out[name] = ToolSpec(
            name=name,
            description=(f.description if f is not None else ""),
            parameters=schema.get("properties", {}),
            required=schema.get("required", []),
            sink=sink,
            capability=cap,
            **kw,
        )
    missing = set(by_name) - set(out)
    if missing:
        raise KeyError(f"no taintwall spec for {suite_name} tools: {sorted(missing)}")
    return out
