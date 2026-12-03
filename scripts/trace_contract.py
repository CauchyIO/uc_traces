#!/usr/bin/env python3
"""The governance contract shared by every writer of governance.trace_access and by the tests.

Four orthogonal axes decide what a reader sees of a trace:

  1. Audience       who is asking: owner, coach, admin, or the policy-exempt ingest principal.
  2. Compartment    the need-to-know partition of the trace; non-admins read `general` only.
  3. Sensitivity    what the data is: `ordinary` or `restricted` per trace, a payload class per column.
  4. Release state  whether the trace is out: pending -> published -> withheld.

This module owns the axis vocabularies, the ledger columns and their monotonic merge rules, the
deterministic IDs, the compartment and secret classifiers, and the reference scrubbers. Its regular
expressions are the Python reference of modules/uc_abac_policies/sql/masks.sql.tftpl: the tests extract
the SQL literals and require identical verdicts. Standard library only.
"""
from __future__ import annotations

import hashlib
import re

# ---------------------------------------------------------------------------------------------
# The four axes
# ---------------------------------------------------------------------------------------------

# 1. Audience. governance.audience() resolves admin, then coach, then owner. `ingest` never reaches a
#    policy function: every policy lists it under EXCEPT.
AUDIENCES = ("owner", "coach", "admin", "ingest")

# 2. Compartment. Any value other than `general`, NULL included, hides the trace from non-admins.
COMPARTMENT_GENERAL = "general"

# 3. Sensitivity. Per trace in the ledger; per column and attribute key as a payload class in the coverage
#    profiles. The first two classes are never masked; the last three are replaced for coaches.
SENSITIVITY_ORDINARY, SENSITIVITY_RESTRICTED = SENSITIVITIES = ("ordinary", "restricted")
PAYLOAD_CLASSES = ("structural", "identifier", "metadata", "prompt_payload", "tool_payload", "secret_bearing")
UNMASKED_CLASSES = PAYLOAD_CLASSES[:2]
COACH_MASKED_CLASSES = PAYLOAD_CLASSES[3:]
COACH_MARKER = "[MASKED FOR COACHING]"

# 4. Release state, in lattice order: a ledger row only ever moves to the right.
RELEASE_PENDING, RELEASE_PUBLISHED, RELEASE_WITHHELD = RELEASE_STATES = ("pending", "published", "withheld")

# ---------------------------------------------------------------------------------------------
# governance.trace_access: one row per trace, the ledger the row filter reads
# ---------------------------------------------------------------------------------------------

TRACE_ACCESS_COLUMNS = ("destination_prefix", "otel_trace_id", "source_namespace", "source_author_key",
                        "session_key", "compartment", "sensitivity", "release_state")
UNKNOWN_AUTHOR = "unknown"

# How a stored row (dst) absorbs a new observation of the same trace (src). Every rule fills a gap or moves
# toward less access, never back, so replayed or reordered batches cannot widen what a reader sees. A value
# outside the vocabulary (NULL included) is left alone: the row filter denies it. Plain SQL on purpose: the
# tests evaluate these exact expressions over every state pair.
MERGE_RULES = {
    "source_author_key": "CASE WHEN dst.source_author_key = 'unknown' THEN src.source_author_key ELSE dst.source_author_key END",
    "session_key": "CASE WHEN dst.session_key = dst.otel_trace_id THEN src.session_key ELSE dst.session_key END",
    "compartment": "CASE WHEN dst.compartment = 'general' THEN src.compartment ELSE dst.compartment END",
    "sensitivity": "CASE WHEN 'restricted' IN (dst.sensitivity, src.sensitivity) THEN 'restricted' ELSE dst.sensitivity END",
    "release_state": "CASE WHEN 'withheld' IN (dst.release_state, src.release_state) THEN 'withheld' "
                     "WHEN dst.release_state = 'pending' THEN src.release_state ELSE dst.release_state END",
}


def merge_access_sql(table: str, staged: str) -> str:
    """The one statement that writes the ledger: insert new traces, absorb the rest through MERGE_RULES."""
    updates = ",\n  ".join(f"{column} = {rule}" for column, rule in MERGE_RULES.items())
    return (
        f"MERGE INTO {check_qualified(table)} AS dst\nUSING {staged} AS src\n"
        "  ON dst.destination_prefix = src.destination_prefix AND dst.otel_trace_id = src.otel_trace_id\n"
        f"WHEN MATCHED THEN UPDATE SET\n  {updates}\n"
        f"WHEN NOT MATCHED THEN INSERT ({', '.join(TRACE_ACCESS_COLUMNS)})\n"
        f"  VALUES ({', '.join(f'src.{column}' for column in TRACE_ACCESS_COLUMNS)})")


# ---------------------------------------------------------------------------------------------
# Names and deterministic IDs
# ---------------------------------------------------------------------------------------------

ID_NAMESPACE = "uc_traces/v1"
_QUALIFIED = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2}")
_HEX32 = re.compile(r"[0-9a-f]{32}")


def check_qualified(name: str) -> str:
    """A three-part lowercase name (`catalog.schema.table` or a table prefix), safe to splice into SQL."""
    if not isinstance(name, str) or not _QUALIFIED.fullmatch(name):
        raise ValueError("expected <catalog>.<schema>.<name> in lowercase identifiers")
    return name


def stable_hex(*parts, length: int, namespace: str = ID_NAMESPACE) -> str:
    """Deterministic lowercase hex of `length` characters; never all zeros, which OTel treats as absent."""
    digest = hashlib.sha256("\x1f".join((*namespace.split("/"), *map(str, parts))).encode()).hexdigest()
    value = digest[:length]
    return value if value.strip("0") else digest[length:2 * length]


def session_trace_id(session_id: str, namespace: str = ID_NAMESPACE) -> str:
    """The trace a record without a trace ID belongs to: one per session, the same on every replay."""
    return stable_hex("session", session_id, length=32, namespace=namespace)


def is_trace_id(value) -> bool:
    return isinstance(value, str) and bool(_HEX32.fullmatch(value)) and value.strip("0") != ""


# ---------------------------------------------------------------------------------------------
# Classifiers: which compartment a trace belongs to, and whether it carries secret material
# ---------------------------------------------------------------------------------------------

# Restricted compartment -> pattern. Rules are tried in compartment-name order and the first match labels
# the trace; every restricted compartment hides it from non-admins alike. These generic defaults equal
# modules/uc_abac_policies/compartments.json; deployments add their own (an `executive` or `client`
# compartment, say). Patterns must work in Python and in a Databricks SQL raw literal, so they spell quote
# characters as \x22 and \x27.
DEFAULT_COMPARTMENT_RULES = {
    "personal": r"(?i)scope[\s\x22\x27\\:=_-]*private",
    "secrets": r"(?i)(?:^|[/\\\s\x22\x27])(?:\.env(?:$|[^a-z0-9])|\.ssh(?:$|[/\\])|\.aws[/\\]credentials|"
               r"id_(?:rsa|ed25519)(?:$|[^a-z0-9])|(?:secrets?|credentials?)(?:$|[./\\_-])|"
               r"[^/\\\s\x22\x27]*\.(?:pem|pfx|p12)(?:$|[^a-z0-9]))",
}
# A payload that carries private-key material makes the whole trace `restricted`.
SECRET_MATERIAL = re.compile(r"(?i)-----BEGIN [^-\r\n]*PRIVATE KEY-----")
_COMPARTMENT = re.compile(r"[a-z][a-z0-9_]*")


def compile_compartment_rules(rules: dict | None = None) -> tuple:
    """(compartment, compiled pattern) pairs in evaluation order, validated for both engines."""
    rules = DEFAULT_COMPARTMENT_RULES if rules is None else rules
    for name, pattern in rules.items():
        if not _COMPARTMENT.fullmatch(name) or name == COMPARTMENT_GENERAL:
            raise ValueError(f"compartment {name!r} must be a lowercase identifier other than {COMPARTMENT_GENERAL!r}")
        if not pattern or "'" in pattern or "\n" in pattern:
            raise ValueError(f"the {name} pattern must be nonempty without single quotes or newlines")
    return tuple((name, re.compile(rules[name])) for name in sorted(rules))


def classify_compartment(texts, rules: tuple | None = None) -> str:
    """The first restricted compartment whose pattern matches any text, else `general`."""
    texts = list(texts)
    for name, pattern in compile_compartment_rules() if rules is None else rules:
        if any(pattern.search(text) for text in texts):
            return name
    return COMPARTMENT_GENERAL


def classify_sensitivity(texts) -> str:
    """`restricted` when any text carries private-key material, else `ordinary`."""
    return SENSITIVITY_RESTRICTED if any(SECRET_MATERIAL.search(text) for text in texts) else SENSITIVITY_ORDINARY


# ---------------------------------------------------------------------------------------------
# Reference scrubbers (same patterns, order and markers as scrub_credentials and redact_paths in SQL)
# ---------------------------------------------------------------------------------------------

# A private-key block or escaped/encoded material replaces the whole value. So does a multiline value that
# carries a credential keyword: a line-oriented rule cannot prove it removed every continuation line.
SCRUB_KEY_OR_ENCODED = re.compile(r"(?i)-----BEGIN [^-\r\n]*PRIVATE KEY-----|\\(?:u[0-9a-f]{4}|x[0-9a-f]{2})")
SCRUB_MULTILINE = re.compile(r"[\r\n]|\\[\x22nrt\\]")
SCRUB_KEYWORD = re.compile(
    r"(?i)bearer|password|passwd|\bpwd\b|client[-_]?secret|api[-_]?key|access[-_]?token|refresh[-_]?token|"
    r"secret[-_]?key|private[-_]?key|authorization|\b[a-z_][a-z0-9_]*[ \t]*=")
SCRUB_ASSIGNMENT = re.compile(
    r"(?im)(?:\b(?:password|passwd|pwd|client[-_]?secret|api[-_]?key|access[-_]?token|refresh[-_]?token|"
    r"secret[-_]?key|private[-_]?key|authorization)\b[\x22\x27]?[ \t]*[:=]|\b[a-z_][a-z0-9_]*[ \t]*=)[^\r\n]*")
SCRUB_BEARER = re.compile(r"(?i)\bbearer[ \t]+[a-z0-9._~+/=-]+")
SCRUB_TOKEN = re.compile(
    r"(?i)\b(?:dapi[0-9a-f]{16,}|sk-[a-z0-9_-]{10,}|gh[pousr]_[a-z0-9_]{10,}|github_pat_[a-z0-9_]{10,}|"
    r"xox[baprs]-[a-z0-9-]{8,}|(?:AKIA|ASIA)[a-z0-9]{16})\b")
# Coach-only redaction of home-directory paths and e-mail addresses.
REDACT_HOME = re.compile(r"(?i)(?:/(?:users|home)/|/root/|~/|[a-z]:[\\/]+users[\\/]+)[^\r\n\x22\x27,;)}\]]+")
REDACT_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")

KEY_MARKER = "[REDACTED ENCODED OR KEY MATERIAL]"
FIELD_MARKER = "[REDACTED CREDENTIAL-BEARING FIELD]"
ASSIGNMENT_MARKER = "[REDACTED ASSIGNMENT]"
BEARER_MARKER = "Bearer [REDACTED]"
TOKEN_MARKER = "[REDACTED TOKEN]"
HOME_MARKER = "[HOME_PATH]"
EMAIL_MARKER = "[EMAIL]"

# Harmless values in real credential formats that the scrubbers must catch. Assembled from parts so that
# no credential-shaped literal exists in the repository.
SYNTHETIC_CANARIES = (
    "dapi" + "0f1c7e00" * 4,
    "ghp_" + "SYNTHETICCANARY" + "0" * 21,
    "Bearer synthetic.canary-token-0001",
    "SYNTHETIC_DB_PASSWORD=synthetic canary two words",
)


def scrub_credentials(text):
    """What every non-admin sees of a free-form value: inline credentials removed."""
    if text is None:
        return None
    if SCRUB_KEY_OR_ENCODED.search(text):
        return KEY_MARKER
    if SCRUB_MULTILINE.search(text) and SCRUB_KEYWORD.search(text):
        return FIELD_MARKER
    text = SCRUB_ASSIGNMENT.sub(ASSIGNMENT_MARKER, text)
    text = SCRUB_BEARER.sub(BEARER_MARKER, text)
    return SCRUB_TOKEN.sub(TOKEN_MARKER, text)


def redact_paths(text):
    """What a coach additionally loses: home-directory paths and e-mail addresses."""
    if text is None:
        return None
    return REDACT_EMAIL.sub(EMAIL_MARKER, REDACT_HOME.sub(HOME_MARKER, text))
