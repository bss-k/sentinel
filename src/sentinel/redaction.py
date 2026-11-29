"""Best-effort secret redaction for text that may leave the machine.

Redaction keeps line structure intact (same number of newlines), so line numbers in
redacted text still match the original file.
"""

import re

REDACTED = "[REDACTED]"

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r".*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",  # unterminated: redact to the end
    re.DOTALL,
)
_TOKENS = re.compile(
    "|".join(
        [
            r"AKIA[0-9A-Z]{16}",  # AWS access key id
            r"ASIA[0-9A-Z]{16}",  # AWS temporary access key id
            r"gh[pousr]_[A-Za-z0-9]{36,}",  # GitHub tokens
            r"github_pat_[A-Za-z0-9_]{22,}",
            r"glpat-[A-Za-z0-9_-]{20,}",  # GitLab
            r"npm_[A-Za-z0-9]{36}",  # npm
            r"xox[abposr]-[A-Za-z0-9-]{10,}",  # Slack
            r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}",  # OpenAI / Anthropic style keys
            r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}",  # Stripe
            r"AIza[0-9A-Za-z_-]{35}",  # Google API key
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",  # JWT
        ]
    )
)
# key = "value" style assignments whose name suggests a secret.
_ASSIGNMENT = re.compile(
    r"""(?ix)
    ( (?:api[_-]?key|secret|token|passw(?:or)?d|pwd|auth|credential|private[_-]?key)
      [A-Za-z0-9_-]* ["']? \s* [:=] \s* )
    (["'`])
    ([^"'`\n]{6,})
    \2
    """
)
# Credentials embedded in URLs: scheme://user:password@host
_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)(@)")


def redact(text: str) -> str:
    text = _PRIVATE_KEY.sub(lambda m: REDACTED + "\n" * m.group(0).count("\n"), text)
    text = _TOKENS.sub(REDACTED, text)
    text = _ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}{m.group(2)}", text)
    return _URL_CREDENTIALS.sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(3)}", text)
