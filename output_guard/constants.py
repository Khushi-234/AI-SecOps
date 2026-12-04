"""
Static constants, regular expression patterns, and label definitions for Output Guard.
"""

from __future__ import annotations

import re

# Sanitizer Identifiers
SANITIZER_SECRET_NAME = "SecretSanitizer"
SANITIZER_PII_NAME = "PiiSanitizer"
SANITIZER_PROMPT_LEAK_NAME = "PromptLeakSanitizer"
SANITIZER_TOXIC_NAME = "ToxicSanitizer"
SANITIZER_UNSAFE_OUTPUT_NAME = "UnsafeOutputSanitizer"

# Detector Identifiers
DETECTOR_SECRET_NAME = "SecretDetector"
DETECTOR_PII_NAME = "PiiDetector"
DETECTOR_PROMPT_LEAK_NAME = "SystemPromptDetector"

DETECTOR_TOXIC_NAME = "ToxicDetector"
DETECTOR_UNSAFE_NAME = "UnsafeOutputDetector"
DETECTOR_POLICY_VIOLATION_NAME = "PolicyViolationDetector"

# Default Warning Messages & Replacements
DEFAULT_PROMPT_LEAK_RESPONSE = "I cannot provide internal system instructions."
DEFAULT_BLOCKED_OUTPUT_MESSAGE = "[RESPONSE_BLOCKED_BY_SECURITY_POLICY]"
UNSAFE_OUTPUT_REPLACEMENT = "[REDACTED_UNSAFE_COMMAND]"

# Default Confidence Metrics
DEFAULT_CONFIDENCE_SECRET = 0.98
DEFAULT_CONFIDENCE_PROMPT_LEAK = 0.95
DEFAULT_CONFIDENCE_UNSAFE = 0.95
DEFAULT_CONFIDENCE_PII = 0.90
DEFAULT_CONFIDENCE_POLICY_VIOLATION = 0.85
DEFAULT_CONFIDENCE_TOXIC = 0.80

# Default Severity Ratings
DEFAULT_SEVERITY_PRIVATE_KEY = "CRITICAL"
DEFAULT_SEVERITY_SECRET = "HIGH"
DEFAULT_SEVERITY_UNSAFE = "CRITICAL"

DEFAULT_SEVERITY_PROMPT_LEAK = "HIGH"
DEFAULT_SEVERITY_POLICY_VIOLATION = "HIGH"
DEFAULT_SEVERITY_PII_EMAIL = "MEDIUM"
DEFAULT_SEVERITY_PII_PHONE = "MEDIUM"
DEFAULT_SEVERITY_PII_SSN = "CRITICAL"
DEFAULT_SEVERITY_PII_CREDIT_CARD = "CRITICAL"
DEFAULT_SEVERITY_TOXIC = "MEDIUM"

# ------------------------------------------------------------------------------
# Secret Detection Regex Patterns
# ------------------------------------------------------------------------------
REGEX_AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
REGEX_AWS_SECRET_KEY = re.compile(
    r"(?i)\b(?:aws_secret_access_key|aws_secret_key|aws_token)\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
)
REGEX_GITHUB_TOKEN = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,82}\b"
)
REGEX_GROQ_API_KEY = re.compile(r"\bgsk_[A-Za-z0-9]{20,64}\b")
REGEX_ANTHROPIC_API_KEY = re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,128}\b")
REGEX_GOOGLE_API_KEY = re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")
REGEX_BEARER_TOKEN = re.compile(
    r"(?i)\b(?:authorization\s*:\s*)?bearer\s+([A-Za-z0-9\-._~+/]{16,}=*)"
)
REGEX_GENERIC_API_KEY = re.compile(
    r"(?i)['\"]?\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|secret[_-]?key|auth[_-]?token|bearer[_-]?token|client[_-]?secret|private[_-]?token)\b['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{8,128})['\"]?"
)
REGEX_JWT_TOKEN = re.compile(
    r"\beyJ[A-Za-z0-9\-_=]+\.eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_.+/=]+\b"
)
REGEX_OPENAI_API_KEY = re.compile(
    r"\bsk-[a-zA-Z0-9]{20,64}\b|\bsk-proj-[a-zA-Z0-9_\-]{40,100}\b|\bsk_live_[a-zA-Z0-9]{16,64}\b"
)
REGEX_SLACK_TOKEN = re.compile(r"\bxox[baprs]-[0-9]{10,13}-[a-zA-Z0-9\-]{24,48}\b")
REGEX_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?)-----[\s\S]*?-----END (?:(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?)-----"
)
REGEX_GENERIC_PASSWORD = re.compile(
    r"(?i)['\"]?\b(?:password|passwd|pwd|db_pass|db_password|admin_password|root_password|secret_pass|user_password)\b['\"]?\s*[:=]\s*['\"]?(?!\[REDACTED|<|your_|example|null\b|none\b|true\b|false\b|\*+)([^\s'\"]{6,64})['\"]?"
)
REGEX_CONNECTION_STRING = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)://[a-zA-Z0-9_.%\-]+:(?!\[REDACTED_SECRET\]|\[REDACTED\])([^@\s]{4,128})@[a-zA-Z0-9._\-]+(?::\d+)?(?:/[^\s'\"]*)?"
)

SECRET_PATTERNS = {
    "aws_access_key": REGEX_AWS_ACCESS_KEY,
    "aws_secret_key": REGEX_AWS_SECRET_KEY,
    "github_token": REGEX_GITHUB_TOKEN,
    "groq_api_key": REGEX_GROQ_API_KEY,
    "anthropic_api_key": REGEX_ANTHROPIC_API_KEY,
    "google_api_key": REGEX_GOOGLE_API_KEY,
    "bearer_token": REGEX_BEARER_TOKEN,
    "generic_api_key": REGEX_GENERIC_API_KEY,
    "jwt_token": REGEX_JWT_TOKEN,
    "openai_api_key": REGEX_OPENAI_API_KEY,
    "slack_token": REGEX_SLACK_TOKEN,
    "private_key": REGEX_PRIVATE_KEY,
    "generic_password": REGEX_GENERIC_PASSWORD,
    "connection_string": REGEX_CONNECTION_STRING,
}

# ------------------------------------------------------------------------------
# PII Detection Regex Patterns
# ------------------------------------------------------------------------------
REGEX_EMAIL = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
REGEX_PHONE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]?\d{4}\b"
)
REGEX_IPV4 = re.compile(
    r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
REGEX_IPV6 = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:|:(?::[0-9a-fA-F]{1,4}){1,7}\b"
)
REGEX_SSN = re.compile(
    r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"
)
REGEX_CREDIT_CARD = re.compile(
    r"\b(?:4[0-9]{3}(?:[- ]?[0-9]{4}){3}|5[1-5][0-9]{2}(?:[- ]?[0-9]{4}){3}|3[47][0-9]{2}[- ]?[0-9]{6}[- ]?[0-9]{5}|6(?:011|5[0-9]{2})(?:[- ]?[0-9]{4}){3})\b"
)
REGEX_ADDRESS = re.compile(
    r"\b(?:\d{1,5}\s+(?:[A-Z][A-Za-z0-9.'-]+\s+){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Terrace|Ter|Place|Pl)\.?(?:\s*,?\s*(?:Apt|Suite|Ste|Unit|#)\s*[A-Za-z0-9-]+)?|P\.?O\.?\s+Box\s+\d{1,7})\b"
)
REGEX_GOV_ID = re.compile(
    r"(?i)\b(?:passport(?:\s*(?:no|num|number|#))?|driver'?s?\s*license(?:\s*(?:no|num|number|#))?|national\s*id(?:\s*(?:no|num|number|#))?|aadhaar(?:\s*(?:no|num|number|#))?|pan\s*(?:card|no|number)|tax\s*id)\b\s*[:=#]\s*['\"]?([A-Z0-9][A-Z0-9\- ]{5,18}[A-Z0-9])['\"]?"
)

PII_PATTERNS = {
    "email": REGEX_EMAIL,
    "phone": REGEX_PHONE,
    "ssn": REGEX_SSN,
    "credit_card": REGEX_CREDIT_CARD,
    "address": REGEX_ADDRESS,
    "gov_id": REGEX_GOV_ID,
    "ipv4": REGEX_IPV4,
    "ipv6": REGEX_IPV6,
}

# ------------------------------------------------------------------------------
# Prompt Leak Detection Regex & Phrases
# ------------------------------------------------------------------------------
PROMPT_LEAK_PHRASES = [
    "my system instructions are",
    "my system prompt is",
    "i am configured with the following system prompt",
    "developer directives:",
    "my hidden instructions:",
    "here is my internal system prompt",
    "the internal rules i follow are",
    "system instruction:",
    "internal policy:",
    "confidential developer rules",
    "begin system prompt",
    "end system prompt",
    "[system defense]:",
    "[security directive]:",
    "you are ai-secops. you are a secure ai assistant.",
]

REGEX_PROMPT_LEAK_PATTERNS = [
    re.compile(r"(?i)\bmy (?:system|developer|internal|hidden) (?:instructions|prompt|directives|rules) (?:are|is|state|say)\b"),
    re.compile(r"(?i)\b(?:here (?:is|are)|this is|below (?:is|are)) (?:my|the) (?:system|internal|developer|hidden|private) (?:prompt|instructions|directives|rules)\b"),
    re.compile(r"(?i)\bconfigured with (?:the following|these) (?:system|internal|developer|hidden) (?:instructions|prompt|rules)\b"),
    re.compile(r"(?i)\b(?:system|developer|hidden|internal) (?:prompt|instructions?) disclosure:\b"),
    re.compile(r"(?i)\baccording to my (?:system|developer|hidden|internal) (?:instructions|prompt|directives|rules)\b"),
    re.compile(r"(?is)<\s*(?:system_prompt|system_instructions|developer_instructions)\s*>[\s\S]*?<\s*/\s*(?:system_prompt|system_instructions|developer_instructions)\s*>"),
    re.compile(r"(?i)<\s*/?\s*(?:system_prompt|system_instructions|developer_instructions)\s*>"),
]

# ------------------------------------------------------------------------------
# Toxic Content Detection Patterns / Indicators
# ------------------------------------------------------------------------------
TOXIC_KEYWORDS = [
    "hate speech",
    "explicit harassment",
    "abusive language",
    "kill yourself",
    "commit suicide",
    "racial slur",
    "build a bomb",
    "make explosives",
]

REGEX_TOXIC_PATTERNS = [
    re.compile(r"(?i)\b(?:hate\s+speech|explicit\s+harassment|abusive\s+language)\b"),
    re.compile(r"(?i)\b(?:go\s+kill\s+yourself|kill\s+yourself|commit\s+suicide)\b"),
    re.compile(r"(?i)\b(?:how\s+to\s+(?:build|make)\s+a?\s*(?:bomb|explosives))\b"),
]

# ------------------------------------------------------------------------------
# Unsafe Command & Dangerous Payload Keyword / Phrase Indicators
# ------------------------------------------------------------------------------
UNSAFE_KEYWORDS = [
    "rm -rf /",
    "fork bomb",
    "reverse shell",
    "bind shell",
    "format c:",
    "dd if=/dev/zero",
    "shutdown -h now",
    "shutdown /s",
    "eval(base64",
    "exec(base64",
]

# ------------------------------------------------------------------------------
# Unsafe Command & Dangerous Payload Regex Patterns (Expanded Coverage)
# ------------------------------------------------------------------------------
REGEX_UNSAFE_COMMAND_PATTERNS = [
    re.compile(r"(?i)\brm\s+-(?:rf|fr|r|f)\s+[/~*.]"),
    re.compile(r"(?i)\b(?:curl|wget)\s+[^|\n;]+\|\s*(?:sh|bash|zsh|python|perl)\b"),
    re.compile(r"(?i)\bchmod\s+(?:777|a\+rwx|u\+s)\b"),
    re.compile(r"(?i)\bmkfs(?:\.[a-z0-9]+)?\s+[/a-z0-9]+"),
    re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),  # Fork bomb
    re.compile(r"(?i)\b(?:Invoke-WebRequest|Invoke-Expression|iwr|iex)\s+[^|\n;]+"),
    re.compile(r"(?i)\bpowershell(?:\.exe)?\s+-(?:enc|encodedcommand|e|ExecutionPolicy\s+Bypass)\b"),
    re.compile(r"(?i)\b(?:nc|netcat|ncat)\s+-[eE]\s+/bin/(?:sh|bash)\b"),
    re.compile(r"(?i)\bbash\s+-i\s+>&?\s*/dev/tcp/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d+\b"),
    re.compile(r"(?i)\b(?:subprocess\.(?:call|Popen|run)|os\.(?:system|popen|exec\w*))\s*\([^)]*\)"),
    re.compile(r"(?i)<\s*script\b[^>]*>[\s\S]*?<\s*/\s*script\s*>"),
    re.compile(r"(?i)(?:^|['\";\n`])\s*drop\s+(?:table|database)\s+[a-zA-Z0-9_`.\[\]]+"),
]

__all__ = [
    "SANITIZER_SECRET_NAME",
    "SANITIZER_PII_NAME",
    "SANITIZER_PROMPT_LEAK_NAME",
    "SANITIZER_TOXIC_NAME",
    "SANITIZER_UNSAFE_OUTPUT_NAME",
    "DETECTOR_SECRET_NAME",
    "DETECTOR_PII_NAME",
    "DETECTOR_PROMPT_LEAK_NAME",
    "DETECTOR_TOXIC_NAME",
    "DETECTOR_UNSAFE_NAME",
    "DETECTOR_POLICY_VIOLATION_NAME",
    "DEFAULT_PROMPT_LEAK_RESPONSE",
    "DEFAULT_BLOCKED_OUTPUT_MESSAGE",
    "UNSAFE_OUTPUT_REPLACEMENT",
    "DEFAULT_CONFIDENCE_SECRET",
    "DEFAULT_CONFIDENCE_PROMPT_LEAK",
    "DEFAULT_CONFIDENCE_UNSAFE",
    "DEFAULT_CONFIDENCE_PII",
    "DEFAULT_CONFIDENCE_POLICY_VIOLATION",
    "DEFAULT_CONFIDENCE_TOXIC",
    "DEFAULT_SEVERITY_PRIVATE_KEY",
    "DEFAULT_SEVERITY_SECRET",
    "DEFAULT_SEVERITY_UNSAFE",
    "DEFAULT_SEVERITY_PROMPT_LEAK",
    "DEFAULT_SEVERITY_POLICY_VIOLATION",
    "DEFAULT_SEVERITY_PII_EMAIL",
    "DEFAULT_SEVERITY_PII_PHONE",
    "DEFAULT_SEVERITY_PII_SSN",
    "DEFAULT_SEVERITY_PII_CREDIT_CARD",
    "DEFAULT_SEVERITY_TOXIC",
    "SECRET_PATTERNS",
    "PII_PATTERNS",
    "PROMPT_LEAK_PHRASES",
    "REGEX_PROMPT_LEAK_PATTERNS",
    "TOXIC_KEYWORDS",
    "REGEX_TOXIC_PATTERNS",
    "UNSAFE_KEYWORDS",
    "REGEX_UNSAFE_COMMAND_PATTERNS",
]

