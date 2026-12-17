"""The kinds of information a credential can hold.

Every credential has an *information type* (such as "Financial information")
and a *credential structure* inside it (such as "Credit and debit cards").
The structure decides which fields the credential has. Only the structure is
stored; its type follows from it.

Three fields of a structure are kept in the dedicated attributes of
:class:`~my_secure_passwords.models.entities.Credential`: ``url``,
``username`` and ``password``. They keep their meaning for copying, opening
and Auto-Type, and each structure may label them in its own way (the
"password" of an API key structure is the key). Every other field is kept by
its key in ``Credential.fields``.

The labels are English source texts, translated by the interface through the
``Structures`` context.
"""

from dataclasses import dataclass


def QT_TRANSLATE_NOOP(context: str, text: str) -> str:  # noqa: N802
    """Mark a text for the translation tools and return it unchanged.

    The name is the one the Qt tools look for; keeping this function here
    lets the core stay free of Qt.
    """
    return text


CONTEXT = "Structures"
DEFAULT_KIND = "web_login"

# Keys stored in dedicated attributes of the credential.
CORE_KEYS = ("url", "username", "password")

TEXT = "text"
URL = "url"
MULTILINE = "multiline"


@dataclass(frozen=True)
class Field:
    """One field of a structure."""

    key: str
    label: str
    kind: str = TEXT
    secret: bool = False
    required: bool = False
    # Takes a whole line of the form instead of sharing it.
    wide: bool = False


@dataclass(frozen=True)
class Structure:
    """A credential structure and its fields."""

    kind: str
    information_type: str
    label: str
    fields: tuple[Field, ...]
    # Lines added to the height of the description and the long texts.
    extra_lines: int = 0


@dataclass(frozen=True)
class InformationType:
    """A group of structures."""

    key: str
    label: str


def _f(key: str, label: str, kind: str = TEXT, **flags: bool) -> Field:
    return Field(key, label, kind, **flags)


_URL_SITE = _f("url", QT_TRANSLATE_NOOP("Structures", "Website"), URL)
_USER = _f(
    "username", QT_TRANSLATE_NOOP("Structures", "User name"), required=True
)
_PASSWORD = _f(
    "password",
    QT_TRANSLATE_NOOP("Structures", "Password"),
    secret=True,
    required=True,
)

TYPES: tuple[InformationType, ...] = (
    InformationType(
        "access", QT_TRANSLATE_NOOP("Structures", "Access credentials")
    ),
    InformationType(
        "financial", QT_TRANSLATE_NOOP("Structures", "Financial information")
    ),
    InformationType(
        "identity",
        QT_TRANSLATE_NOOP(
            "Structures", "Documents and personal identification"
        ),
    ),
    InformationType("notes", QT_TRANSLATE_NOOP("Structures", "Secure notes")),
    InformationType(
        "licenses",
        QT_TRANSLATE_NOOP("Structures", "Licenses and subscriptions"),
    ),
    InformationType(
        "it",
        QT_TRANSLATE_NOOP("Structures", "IT infrastructure and development"),
    ),
)

STRUCTURES: tuple[Structure, ...] = (
    # Access credentials
    Structure(
        "web_login",
        "access",
        QT_TRANSLATE_NOOP("Structures", "Website user name and password"),
        (_URL_SITE, _USER, _PASSWORD),
    ),
    Structure(
        "email_account",
        "access",
        QT_TRANSLATE_NOOP("Structures", "E-mails and online accounts"),
        (
            _URL_SITE,
            _f(
                "username",
                QT_TRANSLATE_NOOP("Structures", "E-mail"),
                required=True,
            ),
            _PASSWORD,
            _f("account", QT_TRANSLATE_NOOP("Structures", "Account name")),
            _f(
                "recovery_email",
                QT_TRANSLATE_NOOP("Structures", "Recovery e-mail"),
            ),
            _f("phone", QT_TRANSLATE_NOOP("Structures", "Phone number")),
        ),
    ),
    Structure(
        "passkey",
        "access",
        QT_TRANSLATE_NOOP("Structures", "Passkeys"),
        (
            _URL_SITE,
            _f(
                "username",
                QT_TRANSLATE_NOOP("Structures", "User name"),
                required=True,
            ),
            _f(
                "device", QT_TRANSLATE_NOOP("Structures", "Where it is stored")
            ),
            _f("created", QT_TRANSLATE_NOOP("Structures", "Created on")),
            _f(
                "notes",
                QT_TRANSLATE_NOOP("Structures", "Recovery notes"),
                MULTILINE,
            ),
        ),
    ),
    Structure(
        "app_password",
        "access",
        QT_TRANSLATE_NOOP("Structures", "Application and service passwords"),
        (
            _f(
                "service",
                QT_TRANSLATE_NOOP("Structures", "Application or service"),
                required=True,
            ),
            _f("username", QT_TRANSLATE_NOOP("Structures", "User name")),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "Password"),
                secret=True,
                required=True,
            ),
            _URL_SITE,
        ),
    ),
    # Financial information
    Structure(
        "card",
        "financial",
        QT_TRANSLATE_NOOP("Structures", "Credit and debit cards"),
        (
            _f(
                "holder",
                QT_TRANSLATE_NOOP("Structures", "Name on the card"),
                required=True,
            ),
            _f(
                "number",
                QT_TRANSLATE_NOOP("Structures", "Card number"),
                secret=True,
                required=True,
            ),
            _f("expiry", QT_TRANSLATE_NOOP("Structures", "Valid until")),
            _f(
                "cvv",
                QT_TRANSLATE_NOOP("Structures", "Security code"),
                secret=True,
            ),
            _f("pin", QT_TRANSLATE_NOOP("Structures", "PIN"), secret=True),
            _f("bank", QT_TRANSLATE_NOOP("Structures", "Issuing bank")),
            _f("brand", QT_TRANSLATE_NOOP("Structures", "Card brand")),
        ),
    ),
    Structure(
        "bank_account",
        "financial",
        QT_TRANSLATE_NOOP("Structures", "Bank accounts"),
        (
            _f("bank", QT_TRANSLATE_NOOP("Structures", "Bank"), required=True),
            _f("holder", QT_TRANSLATE_NOOP("Structures", "Account holder")),
            _f(
                "account_type", QT_TRANSLATE_NOOP("Structures", "Account type")
            ),
            _f("branch", QT_TRANSLATE_NOOP("Structures", "Branch")),
            _f(
                "account",
                QT_TRANSLATE_NOOP("Structures", "Account number"),
                required=True,
            ),
            _f("iban", QT_TRANSLATE_NOOP("Structures", "IBAN")),
            _f("swift", QT_TRANSLATE_NOOP("Structures", "SWIFT or BIC")),
            _URL_SITE,
            _f(
                "username",
                QT_TRANSLATE_NOOP("Structures", "Online banking user"),
            ),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "Online banking password"),
                secret=True,
            ),
        ),
    ),
    Structure(
        "bank_branch",
        "financial",
        QT_TRANSLATE_NOOP("Structures", "Branch and account details"),
        (
            _f("bank", QT_TRANSLATE_NOOP("Structures", "Bank"), required=True),
            _f("branch_name", QT_TRANSLATE_NOOP("Structures", "Branch name")),
            _f("branch", QT_TRANSLATE_NOOP("Structures", "Branch number")),
            _f("account", QT_TRANSLATE_NOOP("Structures", "Account number")),
            _f("manager", QT_TRANSLATE_NOOP("Structures", "Account manager")),
            _f("phone", QT_TRANSLATE_NOOP("Structures", "Phone number")),
            _f(
                "address",
                QT_TRANSLATE_NOOP("Structures", "Address"),
                MULTILINE,
            ),
        ),
    ),
    Structure(
        "bank_pin",
        "financial",
        QT_TRANSLATE_NOOP("Structures", "Bank PINs"),
        (
            _f("bank", QT_TRANSLATE_NOOP("Structures", "Bank"), required=True),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "PIN"),
                secret=True,
                required=True,
            ),
            _f("used_for", QT_TRANSLATE_NOOP("Structures", "Used for")),
        ),
    ),
    Structure(
        "crypto_wallet",
        "financial",
        QT_TRANSLATE_NOOP("Structures", "Crypto wallets and recovery phrases"),
        (
            _f(
                "wallet",
                QT_TRANSLATE_NOOP("Structures", "Wallet or exchange"),
                required=True,
            ),
            _f("network", QT_TRANSLATE_NOOP("Structures", "Network")),
            _f("address", QT_TRANSLATE_NOOP("Structures", "Public address")),
            _f(
                "seed",
                QT_TRANSLATE_NOOP("Structures", "Recovery phrase"),
                MULTILINE,
                secret=True,
                required=True,
            ),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "Wallet password"),
                secret=True,
            ),
            _URL_SITE,
        ),
    ),
    # Documents and personal identification
    Structure(
        "passport",
        "identity",
        QT_TRANSLATE_NOOP("Structures", "Passports"),
        (
            _f(
                "holder",
                QT_TRANSLATE_NOOP("Structures", "Full name"),
                required=True,
            ),
            _f(
                "number",
                QT_TRANSLATE_NOOP("Structures", "Passport number"),
                required=True,
            ),
            _f("country", QT_TRANSLATE_NOOP("Structures", "Issuing country")),
            _f("issued", QT_TRANSLATE_NOOP("Structures", "Issue date")),
            _f("valid_until", QT_TRANSLATE_NOOP("Structures", "Valid until")),
            _f("place", QT_TRANSLATE_NOOP("Structures", "Place of issue")),
        ),
    ),
    Structure(
        "id_license",
        "identity",
        QT_TRANSLATE_NOOP("Structures", "ID cards and driver licenses"),
        (
            _f("document", QT_TRANSLATE_NOOP("Structures", "Document type")),
            _f(
                "holder",
                QT_TRANSLATE_NOOP("Structures", "Full name"),
                required=True,
            ),
            _f(
                "number",
                QT_TRANSLATE_NOOP("Structures", "Document number"),
                required=True,
            ),
            _f(
                "authority",
                QT_TRANSLATE_NOOP("Structures", "Issuing authority"),
            ),
            _f("issued", QT_TRANSLATE_NOOP("Structures", "Issue date")),
            _f("valid_until", QT_TRANSLATE_NOOP("Structures", "Valid until")),
            _f(
                "license_class",
                QT_TRANSLATE_NOOP("Structures", "License category"),
            ),
        ),
    ),
    Structure(
        "personal",
        "identity",
        QT_TRANSLATE_NOOP("Structures", "Personal data and addresses"),
        (
            _f(
                "holder",
                QT_TRANSLATE_NOOP("Structures", "Full name"),
                required=True,
            ),
            _f("birth", QT_TRANSLATE_NOOP("Structures", "Date of birth")),
            _f("tax_id", QT_TRANSLATE_NOOP("Structures", "Tax ID")),
            _f("email", QT_TRANSLATE_NOOP("Structures", "E-mail")),
            _f("phone", QT_TRANSLATE_NOOP("Structures", "Phone number")),
            _f(
                "address",
                QT_TRANSLATE_NOOP("Structures", "Address"),
                MULTILINE,
            ),
        ),
    ),
    Structure(
        "scanned_document",
        "identity",
        QT_TRANSLATE_NOOP("Structures", "Scanned documents"),
        (
            _f(
                "document",
                QT_TRANSLATE_NOOP("Structures", "Document type"),
                required=True,
            ),
            _f("number", QT_TRANSLATE_NOOP("Structures", "Document number")),
            _f("issued", QT_TRANSLATE_NOOP("Structures", "Issue date")),
            _f("valid_until", QT_TRANSLATE_NOOP("Structures", "Valid until")),
        ),
    ),
    Structure(
        "medical",
        "identity",
        QT_TRANSLATE_NOOP("Structures", "Medical records"),
        (
            _f(
                "patient",
                QT_TRANSLATE_NOOP("Structures", "Patient"),
                required=True,
            ),
            _f(
                "record_date",
                QT_TRANSLATE_NOOP("Structures", "Record date"),
                required=True,
            ),
            _f("blood_type", QT_TRANSLATE_NOOP("Structures", "Blood type")),
            _f("doctor", QT_TRANSLATE_NOOP("Structures", "Doctor or clinic")),
            _f("phone", QT_TRANSLATE_NOOP("Structures", "Phone number")),
            _f(
                "allergies",
                QT_TRANSLATE_NOOP("Structures", "Allergies"),
                MULTILINE,
            ),
            _f(
                "conditions",
                QT_TRANSLATE_NOOP("Structures", "Conditions and medicines"),
                MULTILINE,
            ),
        ),
    ),
    Structure(
        "insurance",
        "identity",
        QT_TRANSLATE_NOOP("Structures", "Insurance information"),
        (
            _f(
                "insurer",
                QT_TRANSLATE_NOOP("Structures", "Insurer"),
                required=True,
            ),
            _f(
                "policy",
                QT_TRANSLATE_NOOP("Structures", "Policy number"),
                required=True,
            ),
            _f(
                "insurance_type",
                QT_TRANSLATE_NOOP("Structures", "Insurance type"),
            ),
            _f("holder", QT_TRANSLATE_NOOP("Structures", "Policy holder")),
            _f("valid_until", QT_TRANSLATE_NOOP("Structures", "Valid until")),
            _f("phone", QT_TRANSLATE_NOOP("Structures", "Phone number")),
            _URL_SITE,
        ),
    ),
    # Secure notes
    Structure(
        "confidential",
        "notes",
        QT_TRANSLATE_NOOP("Structures", "Confidential information"),
        (
            _f(
                "content",
                QT_TRANSLATE_NOOP("Structures", "Content"),
                MULTILINE,
                secret=True,
                required=True,
            ),
        ),
        extra_lines=3,
    ),
    Structure(
        "recovery_codes",
        "notes",
        QT_TRANSLATE_NOOP("Structures", "Recovery codes"),
        (
            _f("service", QT_TRANSLATE_NOOP("Structures", "Service")),
            _f(
                "codes",
                QT_TRANSLATE_NOOP("Structures", "Codes"),
                MULTILINE,
                secret=True,
                required=True,
            ),
        ),
    ),
    Structure(
        "security_qa",
        "notes",
        QT_TRANSLATE_NOOP("Structures", "Security questions and answers"),
        (
            _f(
                "service",
                QT_TRANSLATE_NOOP("Structures", "Service"),
                wide=True,
            ),
            _f(
                "question1",
                QT_TRANSLATE_NOOP("Structures", "Question 1"),
                required=True,
            ),
            _f(
                "answer1",
                QT_TRANSLATE_NOOP("Structures", "Answer 1"),
                secret=True,
                required=True,
            ),
            _f("question2", QT_TRANSLATE_NOOP("Structures", "Question 2")),
            _f(
                "answer2",
                QT_TRANSLATE_NOOP("Structures", "Answer 2"),
                secret=True,
            ),
            _f("question3", QT_TRANSLATE_NOOP("Structures", "Question 3")),
            _f(
                "answer3",
                QT_TRANSLATE_NOOP("Structures", "Answer 3"),
                secret=True,
            ),
        ),
    ),
    Structure(
        "procedure",
        "notes",
        QT_TRANSLATE_NOOP("Structures", "Operating procedures"),
        (
            _f(
                "content",
                QT_TRANSLATE_NOOP("Structures", "Steps"),
                MULTILINE,
                required=True,
            ),
        ),
    ),
    Structure(
        "emergency",
        "notes",
        QT_TRANSLATE_NOOP("Structures", "Emergency information"),
        (
            _f(
                "contact",
                QT_TRANSLATE_NOOP("Structures", "Contact"),
                required=True,
            ),
            _f("relation", QT_TRANSLATE_NOOP("Structures", "Relationship")),
            _f("phone", QT_TRANSLATE_NOOP("Structures", "Phone number")),
            _f(
                "instructions",
                QT_TRANSLATE_NOOP("Structures", "Instructions"),
                MULTILINE,
            ),
        ),
    ),
    Structure(
        "other_data",
        "notes",
        QT_TRANSLATE_NOOP("Structures", "Data without a specific category"),
        (
            _f(
                "content",
                QT_TRANSLATE_NOOP("Structures", "Content"),
                MULTILINE,
                required=True,
            ),
        ),
    ),
    # Licenses and subscriptions
    Structure(
        "license_key",
        "licenses",
        QT_TRANSLATE_NOOP("Structures", "Software license keys"),
        (
            _f(
                "product",
                QT_TRANSLATE_NOOP("Structures", "Product"),
                required=True,
            ),
            _f(
                "license_key",
                QT_TRANSLATE_NOOP("Structures", "License key"),
                secret=True,
                required=True,
            ),
            _f("version", QT_TRANSLATE_NOOP("Structures", "Version")),
            _f("licensed_to", QT_TRANSLATE_NOOP("Structures", "Licensed to")),
            _f(
                "email", QT_TRANSLATE_NOOP("Structures", "Registration e-mail")
            ),
        ),
    ),
    Structure(
        "serial_number",
        "licenses",
        QT_TRANSLATE_NOOP("Structures", "Serial numbers"),
        (
            _f(
                "product",
                QT_TRANSLATE_NOOP("Structures", "Product"),
                required=True,
            ),
            _f(
                "serial",
                QT_TRANSLATE_NOOP("Structures", "Serial number"),
                required=True,
            ),
            _f("version", QT_TRANSLATE_NOOP("Structures", "Version")),
        ),
    ),
    Structure(
        "product_version",
        "licenses",
        QT_TRANSLATE_NOOP("Structures", "Product versions"),
        (
            _f(
                "product",
                QT_TRANSLATE_NOOP("Structures", "Product"),
                required=True,
            ),
            _f(
                "version",
                QT_TRANSLATE_NOOP("Structures", "Version"),
                required=True,
            ),
            _f("build", QT_TRANSLATE_NOOP("Structures", "Build or release")),
            _f("platform", QT_TRANSLATE_NOOP("Structures", "Platform")),
        ),
    ),
    Structure(
        "registration_email",
        "licenses",
        QT_TRANSLATE_NOOP("Structures", "Registration e-mails"),
        (
            _f(
                "product",
                QT_TRANSLATE_NOOP("Structures", "Product or service"),
                required=True,
            ),
            _f(
                "username",
                QT_TRANSLATE_NOOP("Structures", "E-mail"),
                required=True,
            ),
            _URL_SITE,
        ),
    ),
    Structure(
        "download_link",
        "licenses",
        QT_TRANSLATE_NOOP("Structures", "Download and activation links"),
        (
            _f(
                "product",
                QT_TRANSLATE_NOOP("Structures", "Product"),
                required=True,
            ),
            _f("url", QT_TRANSLATE_NOOP("Structures", "Download link"), URL),
            _f(
                "activation_link",
                QT_TRANSLATE_NOOP("Structures", "Activation link"),
            ),
            _f(
                "activation_code",
                QT_TRANSLATE_NOOP("Structures", "Activation code"),
                secret=True,
            ),
        ),
    ),
    Structure(
        "loyalty",
        "licenses",
        QT_TRANSLATE_NOOP("Structures", "Loyalty programs and memberships"),
        (
            _f(
                "program",
                QT_TRANSLATE_NOOP("Structures", "Program or association"),
                required=True,
            ),
            _f(
                "member",
                QT_TRANSLATE_NOOP("Structures", "Member number"),
                required=True,
            ),
            _f("tier", QT_TRANSLATE_NOOP("Structures", "Level")),
            _f("username", QT_TRANSLATE_NOOP("Structures", "User name")),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "Password"),
                secret=True,
            ),
            _URL_SITE,
        ),
    ),
    # IT infrastructure and development
    Structure(
        "server",
        "it",
        QT_TRANSLATE_NOOP("Structures", "Servers and administrative access"),
        (
            _f(
                "host",
                QT_TRANSLATE_NOOP("Structures", "Server or address"),
                required=True,
            ),
            _f("port", QT_TRANSLATE_NOOP("Structures", "Port")),
            _USER,
            _PASSWORD,
            _f("url", QT_TRANSLATE_NOOP("Structures", "Admin panel"), URL),
        ),
    ),
    Structure(
        "database",
        "it",
        QT_TRANSLATE_NOOP("Structures", "Database credentials"),
        (
            _f("engine", QT_TRANSLATE_NOOP("Structures", "Database engine")),
            _f(
                "host",
                QT_TRANSLATE_NOOP("Structures", "Server or address"),
                required=True,
            ),
            _f("port", QT_TRANSLATE_NOOP("Structures", "Port")),
            _f("database", QT_TRANSLATE_NOOP("Structures", "Database name")),
            _USER,
            _PASSWORD,
        ),
    ),
    Structure(
        "ssh_key",
        "it",
        QT_TRANSLATE_NOOP("Structures", "SSH keys"),
        (
            _f("host", QT_TRANSLATE_NOOP("Structures", "Server or address")),
            _f("port", QT_TRANSLATE_NOOP("Structures", "Port")),
            _f("key_name", QT_TRANSLATE_NOOP("Structures", "Key name")),
            _USER,
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "Password or passphrase"),
                secret=True,
                required=True,
            ),
            _f(
                "private_key",
                QT_TRANSLATE_NOOP("Structures", "Private key"),
                MULTILINE,
                secret=True,
            ),
            _f(
                "public_key",
                QT_TRANSLATE_NOOP("Structures", "Public key"),
                MULTILINE,
            ),
        ),
    ),
    Structure(
        "api_key",
        "it",
        QT_TRANSLATE_NOOP("Structures", "API keys and tokens"),
        (
            _f(
                "service",
                QT_TRANSLATE_NOOP("Structures", "Service"),
                required=True,
            ),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "API key or token"),
                secret=True,
                required=True,
            ),
            _f("key_id", QT_TRANSLATE_NOOP("Structures", "Key ID")),
            _f("scopes", QT_TRANSLATE_NOOP("Structures", "Permissions")),
            _URL_SITE,
        ),
    ),
    Structure(
        "cloud",
        "it",
        QT_TRANSLATE_NOOP("Structures", "Cloud provider credentials"),
        (
            _f(
                "provider",
                QT_TRANSLATE_NOOP("Structures", "Provider"),
                required=True,
            ),
            _f(
                "account_id",
                QT_TRANSLATE_NOOP("Structures", "Account or tenant ID"),
            ),
            _f(
                "username",
                QT_TRANSLATE_NOOP("Structures", "Access key or user"),
            ),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "Secret key or password"),
                secret=True,
                required=True,
            ),
            _f("region", QT_TRANSLATE_NOOP("Structures", "Region")),
            _f("url", QT_TRANSLATE_NOOP("Structures", "Console"), URL),
        ),
    ),
    Structure(
        "router_wifi",
        "it",
        QT_TRANSLATE_NOOP("Structures", "Routers and Wi-Fi networks"),
        (
            _f(
                "ssid",
                QT_TRANSLATE_NOOP("Structures", "Network name (SSID)"),
                required=True,
            ),
            _f("security", QT_TRANSLATE_NOOP("Structures", "Security type")),
            _f("username", QT_TRANSLATE_NOOP("Structures", "Router user")),
            _f(
                "password",
                QT_TRANSLATE_NOOP("Structures", "Wi-Fi password"),
                secret=True,
                required=True,
            ),
            _f("router", QT_TRANSLATE_NOOP("Structures", "Router address")),
        ),
    ),
    Structure(
        "mail_service",
        "it",
        QT_TRANSLATE_NOOP("Structures", "E-mail service access"),
        (
            _f(
                "provider",
                QT_TRANSLATE_NOOP("Structures", "Provider"),
                required=True,
            ),
            _f(
                "username",
                QT_TRANSLATE_NOOP("Structures", "E-mail address"),
                required=True,
            ),
            _PASSWORD,
            _f(
                "incoming",
                QT_TRANSLATE_NOOP(
                    "Structures", "Incoming server (IMAP or POP)"
                ),
            ),
            _f(
                "outgoing",
                QT_TRANSLATE_NOOP("Structures", "Outgoing server (SMTP)"),
            ),
            _f("url", QT_TRANSLATE_NOOP("Structures", "Webmail"), URL),
        ),
    ),
)

_BY_KIND = {structure.kind: structure for structure in STRUCTURES}
_TYPE_BY_KEY = {item.key: item for item in TYPES}


def structure(kind: str) -> Structure:
    """Return the structure of ``kind``; an unknown kind is a web login."""
    return _BY_KIND.get(kind) or _BY_KIND[DEFAULT_KIND]


def is_known(kind: str) -> bool:
    """Tell whether ``kind`` names a structure of this version."""
    return kind in _BY_KIND


def information_type(kind: str) -> InformationType:
    """Return the information type a structure belongs to."""
    return _TYPE_BY_KEY[structure(kind).information_type]


def structures_of(type_key: str) -> tuple[Structure, ...]:
    """Return the structures of an information type, in display order."""
    return tuple(
        item for item in STRUCTURES if item.information_type == type_key
    )


def field_keys(kind: str) -> tuple[str, ...]:
    """Return the keys of the fields of a structure."""
    return tuple(item.key for item in structure(kind).fields)


def has_login(kind: str) -> bool:
    """Tell whether a structure has both a user name and a password."""
    keys = field_keys(kind)
    return "username" in keys and "password" in keys
