"""Errors raised by the vault core."""


class VaultError(Exception):
    """Base class for every vault error."""


class VaultFormatError(VaultError):
    """The data does not follow a supported vault format."""


class KdfParameterError(VaultError):
    """The key derivation parameters are outside the accepted range."""


class UnlockError(VaultError):
    """The data key could not be unwrapped.

    AES-GCM cannot tell a wrong master password apart from a modified
    header, so both cases raise this error.
    """


class IntegrityError(VaultError):
    """A record failed authentication or has an unreadable payload."""
