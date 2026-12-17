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


class ConflictError(VaultError):
    """The stored version differs from the one the caller based on."""


class NotFoundError(VaultError):
    """The requested vault or record does not exist."""


class AlreadyExistsError(VaultError):
    """A vault already exists where a new one should be created."""


class HierarchyError(VaultError):
    """The change would break the category tree."""


class CategoryNotEmptyError(HierarchyError):
    """A category with credentials or subcategories cannot be deleted."""


class ValidationError(VaultError):
    """A field value is not acceptable."""


class LockedError(VaultError):
    """The operation needs an unlocked vault."""


class BackupFormatError(VaultFormatError):
    """The data is not a supported encrypted backup."""


class ImportFormatError(VaultError):
    """The file cannot be read as a list of credentials."""


class ExportFormatError(VaultError):
    """The credentials cannot be written in the chosen format."""


class AuthError(VaultError):
    """The web service refused the access token or the invite code."""


class RateLimitedError(VaultError):
    """The web service asked the client to wait before trying again."""

    def __init__(self, message: str, retry_after: int = 0) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class RemoteError(VaultError):
    """The web service cannot be reached or answered something invalid."""


class SecretStoreError(VaultError):
    """The credential vault of the operating system cannot be used."""
