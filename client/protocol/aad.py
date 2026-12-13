from __future__ import annotations

from .constants import AAD_DOMAIN

from .envelope import AuthenticatedHeader

from .canonical import canonical_header_bytes

from .errors import InvalidFieldError


def build_aad(
    header: AuthenticatedHeader,
) -> bytes:
    """
    Construct Additional Authenticated Data
    for secure message encryption.

    Format:
        AAD_DOMAIN || canonical_header_bytes

    This function does not encrypt data or
    authenticate the sender.
    """

    if type(header) is not AuthenticatedHeader:
        raise InvalidFieldError(
            "header must be an AuthenticatedHeader"
        )

    header_bytes = canonical_header_bytes(
        header
    )

    return AAD_DOMAIN + header_bytes