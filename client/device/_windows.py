"""Check the private DACL created by Windows Python's mkdir(mode=0o700)."""

import ctypes as ct
from ctypes import wintypes as wt

from client.device.identity import DeviceError


def _private_acl(path):
    api = ct.WinDLL("advapi32")
    free = ct.WinDLL("kernel32").LocalFree
    free.argtypes = [ct.c_void_p]
    free.restype = ct.c_void_p
    descriptor = ct.c_void_p()
    owner = ct.c_void_p()
    acl = ct.c_void_p()
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    status = api.GetNamedSecurityInfoW(ct.c_wchar_p(str(path)), 1, 5, ct.byref(owner), None,
                                       ct.byref(acl), None, ct.byref(descriptor))
    if status:
        raise DeviceError("Cannot check key storage permissions")
    try:
        token_user = ct.create_string_buffer(256)
        size = wt.DWORD()
        # GetCurrentProcessToken pseudo-handle, TokenUser information class.
        if not api.GetTokenInformation(ct.c_void_p(-4), 1, token_user, len(token_user), ct.byref(size)):
            raise DeviceError("Cannot verify storage owner")
        user = ct.c_void_p.from_buffer(token_user)
        if not owner or not acl or not api.EqualSid(owner, user):
            raise DeviceError("Unsafe key storage owner or permissions")
        count = wt.WORD.from_address(acl.value + 4).value
        for index in range(count):
            ace = ct.c_void_p()
            if not api.GetAce(acl, index, ct.byref(ace)) or ct.c_ubyte.from_address(ace.value).value != 0:
                raise DeviceError("Unexpected storage access rule")
            # ACCESS_ALLOWED_ACE consists of a four-byte header, mask and SID.
            sid = ct.c_void_p(ace.value + 8)
            if api.EqualSid(sid, user):
                continue
            name = ct.c_wchar_p()
            if not api.ConvertSidToStringSidW(sid, ct.byref(name)):
                raise DeviceError("Invalid storage principal")
            try:
                if name.value not in {"S-1-5-18", "S-1-5-32-544", "S-1-3-4"}:
                    raise DeviceError("Unsafe key storage permissions")
            finally:
                free(name)
    finally:
        free(descriptor)
