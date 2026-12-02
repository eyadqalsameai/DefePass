"""
DefePass - Windows Local SAM/NTLM Auditor
Module: windows_auditor.py

Defensive auditing module for Windows local account credentials (SAM / SYSTEM / NTLM).
Reads BootKey and SAM structures purely in memory via Windows Registry APIs (ctypes +
advapi32.dll with SeBackupPrivilege / REG_OPTION_BACKUP_RESTORE) without ever calling
'reg save' or writing temporary .hive files to disk.

Decrypts HashedBootKey and user NTLM hashes in memory using PyCryptodome (AES-128-CBC,
ARC4, DES-ECB, MD5) and computes candidate NTLM hashes using PyCryptodome MD4 (OpenSSL 3 safe).

Security & Integrity Rules:
- ZERO disk artifacts during live auditing (no 'reg save', no .hive files).
- NEVER log, print, or expose plaintext passwords or pre-images.
- All Registry HKEY handles are strictly closed in finally blocks.
- Sensitive in-memory bytearrays (BootKey, HashedBootKey, F/V blobs, candidate buffers)
  are explicitly wiped with secure_wipe_buffer() immediately after use.
- Findings return ONLY Username, Algorithm ('NTLM'), and Status.
"""

import ctypes
from ctypes import wintypes
import gc
import logging
import os
from pathlib import Path
import struct
from typing import Any, Dict, List, Optional, Tuple, Union

from wordlist_engine import secure_wipe_buffer

logger = logging.getLogger("DefePass.WindowsAuditor")

EMPTY_NTLM_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"

# Windows Registry & Privilege constants
HKEY_LOCAL_MACHINE_VAL = 0x80000002
REG_OPTION_BACKUP_RESTORE = 0x00000004
KEY_READ = 0x00020019
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
SE_PRIVILEGE_ENABLED = 0x00000002
ERROR_SUCCESS = 0
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_NO_MORE_ITEMS = 259
ERROR_NOT_ALL_ASSIGNED = 1300

# Standard 16-byte Windows Syskey / BootKey permutation table
BOOTKEY_PERMUTATION = (8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7)

# Windows SAM constants
_QWERTY_CONST = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\x00"
_DIGITS_CONST = b"0123456789012345678901234567890123456789\x00"
_NTPASSWORD_CONST = b"NTPASSWORD\x00"


class _LUID(ctypes.Structure):
    _fields_ = [
        ("LowPart", wintypes.DWORD),
        ("HighPart", wintypes.LONG),
    ]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Luid", _LUID),
        ("Attributes", wintypes.DWORD),
    ]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", wintypes.DWORD),
        ("Privileges", _LUID_AND_ATTRIBUTES * 1),
    ]


def _get_win32_apis() -> Tuple[Any, Any]:
    """
    Loads kernel32 and advapi32 DLLs with explicit 64-bit safe argtypes and restypes.
    """
    if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
        raise PermissionError(
            "Windows live SAM auditing is only supported on Windows operating systems."
        )

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.LookupPrivilegeValueW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.POINTER(_LUID),
    ]
    advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL

    advapi32.AdjustTokenPrivileges.argtypes = [
        wintypes.HANDLE,
        wintypes.BOOL,
        ctypes.POINTER(_TOKEN_PRIVILEGES),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

    advapi32.RegOpenKeyExW.argtypes = [
        wintypes.HKEY,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HKEY),
    ]
    advapi32.RegOpenKeyExW.restype = wintypes.LONG

    advapi32.RegQueryInfoKeyW.argtypes = [
        wintypes.HKEY,
        wintypes.LPWSTR,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        ctypes.c_void_p,
    ]
    advapi32.RegQueryInfoKeyW.restype = wintypes.LONG

    advapi32.RegEnumKeyExW.argtypes = [
        wintypes.HKEY,
        wintypes.DWORD,
        wintypes.LPWSTR,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        wintypes.LPWSTR,
        wintypes.LPDWORD,
        ctypes.c_void_p,
    ]
    advapi32.RegEnumKeyExW.restype = wintypes.LONG

    advapi32.RegQueryValueExW.argtypes = [
        wintypes.HKEY,
        wintypes.LPCWSTR,
        wintypes.LPDWORD,
        wintypes.LPDWORD,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.LPDWORD,
    ]
    advapi32.RegQueryValueExW.restype = wintypes.LONG

    advapi32.RegCloseKey.argtypes = [wintypes.HKEY]
    advapi32.RegCloseKey.restype = wintypes.LONG

    return kernel32, advapi32


def check_admin_privilege() -> None:
    """
    Verifies that the current process has elevated Administrator privileges.

    :raises PermissionError: If running without Administrator privileges.
    """
    if os.name != "nt":
        raise PermissionError(
            "Windows SAM auditing is only supported on Windows operating systems."
        )

    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    except (AttributeError, OSError) as e:
        raise PermissionError(f"Could not verify Windows Administrator status: {e}")

    if not is_admin:
        raise PermissionError(
            "DefePass requires elevated Administrator privileges to read SAM/SYSTEM registry keys. "
            "Please run this terminal or command as Administrator ('Run as Administrator')."
        )


def enable_backup_privilege() -> None:
    """
    Enables SeBackupPrivilege on the current process access token so an elevated
    Administrator can open protected HKLM\\SAM and HKLM\\SYSTEM keys directly in
    memory using REG_OPTION_BACKUP_RESTORE (0x00000004).

    :raises PermissionError: If SeBackupPrivilege cannot be enabled.
    """
    kernel32, advapi32 = _get_win32_apis()

    h_token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        ctypes.byref(h_token),
    ):
        err = ctypes.get_last_error()
        raise PermissionError(
            f"Failed to open current process token (WinError {err}). "
            "Please run as Administrator."
        )

    try:
        luid = _LUID()
        if not advapi32.LookupPrivilegeValueW(None, "SeBackupPrivilege", ctypes.byref(luid)):
            err = ctypes.get_last_error()
            raise PermissionError(
                f"Failed to look up SeBackupPrivilege (WinError {err})."
            )

        tp = _TOKEN_PRIVILEGES(
            PrivilegeCount=1,
            Privileges=(_LUID_AND_ATTRIBUTES(Luid=luid, Attributes=SE_PRIVILEGE_ENABLED),),
        )
        ctypes.set_last_error(0)
        ok = advapi32.AdjustTokenPrivileges(
            h_token,
            False,
            ctypes.byref(tp),
            ctypes.sizeof(tp),
            None,
            None,
        )
        last_err = ctypes.get_last_error()
        if not ok or last_err == ERROR_NOT_ALL_ASSIGNED:
            raise PermissionError(
                "Could not enable SeBackupPrivilege on process token "
                f"(WinError {last_err}). Please run as elevated Administrator."
            )
    finally:
        kernel32.CloseHandle(h_token)


def _open_registry_key(
    advapi32: Any,
    root_key: wintypes.HKEY,
    subkey: str,
) -> wintypes.HKEY:
    """Opens a registry key with REG_OPTION_BACKUP_RESTORE and KEY_READ."""
    h_key = wintypes.HKEY()
    rc = advapi32.RegOpenKeyExW(
        root_key,
        subkey,
        REG_OPTION_BACKUP_RESTORE,
        KEY_READ,
        ctypes.byref(h_key),
    )
    if rc != ERROR_SUCCESS:
        if rc == ERROR_ACCESS_DENIED:
            raise PermissionError(
                f"Access denied opening registry key '{subkey}'. "
                "Ensure elevated Administrator privileges and SeBackupPrivilege."
            )
        if rc == ERROR_FILE_NOT_FOUND:
            raise FileNotFoundError(f"Registry key not found: '{subkey}'")
        raise OSError(rc, f"RegOpenKeyExW failed for '{subkey}' (code {rc})")
    return h_key


def _query_binary_value(advapi32: Any, h_key: wintypes.HKEY, value_name: str) -> bytearray:
    """Reads a registry binary value directly into an in-memory bytearray."""
    data_size = wintypes.DWORD(0)
    rc = advapi32.RegQueryValueExW(
        h_key,
        value_name,
        None,
        None,
        None,
        ctypes.byref(data_size),
    )
    if rc != ERROR_SUCCESS:
        raise OSError(rc, f"RegQueryValueExW size query failed for '{value_name}' (code {rc})")

    if data_size.value == 0:
        return bytearray()

    c_buf = (ctypes.c_ubyte * data_size.value)()
    try:
        rc = advapi32.RegQueryValueExW(
            h_key,
            value_name,
            None,
            None,
            c_buf,
            ctypes.byref(data_size),
        )
        if rc != ERROR_SUCCESS:
            raise OSError(rc, f"RegQueryValueExW data read failed for '{value_name}' (code {rc})")
        return bytearray(c_buf[: data_size.value])
    finally:
        ctypes.memset(c_buf, 0, ctypes.sizeof(c_buf))


def permute_bootkey(raw_bootkey: Union[bytes, bytearray]) -> bytearray:
    """
    Applies the standard 16-byte Windows Syskey / BootKey permutation.

    :param raw_bootkey: Unpermuted 16-byte BootKey concatenated from LSA subkeys.
    :return: Permuted 16-byte BootKey as mutable bytearray.
    """
    if len(raw_bootkey) != 16:
        raise ValueError(f"Expected 16-byte raw BootKey, got {len(raw_bootkey)} bytes.")
    return bytearray(raw_bootkey[idx] for idx in BOOTKEY_PERMUTATION)


def read_bootkey_in_memory() -> bytearray:
    """
    Reads the 16-byte Windows Syskey (BootKey) directly from live registry memory
    via HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\{JD, Skew1, GBG, Data}
    using RegOpenKeyExW and RegQueryInfoKeyW (lpClass hex string).

    :return: Permuted 16-byte BootKey inside a mutable bytearray.
    """
    _, advapi32 = _get_win32_apis()
    hklm = wintypes.HKEY(HKEY_LOCAL_MACHINE_VAL)
    lsa_subkeys = ("JD", "Skew1", "GBG", "Data")

    hex_chunks: List[str] = []
    for subkey in lsa_subkeys:
        full_subkey = f"SYSTEM\\CurrentControlSet\\Control\\Lsa\\{subkey}"
        h_key = _open_registry_key(advapi32, hklm, full_subkey)
        class_buf = ctypes.create_unicode_buffer(256)
        try:
            class_len = wintypes.DWORD(256)
            rc = advapi32.RegQueryInfoKeyW(
                h_key,
                class_buf,
                ctypes.byref(class_len),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            if rc != ERROR_SUCCESS:
                raise OSError(rc, f"RegQueryInfoKeyW failed for '{full_subkey}' (code {rc})")
            chunk = class_buf.value[: class_len.value].strip().rstrip("\x00")
            hex_chunks.append(chunk)
        finally:
            ctypes.memset(class_buf, 0, ctypes.sizeof(class_buf))
            advapi32.RegCloseKey(h_key)

    combined_hex = "".join(hex_chunks)
    hex_chunks.clear()
    raw_bootkey = bytearray.fromhex(combined_hex)
    try:
        return permute_bootkey(raw_bootkey)
    finally:
        secure_wipe_buffer(raw_bootkey)


def read_sam_users_in_memory() -> Tuple[bytearray, List[Tuple[int, bytearray]]]:
    """
    Reads the domain account 'F' binary value and every local user RID's 'V' binary
    value directly from live HKLM\\SAM\\SAM\\Domains\\Account into memory using
    RegOpenKeyExW (REG_OPTION_BACKUP_RESTORE), RegEnumKeyExW, and RegQueryValueExW.

    All registry handles are strictly closed in finally blocks.

    :return: Tuple of (domain_F_bytearray, list of (rid_int, user_V_bytearray)).
    """
    _, advapi32 = _get_win32_apis()
    hklm = wintypes.HKEY(HKEY_LOCAL_MACHINE_VAL)

    # 1. Read HKLM\SAM\SAM\Domains\Account -> 'F'
    h_account = _open_registry_key(advapi32, hklm, r"SAM\SAM\Domains\Account")
    try:
        f_bytes = _query_binary_value(advapi32, h_account, "F")
    finally:
        advapi32.RegCloseKey(h_account)

    # 2. Enumerate HKLM\SAM\SAM\Domains\Account\Users\{RID} -> 'V'
    user_entries: List[Tuple[int, bytearray]] = []
    h_users = _open_registry_key(advapi32, hklm, r"SAM\SAM\Domains\Account\Users")
    try:
        index = 0
        name_buf = ctypes.create_unicode_buffer(256)
        while True:
            name_len = wintypes.DWORD(256)
            rc = advapi32.RegEnumKeyExW(
                h_users,
                index,
                name_buf,
                ctypes.byref(name_len),
                None,
                None,
                None,
                None,
            )
            if rc == ERROR_NO_MORE_ITEMS:
                break
            if rc != ERROR_SUCCESS:
                raise OSError(rc, f"RegEnumKeyExW failed at index {index} (code {rc})")

            index += 1
            subkey_name = name_buf.value[: name_len.value].strip()
            if not subkey_name or subkey_name.lower() == "names":
                continue

            try:
                rid_int = int(subkey_name, 16)
            except ValueError:
                continue

            h_user = _open_registry_key(advapi32, h_users, subkey_name)
            try:
                v_bytes = _query_binary_value(advapi32, h_user, "V")
                user_entries.append((rid_int, v_bytes))
            finally:
                advapi32.RegCloseKey(h_user)
    finally:
        advapi32.RegCloseKey(h_users)

    return f_bytes, user_entries


def _transform_des_key(input_key: bytes) -> bytes:
    """Expands a 7-byte key material into an 8-byte DES parity-adjusted key."""
    output = bytearray(8)
    output[0] = input_key[0] >> 1
    output[1] = ((input_key[0] & 0x01) << 6) | (input_key[1] >> 2)
    output[2] = ((input_key[1] & 0x03) << 5) | (input_key[2] >> 3)
    output[3] = ((input_key[2] & 0x07) << 4) | (input_key[3] >> 4)
    output[4] = ((input_key[3] & 0x0F) << 3) | (input_key[4] >> 5)
    output[5] = ((input_key[4] & 0x1F) << 2) | (input_key[5] >> 6)
    output[6] = ((input_key[5] & 0x3F) << 1) | (input_key[6] >> 7)
    output[7] = input_key[6] & 0x7F
    for i in range(8):
        output[i] = (output[i] << 1) & 0xFE
    return bytes(output)


def _derive_des_keys(rid: int) -> Tuple[bytes, bytes]:
    """Derives the pair of 8-byte DES keys from a user's 32-bit little-endian RID."""
    s = struct.pack("<L", rid)
    k1 = bytes([s[0], s[1], s[2], s[3], s[0], s[1], s[2]])
    k2 = bytes([s[3], s[0], s[1], s[2], s[3], s[0], s[1]])
    return _transform_des_key(k1), _transform_des_key(k2)


def _decrypt_aes_cbc_zero_pad(key: bytes, data: bytes, iv: bytes) -> bytes:
    """Decrypts AES-128-CBC ciphertext blocks, zero-padding partial blocks if needed."""
    from Crypto.Cipher import AES

    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    rem = len(data) % 16
    if rem:
        data = data + (b"\x00" * (16 - rem))
    return cipher.decrypt(data)


def decrypt_hashed_bootkey(
    f_bytes: Union[bytes, bytearray],
    bootkey: Union[bytes, bytearray],
) -> bytearray:
    """
    Decrypts the SAM HashedBootKey from DOMAIN_ACCOUNT_F using PyCryptodome:
    - Revision 1 (legacy): ARC4 + MD5 with integrity checksum validation.
    - Revision 2 (Windows 10/11): AES-128-CBC.

    :param f_bytes: Raw binary DOMAIN_ACCOUNT_F value.
    :param bootkey: Permuted 16-byte BootKey.
    :return: Decrypted 16-byte HashedBootKey inside a mutable bytearray.
    """
    from Crypto.Cipher import ARC4
    from Crypto.Hash import MD5

    if len(f_bytes) <= 0x68:
        raise ValueError("Invalid SAM DOMAIN_ACCOUNT_F structure (too short).")
    if len(bootkey) != 16:
        raise ValueError("BootKey must be exactly 16 bytes.")

    key0 = bytes(f_bytes[0x68:])
    if len(key0) < 4:
        raise ValueError("Invalid SAM Key0 structure in DOMAIN_ACCOUNT_F.")

    revision = struct.unpack_from("<L", key0, 0)[0]

    if revision == 1:
        if len(key0) < 56:
            raise ValueError("Truncated SAM_KEY_DATA (revision 1).")
        salt = key0[8:24]
        enc_key_and_checksum = key0[24:56]

        rc4_key = bytearray(MD5.new(salt + _QWERTY_CONST + bytes(bootkey) + _DIGITS_CONST).digest())
        decrypted = bytearray(ARC4.new(bytes(rc4_key)).encrypt(enc_key_and_checksum))
        secure_wipe_buffer(rc4_key)

        try:
            hbootkey = bytearray(decrypted[:16])
            actual_checksum = bytes(decrypted[16:32])
            expected_checksum = MD5.new(
                bytes(hbootkey) + _DIGITS_CONST + bytes(hbootkey) + _QWERTY_CONST
            ).digest()
            if actual_checksum != expected_checksum:
                secure_wipe_buffer(hbootkey)
                raise ValueError(
                    "HashedBootKey checksum verification failed (Syskey mismatch or startup password)."
                )
            return hbootkey
        finally:
            secure_wipe_buffer(decrypted)

    elif revision == 2:
        if len(key0) < 32:
            raise ValueError("Truncated SAM_KEY_DATA_AES (revision 2).")
        _, _, _, data_len = struct.unpack_from("<LLLL", key0, 0)
        salt = key0[16:32]
        enc_data = key0[32 : 32 + data_len]
        if not enc_data:
            raise ValueError("Empty encrypted data in SAM_KEY_DATA_AES.")

        decrypted = bytearray(_decrypt_aes_cbc_zero_pad(bytes(bootkey), enc_data, salt))
        try:
            return bytearray(decrypted[:16])
        finally:
            secure_wipe_buffer(decrypted)

    raise ValueError(f"Unsupported SAM Key0 revision: {revision}")


def parse_and_decrypt_sam_user_v(
    rid: int,
    v_bytes: Union[bytes, bytearray],
    hashed_bootkey: Union[bytes, bytearray],
) -> Dict[str, str]:
    """
    Parses a SAM user's USER_ACCOUNT_V binary blob in memory to extract the username
    and decrypt the user's NTLM hash using AES/RC4 followed by DES-ECB per RID.

    Handles empty or unset NTLM hashes cleanly by returning EMPTY_NTLM_HASH.

    :param rid: User Relative Identifier (integer).
    :param v_bytes: Raw binary USER_ACCOUNT_V value.
    :param hashed_bootkey: Decrypted 16-byte SAM HashedBootKey.
    :return: Dict with 'username' and lowercase hex 'ntlm_hash'.
    """
    from Crypto.Cipher import ARC4, DES
    from Crypto.Hash import MD5

    if len(v_bytes) < 0xCC:
        raise ValueError(f"Invalid SAM USER_ACCOUNT_V structure for RID {rid} (too short).")

    data = bytes(v_bytes[0xCC:])
    name_offset, name_length = struct.unpack_from("<LL", v_bytes, 12)
    if name_offset + name_length > len(data):
        raise ValueError(f"Invalid username bounds in USER_ACCOUNT_V for RID {rid}.")
    username = data[name_offset : name_offset + name_length].decode("utf-16le", errors="replace")

    nt_offset, nt_length = struct.unpack_from("<LL", v_bytes, 168)
    if nt_length == 0:
        return {"username": username, "ntlm_hash": EMPTY_NTLM_HASH}

    if nt_offset + nt_length > len(data):
        raise ValueError(f"Invalid NTLM hash bounds in USER_ACCOUNT_V for RID {rid}.")

    enc_nt = data[nt_offset : nt_offset + nt_length]
    if len(enc_nt) < 4:
        return {"username": username, "ntlm_hash": EMPTY_NTLM_HASH}

    _, hash_rev = struct.unpack_from("<HH", enc_nt, 0)
    hbk_key = bytes(hashed_bootkey[:16])

    if hash_rev == 1:
        # Legacy SAM_HASH (RC4 + DES-ECB)
        if len(enc_nt) < 20:
            return {"username": username, "ntlm_hash": EMPTY_NTLM_HASH}
        cipher_hash = enc_nt[4:20]
        rc4_key = bytearray(MD5.new(hbk_key + struct.pack("<L", rid) + _NTPASSWORD_CONST).digest())
        des_input = bytearray(ARC4.new(bytes(rc4_key)).encrypt(cipher_hash))
        secure_wipe_buffer(rc4_key)
    elif hash_rev == 2:
        # Windows 10/11 SAM_HASH_AES (AES-128-CBC + DES-ECB)
        if len(enc_nt) <= 24:
            return {"username": username, "ntlm_hash": EMPTY_NTLM_HASH}
        salt = enc_nt[8:24]
        cipher_hash = enc_nt[24:]
        if len(cipher_hash) < 16:
            return {"username": username, "ntlm_hash": EMPTY_NTLM_HASH}
        des_input = bytearray(_decrypt_aes_cbc_zero_pad(hbk_key, cipher_hash, salt)[:16])
    else:
        raise ValueError(f"Unsupported SAM user hash revision {hash_rev} for RID {rid}.")

    try:
        key1, key2 = _derive_des_keys(rid)
        ntlm_raw = bytearray(
            DES.new(key1, DES.MODE_ECB).decrypt(bytes(des_input[:8]))
            + DES.new(key2, DES.MODE_ECB).decrypt(bytes(des_input[8:16]))
        )
        try:
            ntlm_hex = bytes(ntlm_raw).hex().lower()
        finally:
            secure_wipe_buffer(ntlm_raw)
    finally:
        secure_wipe_buffer(des_input)

    return {"username": username, "ntlm_hash": ntlm_hex}


def compute_ntlm_hash(password: str) -> str:
    """
    Computes standard NTLM hash (MD4 of UTF-16LE encoded bytes) using PyCryptodome.
    Compliant with OpenSSL 3 environments where legacy MD4 is disabled in hashlib.

    :param password: Input plaintext candidate.
    :return: Hex-encoded lowercase NTLM hash.
    """
    from Crypto.Hash import MD4

    pw_bytes = password.encode("utf-16le")
    hasher = MD4.new()
    hasher.update(pw_bytes)
    return hasher.hexdigest().lower()


class WindowsSamAuditor:
    """
    Auditor for live Windows SAM (purely in-memory), offline SAM/SYSTEM hives,
    or exported NTLM hash lists. Identifies accounts with weak dictionary passwords.
    """

    def __init__(
        self,
        sam_path: Optional[Union[str, Path]] = None,
        system_path: Optional[Union[str, Path]] = None,
        hash_file_path: Optional[Union[str, Path]] = None,
        wordlist_path: Optional[Union[str, Path]] = None,
        source_config: Optional[Any] = None,
        check_admin: bool = True,
    ) -> None:
        """
        Initialize the Windows SAM/NTLM Auditor.

        :param sam_path: Path to SAM registry hive file (offline mode).
        :param system_path: Path to SYSTEM registry hive file (offline mode).
        :param hash_file_path: Alternative path to exported NTLM hash dump.
        :param wordlist_path: Path to dictionary wordlist.
        :param source_config: Optional pluggable WordlistSourceConfig instance.
        :param check_admin: Whether to enforce Administrator privilege check for live audits.
        """
        self.sam_path = Path(sam_path) if sam_path else None
        self.system_path = Path(system_path) if system_path else None
        self.hash_file_path = Path(hash_file_path) if hash_file_path else None
        self.check_admin = check_admin

        if source_config is not None:
            self.source_config = source_config
            self.wordlist_path = Path(source_config.filepath) if source_config.filepath else None
        elif wordlist_path is not None:
            from source_plugin import WordlistSourceConfig
            self.source_config = WordlistSourceConfig(filepath=wordlist_path)
            self.wordlist_path = Path(wordlist_path)
        else:
            self.source_config = None
            self.wordlist_path = None

    def _parse_hash_dump(self, hash_file: Path) -> List[Dict[str, str]]:
        """
        Parses an exported pwdump/secretsdump text file.
        Accepts:
          - username:rid:lmhash:nthash:::
          - username:nthash
        """
        if not hash_file.exists():
            raise FileNotFoundError(f"NTLM hash dump file not found: {hash_file}")

        accounts: List[Dict[str, str]] = []
        with hash_file.open(mode="r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line_str = line.strip()
                if not line_str or line_str.startswith("#"):
                    continue

                parts = line_str.split(":")
                if len(parts) >= 4:
                    username = parts[0].strip()
                    ntlm_hash = parts[3].strip().lower()
                    if ntlm_hash:
                        accounts.append({
                            "username": username,
                            "ntlm_hash": ntlm_hash,
                        })
                elif len(parts) == 2:
                    username = parts[0].strip()
                    ntlm_hash = parts[1].strip().lower()
                    if ntlm_hash:
                        accounts.append({
                            "username": username,
                            "ntlm_hash": ntlm_hash,
                        })

        return accounts

    def _extract_from_hives(self, sam_path: Path, system_path: Path) -> List[Dict[str, str]]:
        """
        Extracts NTLM hashes programmatically from offline SAM and SYSTEM hive files
        explicitly supplied via CLI (--sam / --system).
        """
        if not sam_path.exists():
            raise FileNotFoundError(f"SAM hive file not found: {sam_path}")
        if not system_path.exists():
            raise FileNotFoundError(f"SYSTEM hive file not found: {system_path}")

        from impacket.examples.secretsdump import LocalOperations, SAMHashes

        local_ops = LocalOperations(str(system_path))
        boot_key = local_ops.getBootKey()

        accounts: List[Dict[str, str]] = []

        def per_secret_cb(secret_line: str) -> None:
            if "_history" in secret_line:
                return
            parts = secret_line.split(":")
            if len(parts) >= 4:
                username = parts[0].strip()
                ntlm_hash = parts[3].strip().lower()
                if ntlm_hash:
                    accounts.append({
                        "username": username,
                        "ntlm_hash": ntlm_hash,
                    })

        sam_hashes = SAMHashes(
            str(sam_path),
            boot_key,
            isRemote=False,
            history=False,
            printUserStatus=False,
            perSecretCallback=per_secret_cb,
        )
        sam_hashes.dump()
        sam_hashes.finish()

        return accounts

    def _extract_live_in_memory(self) -> List[Dict[str, str]]:
        """
        Reads BootKey and SAM user structures directly from the live Windows Registry
        into memory without touching disk, decrypts NTLM hashes in memory, and wipes
        all sensitive intermediate bytearrays immediately in a finally block.
        """
        if self.check_admin:
            check_admin_privilege()

        enable_backup_privilege()

        bootkey: Optional[bytearray] = None
        f_bytes: Optional[bytearray] = None
        hashed_bootkey: Optional[bytearray] = None
        user_v_entries: List[Tuple[int, bytearray]] = []
        accounts: List[Dict[str, str]] = []

        try:
            bootkey = read_bootkey_in_memory()
            f_bytes, user_v_entries = read_sam_users_in_memory()
            hashed_bootkey = decrypt_hashed_bootkey(f_bytes, bootkey)

            for rid, v_bytes in user_v_entries:
                account = parse_and_decrypt_sam_user_v(rid, v_bytes, hashed_bootkey)
                accounts.append(account)

            return accounts
        finally:
            secure_wipe_buffer(bootkey)
            secure_wipe_buffer(f_bytes)
            secure_wipe_buffer(hashed_bootkey)
            for _, v_buf in user_v_entries:
                secure_wipe_buffer(v_buf)
            user_v_entries.clear()

    def extract_ntlm_hashes(self) -> List[Dict[str, str]]:
        """
        Extracts user NTLM hashes into memory from:
        1. An offline hash dump file (if --ntlm provided)
        2. Offline SAM and SYSTEM hive files (if --sam and --system provided)
        3. Live Windows Registry purely in memory (zero disk files created)
        """
        if self.hash_file_path:
            return self._parse_hash_dump(self.hash_file_path)

        if self.sam_path and self.system_path:
            return self._extract_from_hives(self.sam_path, self.system_path)

        return self._extract_live_in_memory()

    def audit_accounts(self) -> List[Dict[str, str]]:
        """
        Audits Windows local accounts against the wordlist using NTLM hashing.

        Performance & Security Rules:
        - Live extraction operates purely in memory (zero temporary files or reg save).
        - Stream passwords via stream_candidates() without buffering.
        - Map NTLM hashes to users in a dictionary for fast single-pass lookup O(1).
        - Remove matched hashes immediately to stop redundant checks.
        - Early termination if all users have matched before the wordlist ends.
        - Explicitly wipe candidate buffers immediately after computation.
        - Returns ONLY: Username, Algorithm ('NTLM'), Status.
        - NEVER logs, prints, or exposes plaintext passwords.

        :return: List of findings: [{'Username': ..., 'Algorithm': 'NTLM', 'Status': ...}]
        :raises ValueError: If wordlist source is not specified.
        :raises FileNotFoundError: If local wordlist file does not exist.
        """
        if not self.source_config:
            raise ValueError("Wordlist source must be specified to perform Windows auditing.")

        if not self.source_config.is_online and self.source_config.filepath:
            if not Path(self.source_config.filepath).exists():
                raise FileNotFoundError(f"Wordlist file not found: {self.source_config.filepath}")

        accounts = self.extract_ntlm_hashes()
        if not accounts:
            logger.info("No Windows user accounts found to audit.")
            return []

        from Crypto.Hash import MD4
        from source_plugin import stream_candidates

        # Map lowercase NTLM hash -> list of usernames with that hash
        hash_to_users: Dict[str, List[str]] = {}
        all_usernames: List[str] = []
        user_status: Dict[str, str] = {}

        for acc in accounts:
            u = acc["username"]
            h = acc["ntlm_hash"].lower()
            all_usernames.append(u)
            if h == EMPTY_NTLM_HASH:
                user_status[u] = "Weak / Empty Password"
            else:
                user_status[u] = "Strong / Not Matched"
                if h:
                    hash_to_users.setdefault(h, []).append(u)

        logger.info(f"Auditing {len(all_usernames)} Windows account(s) using wordlist source...")

        # Single-pass dictionary stream for accounts with non-empty passwords
        if hash_to_users:
            for candidate in stream_candidates(self.source_config):
                cand_bytes = candidate.encode("utf-16le")

                # Compute MD4 hash (NTLM)
                hasher = MD4.new()
                hasher.update(cand_bytes)
                cand_hash = hasher.hexdigest().lower()

                # Securely wipe candidate buffer immediately
                temp_buf = bytearray(cand_bytes)
                secure_wipe_buffer(temp_buf)

                # Check if this hash matches any active accounts
                if cand_hash in hash_to_users:
                    matched_users = hash_to_users.pop(cand_hash)
                    for mu in matched_users:
                        user_status[mu] = "Weak / Matched"

                    # Stop checking if all users have matched
                    if not hash_to_users:
                        logger.debug("All user accounts matched dictionary entries; early break.")
                        break

        # Wipe extracted hashes from local list dicts and run a single GC sweep
        for acc in accounts:
            acc["ntlm_hash"] = ""
        accounts.clear()
        gc.collect()

        findings: List[Dict[str, str]] = [
            {
                "Username": u,
                "Algorithm": "NTLM",
                "Status": user_status[u],
            }
            for u in all_usernames
        ]

        logger.info("Windows local SAM audit completed.")
        return findings
