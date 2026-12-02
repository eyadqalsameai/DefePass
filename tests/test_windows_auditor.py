"""
DefePass - Unit Tests for Pure In-Memory Windows SAM Auditor
Module: tests/test_windows_auditor.py

Verifies:
- Privilege check (IsUserAnAdmin == 0 vs != 0) and SeBackupPrivilege enabling.
- BootKey permutation and in-memory registry reading via advapi32 mocks.
- In-memory SAM F and V decryption for both Revision 2 (AES-128-CBC) and Revision 1 (RC4),
  plus empty/unset password handling (EMPTY_NTLM_HASH).
- NTLM hash computation using PyCryptodome MD4 (OpenSSL 3 safe).
- Pwdump/secretsdump parsing into memory structures.
- Zero disk artifacts during live auditing (no reg save, no .hive files created).
- Safe reporting (ONLY Username, Algorithm='NTLM', Status).
"""

import ctypes
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from Crypto.Cipher import AES, ARC4, DES
from Crypto.Hash import MD5

import windows_auditor
from windows_auditor import (
    EMPTY_NTLM_HASH,
    WindowsSamAuditor,
    _derive_des_keys,
    check_admin_privilege,
    compute_ntlm_hash,
    decrypt_hashed_bootkey,
    enable_backup_privilege,
    parse_and_decrypt_sam_user_v,
    permute_bootkey,
    read_bootkey_in_memory,
    read_sam_users_in_memory,
)


def _build_test_f_rev1(bootkey: bytes, hashed_bootkey: bytes, salt: bytes) -> bytearray:
    """Constructs a valid Revision 1 (RC4) DOMAIN_ACCOUNT_F binary blob."""
    header = bytearray(0x68)
    qwerty = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\x00"
    digits = b"0123456789012345678901234567890123456789\x00"

    checksum = MD5.new(hashed_bootkey + digits + hashed_bootkey + qwerty).digest()
    rc4_key = MD5.new(salt + qwerty + bootkey + digits).digest()
    enc_payload = ARC4.new(rc4_key).encrypt(hashed_bootkey + checksum)

    key0 = struct.pack("<LL", 1, 64) + salt + enc_payload[:16] + enc_payload[16:32] + (b"\x00" * 8)
    return bytearray(header + key0)


def _build_test_f_rev2(bootkey: bytes, hashed_bootkey: bytes, salt: bytes) -> bytearray:
    """Constructs a valid Revision 2 (AES-128-CBC) DOMAIN_ACCOUNT_F binary blob."""
    header = bytearray(0x68)
    enc_data = AES.new(bootkey, AES.MODE_CBC, iv=salt).encrypt(hashed_bootkey)
    key0 = struct.pack("<LLLL", 2, 32 + len(enc_data), 0, len(enc_data)) + salt + enc_data
    return bytearray(header + key0)


def _build_test_user_v(
    username: str,
    rid: int,
    hashed_bootkey: bytes,
    ntlm_raw: bytes,
    revision: int,
    salt: bytes = b"\x11" * 16,
    empty_nt_field: bool = False,
) -> bytearray:
    """Constructs a valid USER_ACCOUNT_V binary blob for Revision 1 (RC4) or Revision 2 (AES)."""
    name_bytes = username.encode("utf-16le")

    if empty_nt_field:
        nt_blob = b""
    else:
        key1, key2 = _derive_des_keys(rid)
        des_encrypted = (
            DES.new(key1, DES.MODE_ECB).encrypt(ntlm_raw[:8])
            + DES.new(key2, DES.MODE_ECB).encrypt(ntlm_raw[8:16])
        )
        if revision == 1:
            rc4_key = MD5.new(hashed_bootkey + struct.pack("<L", rid) + b"NTPASSWORD\x00").digest()
            cipher_hash = ARC4.new(rc4_key).encrypt(des_encrypted)
            nt_blob = struct.pack("<HH", 0, 1) + cipher_hash
        elif revision == 2:
            cipher_hash = AES.new(hashed_bootkey, AES.MODE_CBC, iv=salt).encrypt(des_encrypted)
            nt_blob = struct.pack("<HHL", 0, 2, 0) + salt + cipher_hash
        else:
            raise ValueError(f"Unexpected revision: {revision}")

    v_header = bytearray(0xCC)
    name_offset = 0
    name_length = len(name_bytes)
    nt_offset = len(name_bytes)
    nt_length = len(nt_blob)

    struct.pack_into("<LL", v_header, 12, name_offset, name_length)
    struct.pack_into("<LL", v_header, 168, nt_offset, nt_length)

    return bytearray(bytes(v_header) + name_bytes + nt_blob)


class TestWindowsSamAuditor(unittest.TestCase):
    """Test suite for pure in-memory WindowsSamAuditor."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_dir_path = Path(self.temp_dir.name)

        self.wordlist_content = "wrongpass\npassword\nPassword123!\nsunshine\n"
        self.wordlist_file = self.temp_dir_path / "wordlist.txt"
        self.wordlist_file.write_text(self.wordlist_content, encoding="utf-8")

        self.hash_dump_content = (
            "# Exported NTLM hashes\n"
            "Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n"
            "UserWeak:1001:aad3b435b51404eeaad3b435b51404ee:2b576acbe6bcfda7294d6bd18041b8fe:::\n"
            "UserStrong:1002:aad3b435b51404eeaad3b435b51404ee:6b27e8a946b21617ab6f671239cf20dc:::\n"
            "DisabledGuest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
        )
        self.hash_file = self.temp_dir_path / "hashes.txt"
        self.hash_file.write_text(self.hash_dump_content, encoding="utf-8")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_compute_ntlm_hash_known_vectors(self) -> None:
        """Verify NTLM hash matches standard reference vectors using PyCryptodome MD4."""
        self.assertEqual(compute_ntlm_hash(""), EMPTY_NTLM_HASH)
        self.assertEqual(compute_ntlm_hash("password"), "8846f7eaee8fb117ad06bdd830b7586c")
        self.assertEqual(compute_ntlm_hash("Password123!"), "2b576acbe6bcfda7294d6bd18041b8fe")

    def test_check_admin_privilege_non_admin(self) -> None:
        """Verify PermissionError raised when not running as Administrator."""
        with patch("windows_auditor.os.name", "nt"), \
             patch("ctypes.windll.shell32.IsUserAnAdmin", return_value=0, create=True):
            with self.assertRaises(PermissionError) as ctx:
                check_admin_privilege()
            self.assertIn("Administrator", str(ctx.exception))

    def test_check_admin_privilege_admin(self) -> None:
        """Verify check passes when running as Administrator."""
        with patch("windows_auditor.os.name", "nt"), \
             patch("ctypes.windll.shell32.IsUserAnAdmin", return_value=1, create=True):
            try:
                check_admin_privilege()
            except PermissionError:
                self.fail("check_admin_privilege raised PermissionError for Admin.")

    def test_bootkey_permutation(self) -> None:
        """Verify standard 16-byte Windows BootKey permutation."""
        raw = bytes(range(16))
        expected = bytearray([8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7])
        self.assertEqual(permute_bootkey(raw), expected)

        with self.assertRaises(ValueError):
            permute_bootkey(b"\x00" * 15)

    def test_decrypt_sam_f_and_v_aes_revision2(self) -> None:
        """Verify in-memory decryption of Windows 10/11 Revision 2 (AES-128-CBC) F and V structures."""
        bootkey = bytes.fromhex("0123456789abcdef0123456789abcdef")
        hbootkey = bytes.fromhex("fedcba9876543210fedcba9876543210")
        f_salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        v_salt = bytes.fromhex("ffeeddccbbaa99887766554433221100")

        f_blob = _build_test_f_rev2(bootkey, hbootkey, f_salt)
        decrypted_hbk = decrypt_hashed_bootkey(f_blob, bootkey)
        self.assertEqual(bytes(decrypted_hbk), hbootkey)

        # User with password 'Password123!'
        expected_ntlm_hex = compute_ntlm_hash("Password123!")
        v_blob = _build_test_user_v(
            username="AliceAdmin",
            rid=1001,
            hashed_bootkey=hbootkey,
            ntlm_raw=bytes.fromhex(expected_ntlm_hex),
            revision=2,
            salt=v_salt,
        )
        parsed = parse_and_decrypt_sam_user_v(1001, v_blob, decrypted_hbk)
        self.assertEqual(parsed["username"], "AliceAdmin")
        self.assertEqual(parsed["ntlm_hash"], expected_ntlm_hex)

        # User with empty/unset password (nt_length == 0)
        v_empty = _build_test_user_v(
            username="Guest",
            rid=501,
            hashed_bootkey=hbootkey,
            ntlm_raw=b"",
            revision=2,
            empty_nt_field=True,
        )
        parsed_empty = parse_and_decrypt_sam_user_v(501, v_empty, decrypted_hbk)
        self.assertEqual(parsed_empty["username"], "Guest")
        self.assertEqual(parsed_empty["ntlm_hash"], EMPTY_NTLM_HASH)

    def test_decrypt_sam_f_and_v_rc4_revision1(self) -> None:
        """Verify in-memory decryption of legacy Revision 1 (RC4 + MD5) F and V structures."""
        bootkey = bytes.fromhex("112233445566778899aabbccddeeff00")
        hbootkey = bytes.fromhex("aabbccddeeff00112233445566778899")
        f_salt = bytes.fromhex("cafebabecafebabecafebabecafebabe")

        f_blob = _build_test_f_rev1(bootkey, hbootkey, f_salt)
        decrypted_hbk = decrypt_hashed_bootkey(f_blob, bootkey)
        self.assertEqual(bytes(decrypted_hbk), hbootkey)

        # Wrong bootkey should fail checksum verification
        with self.assertRaises(ValueError):
            decrypt_hashed_bootkey(f_blob, b"\x00" * 16)

        expected_ntlm_hex = compute_ntlm_hash("password")
        v_blob = _build_test_user_v(
            username="LegacyUser",
            rid=500,
            hashed_bootkey=hbootkey,
            ntlm_raw=bytes.fromhex(expected_ntlm_hex),
            revision=1,
        )
        parsed = parse_and_decrypt_sam_user_v(500, v_blob, decrypted_hbk)
        self.assertEqual(parsed["username"], "LegacyUser")
        self.assertEqual(parsed["ntlm_hash"], expected_ntlm_hex)

    def test_enable_backup_privilege_and_registry_readers_mocked(self) -> None:
        """Verify enable_backup_privilege, read_bootkey_in_memory, and read_sam_users_in_memory close handles."""
        mock_kernel32 = MagicMock()
        mock_advapi32 = MagicMock()

        mock_kernel32.GetCurrentProcess.return_value = 0x100
        mock_advapi32.OpenProcessToken.return_value = 1
        mock_advapi32.LookupPrivilegeValueW.return_value = 1
        mock_advapi32.AdjustTokenPrivileges.return_value = 1

        with patch("windows_auditor._get_win32_apis", return_value=(mock_kernel32, mock_advapi32)), \
             patch("ctypes.get_last_error", return_value=0):
            enable_backup_privilege()
            mock_kernel32.CloseHandle.assert_called_once()

        # Verify ERROR_NOT_ALL_ASSIGNED raises PermissionError and still closes handle
        mock_kernel32.CloseHandle.reset_mock()
        with patch("windows_auditor._get_win32_apis", return_value=(mock_kernel32, mock_advapi32)), \
             patch("ctypes.get_last_error", return_value=1300):
            with self.assertRaises(PermissionError):
                enable_backup_privilege()
            mock_kernel32.CloseHandle.assert_called_once()

    def test_read_bootkey_in_memory_mocked_registry(self) -> None:
        """Verify read_bootkey_in_memory queries LSA subkeys and closes every HKEY handle."""
        mock_kernel32 = MagicMock()
        mock_advapi32 = MagicMock()

        class_values = {
            "SYSTEM\\CurrentControlSet\\Control\\Lsa\\JD": "00010203",
            "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Skew1": "04050607",
            "SYSTEM\\CurrentControlSet\\Control\\Lsa\\GBG": "08090a0b",
            "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Data": "0c0d0e0f",
        }
        handle_to_subkey = {}
        next_handle = [100]

        def fake_open(root, subkey, opts, access, out_hkey):
            h = next_handle[0]
            next_handle[0] += 1
            handle_to_subkey[h] = subkey
            ctypes.cast(out_hkey._obj if hasattr(out_hkey, "_obj") else ctypes.byref(out_hkey), ctypes.POINTER(ctypes.c_void_p))
            # Assign directly to passed byref target
            out_hkey._obj.value = h
            return 0

        def fake_query_info(h_key, class_buf, class_len, *args):
            key_val = h_key.value if hasattr(h_key, "value") else h_key
            text = class_values[handle_to_subkey[key_val]]
            for idx, ch in enumerate(text):
                class_buf[idx] = ch
            class_buf[len(text)] = "\x00"
            class_len._obj.value = len(text)
            return 0

        mock_advapi32.RegOpenKeyExW.side_effect = fake_open
        mock_advapi32.RegQueryInfoKeyW.side_effect = fake_query_info
        mock_advapi32.RegCloseKey.return_value = 0

        with patch("windows_auditor._get_win32_apis", return_value=(mock_kernel32, mock_advapi32)):
            bk = read_bootkey_in_memory()

        expected = bytearray([8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7])
        self.assertEqual(bk, expected)
        self.assertEqual(mock_advapi32.RegCloseKey.call_count, 4)

    def test_read_sam_users_in_memory_mocked_registry(self) -> None:
        """Verify read_sam_users_in_memory reads F and user V blobs, skips Names, and closes handles."""
        mock_kernel32 = MagicMock()
        mock_advapi32 = MagicMock()

        fake_f = b"FAKE_DOMAIN_F_DATA"
        fake_v_500 = b"FAKE_USER_500_V"
        fake_v_1001 = b"FAKE_USER_1001_V"

        handle_to_name = {}
        next_handle = [200]
        enum_names = ["Names", "000001F4", "000003E9"]

        def fake_open(root, subkey, opts, access, out_hkey):
            h = next_handle[0]
            next_handle[0] += 1
            handle_to_name[h] = subkey
            out_hkey._obj.value = h
            return 0

        def fake_enum(h_key, index, name_buf, name_len, *args):
            if index >= len(enum_names):
                return 259  # ERROR_NO_MORE_ITEMS
            text = enum_names[index]
            for idx, ch in enumerate(text):
                name_buf[idx] = ch
            name_buf[len(text)] = "\x00"
            name_len._obj.value = len(text)
            return 0

        def fake_query_val(h_key, value_name, reserved, val_type, lp_data, lpcb_data):
            key_val = h_key.value if hasattr(h_key, "value") else h_key
            key_name = handle_to_name[key_val]
            if value_name == "F":
                payload = fake_f
            elif value_name == "V" and key_name == "000001F4":
                payload = fake_v_500
            elif value_name == "V" and key_name == "000003E9":
                payload = fake_v_1001
            else:
                return 2
            lpcb_data._obj.value = len(payload)
            if lp_data:
                for i, b_val in enumerate(payload):
                    lp_data[i] = b_val
            return 0

        mock_advapi32.RegOpenKeyExW.side_effect = fake_open
        mock_advapi32.RegEnumKeyExW.side_effect = fake_enum
        mock_advapi32.RegQueryValueExW.side_effect = fake_query_val
        mock_advapi32.RegCloseKey.return_value = 0

        with patch("windows_auditor._get_win32_apis", return_value=(mock_kernel32, mock_advapi32)):
            f_out, users_out = read_sam_users_in_memory()

        self.assertEqual(bytes(f_out), fake_f)
        self.assertEqual(len(users_out), 2)
        self.assertEqual(users_out[0][0], 0x1F4)
        self.assertEqual(bytes(users_out[0][1]), fake_v_500)
        self.assertEqual(users_out[1][0], 0x3E9)
        self.assertEqual(bytes(users_out[1][1]), fake_v_1001)
        # 1 Account + 1 Users + 2 RID keys = 4 handles opened and closed
        self.assertEqual(mock_advapi32.RegCloseKey.call_count, 4)

    def test_parse_hash_dump(self) -> None:
        """Verify parsing of exported pwdump / secretsdump lines into memory."""
        auditor = WindowsSamAuditor(
            hash_file_path=self.hash_file,
            check_admin=False,
        )
        accounts = auditor.extract_ntlm_hashes()
        self.assertEqual(len(accounts), 4)

        usernames = [a["username"] for a in accounts]
        self.assertIn("Administrator", usernames)
        self.assertIn("UserWeak", usernames)
        self.assertIn("UserStrong", usernames)
        self.assertIn("DisabledGuest", usernames)

    def test_audit_accounts_detection_and_safe_reporting(self) -> None:
        """Verify offline hash dump audit findings contain ONLY safe fields."""
        auditor = WindowsSamAuditor(
            hash_file_path=self.hash_file,
            wordlist_path=self.wordlist_file,
            check_admin=False,
        )
        findings = auditor.audit_accounts()

        self.assertEqual(len(findings), 4)
        findings_map = {f["Username"]: f for f in findings}

        self.assertEqual(findings_map["Administrator"]["Status"], "Weak / Matched")
        self.assertEqual(findings_map["UserWeak"]["Status"], "Weak / Matched")
        self.assertEqual(findings_map["UserStrong"]["Status"], "Strong / Not Matched")
        self.assertEqual(findings_map["DisabledGuest"]["Status"], "Weak / Empty Password")

        for item in findings:
            self.assertEqual(set(item.keys()), {"Username", "Algorithm", "Status"})
            clean_str = (
                str(item)
                .lower()
                .replace("'status': 'weak / matched'", "")
                .replace("'status': 'weak / empty password'", "")
            )
            self.assertNotIn("password", clean_str)
            self.assertNotIn("password123!", clean_str)

    def test_live_in_memory_audit_writes_zero_disk_files_and_wipes_buffers(self) -> None:
        """
        Verify live Windows auditing runs purely in memory without reg save or temporary files,
        and wipes sensitive BootKey/HashedBootKey/F/V bytearrays cleanly in finally.
        """
        bootkey = bytearray.fromhex("0123456789abcdef0123456789abcdef")
        hbootkey = bytes.fromhex("fedcba9876543210fedcba9876543210")
        f_salt = bytes.fromhex("00112233445566778899aabbccddeeff")
        v_salt = bytes.fromhex("ffeeddccbbaa99887766554433221100")

        f_blob = _build_test_f_rev2(bytes(bootkey), hbootkey, f_salt)
        v_admin = _build_test_user_v(
            username="LocalAdmin",
            rid=500,
            hashed_bootkey=hbootkey,
            ntlm_raw=bytes.fromhex(compute_ntlm_hash("password")),
            revision=2,
            salt=v_salt,
        )
        v_guest = _build_test_user_v(
            username="LocalGuest",
            rid=501,
            hashed_bootkey=hbootkey,
            ntlm_raw=b"",
            revision=2,
            empty_nt_field=True,
        )
        user_entries = [(500, v_admin), (501, v_guest)]

        # Ensure export_live_hives does not exist on windows_auditor module
        self.assertFalse(hasattr(windows_auditor, "export_live_hives"))

        auditor = WindowsSamAuditor(
            wordlist_path=self.wordlist_file,
            check_admin=False,
        )

        with patch("windows_auditor.enable_backup_privilege") as mock_priv, \
             patch("windows_auditor.read_bootkey_in_memory", return_value=bootkey), \
             patch("windows_auditor.read_sam_users_in_memory", return_value=(f_blob, user_entries)):
            findings = auditor.audit_accounts()

        mock_priv.assert_called_once()
        findings_map = {f["Username"]: f for f in findings}
        self.assertEqual(findings_map["LocalAdmin"]["Status"], "Weak / Matched")
        self.assertEqual(findings_map["LocalGuest"]["Status"], "Weak / Empty Password")

        # Sensitive buffers must be wiped to zeroes after live audit
        self.assertEqual(bootkey, bytearray(len(bootkey)))
        self.assertEqual(f_blob, bytearray(len(f_blob)))
        self.assertEqual(v_admin, bytearray(len(v_admin)))
        self.assertEqual(v_guest, bytearray(len(v_guest)))


if __name__ == "__main__":
    unittest.main()
