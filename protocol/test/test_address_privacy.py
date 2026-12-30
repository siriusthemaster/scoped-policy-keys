#!/usr/bin/env python3
"""Address derivation and display must not touch network, storage, or the clipboard."""

import builtins
import socket
import sys
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import addressing  # noqa: E402


class AddressPrivacyTest(unittest.TestCase):
    def test_derivation_and_display_make_no_outbound_calls_or_writes(self):
        calls = {
            "socket": 0,
            "fetch": 0,
            "open_write": 0,
            "storage": 0,
            "indexeddb": 0,
            "websocket": 0,
            "clipboard": 0,
        }
        real_socket = socket.socket
        real_open = builtins.open
        real_urlopen = urllib.request.urlopen

        def guarded_socket(*args, **kwargs):
            calls["socket"] += 1
            return real_socket(*args, **kwargs)

        def guarded_urlopen(*args, **kwargs):
            calls["fetch"] += 1
            return real_urlopen(*args, **kwargs)

        def guarded_open(file, mode="r", *args, **kwargs):
            if any(flag in str(mode) for flag in ("w", "a", "x", "+")):
                calls["open_write"] += 1
            return real_open(file, mode, *args, **kwargs)

        def guarded_storage(*_args, **_kwargs):
            calls["storage"] += 1
            raise AssertionError("storage write")

        def guarded_indexeddb(*_args, **_kwargs):
            calls["indexeddb"] += 1
            raise AssertionError("indexeddb write")

        def guarded_websocket(*_args, **_kwargs):
            calls["websocket"] += 1
            raise AssertionError("websocket call")

        def guarded_clipboard(*_args, **_kwargs):
            calls["clipboard"] += 1
            raise AssertionError("clipboard write")

        secret = bytes([0x11]) * 32
        policy = bytes([0x22]) * 32
        with mock.patch("socket.socket", guarded_socket), mock.patch(
            "urllib.request.urlopen", guarded_urlopen
        ), mock.patch("builtins.open", guarded_open), mock.patch.dict(
            "sys.modules",
            {
                "localStorage": mock.Mock(setItem=guarded_storage),
                "indexedDB": mock.Mock(open=guarded_indexeddb),
                "WebSocket": guarded_websocket,
                "clipboard": mock.Mock(writeText=guarded_clipboard),
            },
        ):
            location = addressing.policy_key(secret, policy)
            digest = addressing.sender_policy_hash(secret, 0, location)
            shown = addressing.show_receive_address(
                "0x" + "11" * 20,
                chain_id=31337,
                expected_chain_id=31337,
                factory_code="0x6000",
                account_code="0x6000",
                deployed=True,
            )

        self.assertEqual(len(digest), 32)
        self.assertEqual(shown, "0x" + "11" * 20)
        self.assertEqual(calls["socket"], 0)
        self.assertEqual(calls["fetch"], 0)
        self.assertEqual(calls["open_write"], 0)
        self.assertEqual(calls["storage"], 0)
        self.assertEqual(calls["indexeddb"], 0)
        self.assertEqual(calls["websocket"], 0)
        self.assertEqual(calls["clipboard"], 0)
        self.assertFalse(Path("/tmp/scoped-address-leak").exists())

    def test_address_is_hidden_until_chain_and_deployment_are_verified(self):
        address = "0x" + "22" * 20
        with self.assertRaises(ValueError):
            addressing.show_receive_address(
                address,
                chain_id=1,
                expected_chain_id=31337,
                factory_code="0x6000",
                account_code="0x6000",
                deployed=True,
            )
        with self.assertRaises(ValueError):
            addressing.show_receive_address(
                address,
                chain_id=31337,
                expected_chain_id=31337,
                factory_code="0x",
                account_code="0x6000",
                deployed=True,
            )
        with self.assertRaises(ValueError):
            addressing.show_receive_address(
                address,
                chain_id=31337,
                expected_chain_id=31337,
                factory_code="0x6000",
                account_code="0x",
                deployed=True,
            )


if __name__ == "__main__":
    unittest.main()
