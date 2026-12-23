"""Unit tests for ApexPPPoEGuard core logic (safe on CI runners without PPPoE)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(REPO_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from apex_pppoe_guard import __version__, config, monitor, win_net  # noqa: E402


class TestConfigAndParsing(unittest.TestCase):
    def test_version_present(self) -> None:
        self.assertTrue(__version__)

    def test_utf8_bom_config_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "config.json")
            data = {"entry_name": "宽带连接", "minimize_to_tray": False, "poll_interval_sec": 0.01}
            with open(cfg_path, "w", encoding="utf-8-sig") as fh:
                json.dump(data, fh, ensure_ascii=False)
            loaded = config.load_config(path=cfg_path)
            self.assertEqual(loaded.entry_name, "宽带连接")
            self.assertFalse(loaded.minimize_to_tray)
            self.assertGreaterEqual(loaded.poll_interval_sec, 0.2)

    def test_save_and_sanitize_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "config.json")
            cfg = config.AppConfig(
                entry_name="TestPPPoE",
                monitor_mode="invalid",
                initial_backoff_sec=50.0,
                max_backoff_sec=10.0,
                probe_fail_threshold=1,
            )
            config.save_config(cfg, path=cfg_path)
            loaded = config.load_config(path=cfg_path)
            self.assertEqual(loaded.monitor_mode, "always")
            self.assertEqual(loaded.max_backoff_sec, loaded.initial_backoff_sec)
            self.assertEqual(loaded.probe_fail_threshold, 2)

    def test_parse_event_10001_xml(self) -> None:
        xml = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
<System><EventID>10001</EventID><TimeCreated SystemTime='2026-12-22T11:18:34.6621026Z'/></System>
<EventData><Data Name='Name'>宽带连接</Data></EventData></Event>"""
        name, ts = win_net._parse_event_xml_disconnect(xml)
        self.assertEqual(name, "宽带连接")
        self.assertIsNotNone(ts)
        self.assertGreater(ts or 0.0, 1797938300.0)


class TestMonitorStateMachine(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = config.setup_logger()
        self.logger.disabled = True
        self.cfg = config.AppConfig(
            entry_name="宽带连接",
            adapter_alias="以太网",
            auto_redial_enabled=True,
            monitor_mode="always",
            poll_interval_sec=0.5,
            stabilize_delay_sec=0.0,
            initial_backoff_sec=1.0,
            max_backoff_sec=15.0,
            max_consecutive_auth_errors=3,
            check_adapter_link=True,
            auto_enable_adapter=False,
            zombie_detect_enabled=True,
            probe_interval_sec=0.05,
            probe_fail_threshold=3,
            notify_on_events=False,
        )
        self.up_adapter = win_net.EthernetAdapterInfo("以太网", "Test NIC", 6, 1, 1, 1, 1000)
        self.zombie_conn = win_net.ActiveRasConnection("宽带连接", 999, "pppoe", "WAN Miniport", "pb", "192.0.2.10", luid=42)
        self.fresh_conn = win_net.ActiveRasConnection("宽带连接", 1000, "pppoe", "WAN Miniport", "pb", "192.0.2.10", luid=42)

    def test_auth_lock_after_three_691(self) -> None:
        svc = monitor.PPPoEGuardService(self.cfg, self.logger)
        with patch("apex_pppoe_guard.win_net.get_active_connections", return_value=[]), \
             patch("apex_pppoe_guard.win_net.check_saved_credentials", return_value=(True, "ok")), \
             patch("apex_pppoe_guard.win_net.dial_entry", return_value=(691, "auth fail", 0)):
            s1 = svc._attempt_dial(self.cfg, is_manual=False)
            s2 = svc._attempt_dial(self.cfg, is_manual=False)
            s3 = svc._attempt_dial(self.cfg, is_manual=False)
        self.assertEqual(s1.state, monitor.STATE_BACKOFF)
        self.assertEqual(s2.state, monitor.STATE_BACKOFF)
        self.assertEqual(s3.state, monitor.STATE_AUTH_LOCKED)

    def test_port_busy_756_no_failure_increment(self) -> None:
        svc = monitor.PPPoEGuardService(self.cfg, self.logger)
        with patch("apex_pppoe_guard.win_net.get_active_connections", return_value=[]), \
             patch("apex_pppoe_guard.win_net.check_saved_credentials", return_value=(True, "ok")), \
             patch("apex_pppoe_guard.win_net.dial_entry", return_value=(756, "already dialing", 0)):
            snap = svc._attempt_dial(self.cfg, is_manual=False)
        self.assertEqual(snap.state, monitor.STATE_BACKOFF)
        self.assertEqual(svc._consecutive_failures, 0)

    def test_missing_credentials_blocks_dial(self) -> None:
        svc = monitor.PPPoEGuardService(self.cfg, self.logger)
        with patch("apex_pppoe_guard.win_net.get_active_connections", return_value=[]), \
             patch("apex_pppoe_guard.win_net.check_saved_credentials", return_value=(False, "missing")), \
             patch("apex_pppoe_guard.win_net.dial_entry") as mock_dial:
            snap = svc._attempt_dial(self.cfg, is_manual=False)
        self.assertEqual(snap.state, monitor.STATE_NEED_CREDENTIAL)
        mock_dial.assert_not_called()

    def test_backoff_progression_capped(self) -> None:
        svc = monitor.PPPoEGuardService(self.cfg, self.logger)
        with patch("apex_pppoe_guard.win_net.get_active_connections", return_value=[]), \
             patch("apex_pppoe_guard.win_net.check_saved_credentials", return_value=(True, "ok")), \
             patch("apex_pppoe_guard.win_net.dial_entry", return_value=(651, "err", 0)):
            delays = [svc._attempt_dial(self.cfg, is_manual=False).countdown_sec for _ in range(4)]
        self.assertLessEqual(delays[0], delays[1])
        self.assertLessEqual(delays[1], delays[2])
        self.assertLessEqual(max(delays), 15)

    def test_layer3_silent_drop_hangup_and_redial(self) -> None:
        svc = monitor.PPPoEGuardService(self.cfg, self.logger)
        calls = {"hung_up": [], "dialed": 0, "probe_n": 0}
        done = threading.Event()

        def mock_probe(_ip, iface_index=0, timeout_sec=0.6):
            calls["probe_n"] += 1
            if calls["probe_n"] == 1:
                return True, "223.5.5.5:53", 12.0
            return False, "timeout", 600.0

        def mock_active():
            if calls["dialed"] > 0:
                return [self.fresh_conn]
            return [] if 999 in calls["hung_up"] else [self.zombie_conn]

        def mock_hangup(h, wait_sec=0.6):
            calls["hung_up"].append(h)
            return 0

        def mock_dial(_entry, timeout_sec=25.0):
            calls["dialed"] += 1
            done.set()
            return 0, "ok", 1000

        with patch("apex_pppoe_guard.win_net.get_active_connections", side_effect=mock_active), \
             patch("apex_pppoe_guard.win_net.get_adapter_status", return_value=self.up_adapter), \
             patch("apex_pppoe_guard.win_net.get_interface_info_by_luid", return_value=(12, win_net.IF_OPER_STATUS_UP)), \
             patch("apex_pppoe_guard.win_net.check_saved_credentials", return_value=(True, "ok")), \
             patch("apex_pppoe_guard.win_net.probe_pppoe_connectivity", side_effect=mock_probe), \
             patch("apex_pppoe_guard.win_net.hangup_connection", side_effect=mock_hangup), \
             patch("apex_pppoe_guard.win_net.dial_entry", side_effect=mock_dial), \
             patch.object(svc._ras_watcher, "start", return_value=False), \
             patch.object(svc._np_watcher, "start", return_value=False):
            svc.start()
            self.assertTrue(done.wait(timeout=4.0), f"zombie redial did not trigger: {calls}")
            svc.stop()
        self.assertIn(999, calls["hung_up"])
        self.assertEqual(calls["dialed"], 1)
        self.assertGreaterEqual(calls["probe_n"], 4)

    def test_layer2_networkprofile_10001_hangup_and_redial(self) -> None:
        svc = monitor.PPPoEGuardService(self.cfg, self.logger)
        calls = {"hung_up": [], "dialed": 0}
        done = threading.Event()

        def mock_active():
            if calls["dialed"] > 0:
                return [self.fresh_conn]
            return [] if 999 in calls["hung_up"] else [self.zombie_conn]

        def mock_dial(_entry, timeout_sec=25.0):
            calls["dialed"] += 1
            done.set()
            return 0, "ok", 1000

        with patch("apex_pppoe_guard.win_net.get_active_connections", side_effect=mock_active), \
             patch("apex_pppoe_guard.win_net.get_adapter_status", return_value=self.up_adapter), \
             patch("apex_pppoe_guard.win_net.get_interface_info_by_luid", return_value=(12, win_net.IF_OPER_STATUS_UP)), \
             patch("apex_pppoe_guard.win_net.check_saved_credentials", return_value=(True, "ok")), \
             patch("apex_pppoe_guard.win_net.probe_pppoe_connectivity", return_value=(True, "223.5.5.5:53", 12.0)), \
             patch("apex_pppoe_guard.win_net.hangup_connection", side_effect=lambda h, wait_sec=0.6: calls["hung_up"].append(h) or 0), \
             patch("apex_pppoe_guard.win_net.dial_entry", side_effect=mock_dial), \
             patch.object(svc._ras_watcher, "start", return_value=False), \
             patch.object(svc._np_watcher, "start", return_value=False):
            svc.start()
            time.sleep(0.25)
            svc._on_np_disconnect("宽带连接", time.time() + 1.0)
            self.assertTrue(done.wait(timeout=2.5), f"Layer 2 redial did not trigger: {calls}")
            svc.stop()
        self.assertIn(999, calls["hung_up"])
        self.assertEqual(calls["dialed"], 1)


if __name__ == "__main__":
    unittest.main()
