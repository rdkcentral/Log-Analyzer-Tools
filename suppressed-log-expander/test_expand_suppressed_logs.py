#!/usr/bin/env python3
"""Tests for expand_suppressed_logs.py (run: python3 -m unittest test_expand_suppressed_logs)."""

import io
import os
import tarfile
import tempfile
import unittest

import expand_suppressed_logs as X


def records(text):
    return X.group_records(text.rstrip('\n').split('\n'))[1]


def messages(text):
    return [r.msg for r in records(text)]


class RdkLoggerSummaries(unittest.TestCase):

    def test_periodic_single_message(self):
        text = (
            "2026-12-15T11:55:03.006729 [INFO ] [HOTSPOT] [21650] [PERIODIC TEST] Health check ping\n"
            "2026-12-15T11:55:05.006890 [INFO ] [HOTSPOT] [21650] [PERIODIC TEST] Health check ping\n"
            "2026-12-15T11:55:33.011436 [INFO ] [HOTSPOT] [21650] [SUPPRESS] \"[PERIODIC TEST] Health check ping\" "
            "repeated 13 times (periodic ~every 2s, 11:55:05-11:55:31)\n"
            "2026-12-15T11:55:33.011607 [INFO ] [HOTSPOT] [21650] [PERIODIC TEST] Done, breaking pattern\n")
        out, stats = X.expand_text(text)
        recs = records(out)
        self.assertEqual(messages(out), ['[PERIODIC TEST] Health check ping'] * 15 + ['[PERIODIC TEST] Done, breaking pattern'])
        self.assertEqual(stats.restored, 13)
        restored = recs[2:15]
        self.assertTrue(all(r.raw[26:].startswith(' [INFO ] [HOTSPOT] [21650] ') for r in restored))
        self.assertEqual(restored[-1].dt.strftime('%H:%M:%S'), '11:55:31')   # last one in the window's last second
        gaps = {round((b.dt - a.dt).total_seconds(), 1) for a, b in zip(recs[1:15], recs[2:15])}
        self.assertEqual(gaps, {2.0})

    def test_sporadic_uses_exact_at_times(self):
        text = (
            "2026-12-15T12:01:41.045128 [INFO ] [HOTSPOT] [21650] [SPORADIC PAT] Connect attempt to server\n"
            "2026-12-15T12:01:43.045465 [INFO ] [HOTSPOT] [21650] [SPORADIC PAT] Connect result: OK\n"
            "2026-12-15T12:01:47.045841 [INFO ] [HOTSPOT] [21650] [SPORADIC PAT] Connect attempt to server\n"
            "2026-12-15T12:01:49.046286 [INFO ] [HOTSPOT] [21650] [SPORADIC PAT] Connect result: OK\n"
            "2026-12-15T12:02:45.049626 [INFO ] [HOTSPOT] [21650] [SUPPRESS] 2-message pattern repeated 2 times "
            "(sporadic over 15s, 12:01:49-12:02:04)\n"
            "2026-12-15T12:02:45.049674 [INFO ] [HOTSPOT] [21650]   At: [12-15] 12:01:58.046741, 12:02:03.047350\n"
            "2026-12-15T12:02:45.049694 [INFO ] [HOTSPOT] [21650]   Suppressed: \"[SPORADIC PAT] Connect attempt to server\" repeated 2 times\n"
            "2026-12-15T12:02:45.049710 [INFO ] [HOTSPOT] [21650]   Suppressed: \"[SPORADIC PAT] Connect result: OK\" repeated 2 times\n"
            "2026-12-15T12:02:45.049726 [INFO ] [HOTSPOT] [21650] [SPORADIC PAT] Done, breaking pattern\n")
        out, _ = X.expand_text(text)
        recs = records(out)
        self.assertEqual(len(recs), 9)
        starts = [r.raw[:26] for r in recs[4:8] if 'attempt' in r.msg]
        self.assertEqual(starts, ['2026-12-15T12:01:58.046741', '2026-12-15T12:02:03.047350'])
        self.assertNotIn('[SUPPRESS]', out)
        self.assertNotIn('Suppressed:', out)

    def test_partial_cycle_and_per_slot_levels(self):
        # Slots start at the first Suppressed: line; a count one above the header
        # means that slot was also dropped in a final partial cycle.
        text = (
            "2026-12-15T11:41:46.700000 [NOTICE] [PAM] [7353] getIfStatus...\n"
            "2026-12-15T11:41:46.710000 [WARN ] [PAM] [7353] failed to retrieve Name\n"
            "2026-12-15T11:41:46.720000 [NOTICE] [PAM] [7353] getIfStatus...\n"
            "2026-12-15T11:41:46.730000 [WARN ] [PAM] [7353] failed to retrieve Name\n"
            "2026-12-15T11:41:46.923732 [NOTICE] [PAM] [7353] [SUPPRESS] 2-message pattern repeated 2 times (burst ~100 msg/s, at 11:41:46)\n"
            "2026-12-15T11:41:46.923781 [NOTICE] [PAM] [7353]   Suppressed: \"getIfStatus...\" repeated 3 times\n"
            "2026-12-15T11:41:46.923802 [WARN ] [PAM] [7353]   Suppressed: \"failed to retrieve Name\" repeated 2 times\n"
            "2026-12-15T11:41:46.923821 [WARN ] [PAM] [7353] next\n")
        out, _ = X.expand_text(text)
        recs = records(out)
        self.assertEqual([r.msg for r in recs[4:9]],
                         ['getIfStatus...', 'failed to retrieve Name'] * 2 + ['getIfStatus...'])
        self.assertTrue(all(('[NOTICE]' in r.raw) == (r.msg == 'getIfStatus...') for r in recs[4:9]))
        times = [r.dt for r in recs]
        self.assertEqual(times, sorted(times))

    def test_orphan_breakdown_keeps_multiline_record(self):
        # The header went to another module's file; only this slot's line is here.
        text = (
            "2022-04-28T17:43:02.309436 [ERROR] [IDM] [4422] lookup failed\n\r\n"
            "2022-04-28T17:43:02.310078 [ERROR] [IDM] [4422] lookup failed\n\r\n"
            "2022-04-28T17:43:02.311750 [ERROR] [IDM] [4422]   Suppressed: \"lookup failed\" repeated 3 times\n"
            "2022-04-28T17:43:02.311782 [INFO ] [IDM] [4422] init done\n")
        out, _ = X.expand_text(text)
        self.assertEqual(out.count('lookup failed\n\r\n'), 5)
        self.assertNotIn('Suppressed:', out)

    def test_other_process_lines_are_merged_by_time(self):
        text = (
            "2026-12-15T10:00:01.000000 [INFO ] [A] [1] tick\n"
            "2026-12-15T10:00:02.000000 [INFO ] [A] [1] tick\n"
            "2026-12-15T10:00:03.500000 [INFO ] [B] [2] other process\n"
            "2026-12-15T10:00:06.100000 [INFO ] [A] [1] [SUPPRESS] \"tick\" repeated 3 times (periodic ~every 1s, 10:00:02-10:00:05)\n"
            "2026-12-15T10:00:06.100000 [INFO ] [A] [1] break\n")
        out, _ = X.expand_text(text)
        self.assertEqual(messages(out), ['tick'] * 3 + ['other process'] + ['tick'] * 2 + ['break'])


class ShellSuppressorSummaries(unittest.TestCase):

    def test_bare_summary_keeps_file_timestamp_format(self):
        text = (
            "2026-12-15 11:00:05.000000 periodic poll\n"
            "2026-12-15 11:00:07.000000 periodic poll\n"
            "[SUPPRESS] \"periodic poll\" repeated 3 times (periodic ~every 2s, 11:00:07-11:00:13)\n"
            "2026-12-15 11:00:16.000000 poll done\n")
        out, _ = X.expand_text(text)
        self.assertEqual(out.split('\n')[2:5], ['2026-12-15 11:00:09.000000 periodic poll',
                                                '2026-12-15 11:00:11.000000 periodic poll',
                                                '2026-12-15 11:00:13.000000 periodic poll'])

    def test_no_timestamp_summary(self):
        text = "head\nsame\nsame\n[SUPPRESS] \"same\" repeated 4 times (no timestamp)\ntail\n"
        out, _ = X.expand_text(text)
        self.assertEqual(out, "head\n" + "same\n" * 6 + "tail\n")


class ArchiveRoundTrip(unittest.TestCase):

    def test_members_and_metadata_preserved(self):
        log = ("2026-12-15T10:00:01.000000 [INFO ] [A] [1] tick\n"
               "2026-12-15T10:00:02.000000 [INFO ] [A] [1] tick\n"
               "2026-12-15T10:00:04.100000 [INFO ] [A] [1] [SUPPRESS] \"tick\" repeated 2 times (periodic ~every 1s, 10:00:02-10:00:04)\n"
               "2026-12-15T10:00:04.100000 [INFO ] [A] [1] break\n").encode()
        other = b'\x00\x01binary-ish [SUPPRESS] \xff'
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = os.path.join(tmp, 'Logs.tgz'), os.path.join(tmp, 'Logs_expanded.tgz')
            with tarfile.open(src, 'w:gz') as tar:
                for name, data, mode in (('d/A.txt.0', log, 0o644), ('d/syscfg.db', other, 0o400)):
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.uid, info.uname, info.mtime = len(data), mode, 0, 'root', 1765800000
                    tar.addfile(info, io.BytesIO(data))
            self.assertEqual(X.main([src]), 0)
            with tarfile.open(dst) as tar:
                members = tar.getmembers()
                self.assertEqual([m.name for m in members], ['d/A.txt.0', 'd/syscfg.db'])
                self.assertEqual([(m.mode, m.uname, m.mtime) for m in members],
                                 [(0o644, 'root', 1765800000), (0o400, 'root', 1765800000)])
                self.assertEqual(tar.extractfile('d/syscfg.db').read(), other)
                self.assertEqual(messages(tar.extractfile('d/A.txt.0').read().decode()), ['tick'] * 4 + ['break'])


if __name__ == '__main__':
    unittest.main()
