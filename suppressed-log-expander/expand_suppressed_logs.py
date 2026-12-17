#!/usr/bin/env python3
"""
expand_suppressed_logs.py - Restore log messages collapsed by RDK log suppression.

The RDK log suppressor writes the first two cycles of a repeating message
pattern and replaces the rest with summary metadata:

  [SUPPRESS] "<message>" repeated N times (<mode> <detail>, <window>)
  [SUPPRESS] L-message pattern repeated N times (<mode> <detail>, <window>)
    At: [MM-DD] HH:MM:SS.uuuuuu, ...          (sporadic only: cycle start times)
    Suppressed: "<message>" repeated N times  (multi-message: one line per slot)

This tool removes that metadata and puts the suppressed messages back, in
their original order, with reconstructed timestamps. It handles both
producers:

  * rdk_logger (in-process).  Each summary line is logged under the module and
    level of the message it describes. Suppressed messages always start at the
    first "Suppressed:" slot; a slot counted one higher than the header was
    also dropped in a final, partial cycle. "At:" holds the exact start of
    each suppressed cycle, recorded at most once per second.
  * log_suppress.sh (sysint-broadband, offline).  Bare summary lines follow the
    two visible cycles directly; "At:" lists every suppressed cycle start;
    "(no timestamp)" marks files whose lines carry no timestamp.

Input may be a log upload archive (.tgz/.tar.gz/.tar/.tar.bz2/.tar.xz), a
directory, or a single log file. Archives produce a new archive with the same
members, metadata and compression, where every file that held summaries is
expanded and every other member is copied unchanged.

Usage:
  expand_suppressed_logs.py <Logs.tgz> [-o <out.tgz>]
  expand_suppressed_logs.py <log_dir>  [-o <out_dir>]
  expand_suppressed_logs.py <logfile>  [-o <outfile>]     (stdout if no -o)
"""

import argparse
import copy
import os
import re
import shutil
import sys
import tarfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Optional


# ---------------------------------------------------------------------------
# Log line model
# ---------------------------------------------------------------------------

# rdk_logger record: "<ISO-T ts> [LEVEL] [MODULE] [pid] <message>"
RDK_LINE_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)'
    r'(?P<tail> \[[^\]]*\] \[[^\]]*\] \[(?P<pid>\d+)\] )(?P<msg>.*)$')

# Timestamp formats of component logs that do not use rdk_logger (the shell
# suppressor writes bare summaries into these). Each entry:
#   (regex with groups head/ts/tail, strptime format)
# where head + ts + tail is everything before the message.
GENERIC_FORMATS = [
    (r'^(?P<head>)(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+)(?P<tail>Z?\s)', '%Y-%m-%dT%H:%M:%S.%f'),
    (r'^(?P<head>)(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)(?P<tail>\s)', '%Y-%m-%d %H:%M:%S.%f'),
    (r'^(?P<head>)(?P<ts>\d{6}-\d{2}:\d{2}:\d{2}\.\d+)(?P<tail>\s)', '%y%m%d-%H:%M:%S.%f'),
    (r'^(?P<head>)(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?P<tail>Z?\s)', '%Y-%m-%dT%H:%M:%S'),
    (r'^(?P<head>)(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?P<tail>\s)', '%Y-%m-%d %H:%M:%S'),
    (r'^(?P<head>)(?P<ts>\d{6}-\d{2}:\d{2}:\d{2})(?P<tail>\s)', '%y%m%d-%H:%M:%S'),
    (r'^(?P<head>)(?P<ts>\d{8} \d{6}\.\d+)(?P<tail>\s)', '%Y%m%d %H%M%S.%f'),
    (r'^(?P<head>)(?P<ts>\d{4}\.\d{2}\.\d{2} \d{2}:\d{2}:\d{2})(?P<tail>\s)', '%Y.%m.%d %H:%M:%S'),
    (r'^(?P<head>)(?P<ts>\d{4} [A-Za-z]{3} \d{2} \d{2}:\d{2}:\d{2})(?P<tail>\s)', '%Y %b %d %H:%M:%S'),
    (r'^(?P<head>)(?P<ts>[A-Za-z]{3} [A-Za-z]{3} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})(?P<tail>\s)', '%a %b %d %H:%M:%S %Y'),
    (r'^(?P<head>\[)(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?P<tail>\]\s)', '%Y-%m-%d %H:%M:%S'),
    (r'^(?P<head>\[)(?P<ts>[A-Za-z]{3} [A-Za-z]{3} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})(?P<tail>\]\s)', '%a %b %d %H:%M:%S %Y'),
    (r'^(?P<head>\[OneWifi\] )(?P<ts>\d{6}-\d{2}:\d{2}:\d{2}\.\d+)(?P<tail><[A-Z]>\s+)', '%y%m%d-%H:%M:%S.%f'),
    (r'^(?P<head>)(?P<ts>[A-Za-z]{3} [ \d]\d \d{2}:\d{2}:\d{2})(?P<tail>\s)', '%b %d %H:%M:%S'),
    (r'^(?P<head>)(?P<ts>\d{2} [A-Za-z]{3} \d{2}:\d{2}:\d{2})(?P<tail>\s)', '%d %b %H:%M:%S'),
]
GENERIC_FORMATS = [(re.compile(rx), fmt) for rx, fmt in GENERIC_FORMATS]

# ctime with a timezone token, e.g. "Fri Jun 12 11:02:06 UTC 2026"
CTIME_TZ_RE = re.compile(
    r'^(?P<head>)(?P<ts>[A-Za-z]{3} [A-Za-z]{3} [ \d]\d \d{2}:\d{2}:\d{2} (?P<tz>[A-Z]{2,5}) \d{4})(?P<tail>\s)')


@dataclass
class Line:
    raw: str                       # line text without its newline
    msg: str                       # message part, used for matching
    kind: str = 'bare'             # 'rdk' | 'generic' | 'bare'
    dt: Optional[datetime] = None
    pid: Optional[str] = None
    head: str = ''                 # text before the timestamp
    tail: str = ''                 # text between timestamp and message
    ts_fmt: Optional[str] = None
    frac_digits: int = 0


def parse_line(raw: str) -> Line:
    text = raw[:-1] if raw.endswith('\r') else raw

    m = RDK_LINE_RE.match(text)
    if m:
        ts = m.group('ts')
        frac = len(ts.split('.', 1)[1]) if '.' in ts else 0
        fmt = '%Y-%m-%dT%H:%M:%S.%f' if frac else '%Y-%m-%dT%H:%M:%S'
        try:
            dt = datetime.strptime(ts[:26] if frac > 6 else ts, fmt)
        except ValueError:
            dt = None
        return Line(raw, m.group('msg'), 'rdk', dt, m.group('pid'), '', m.group('tail'), fmt, frac)

    m = CTIME_TZ_RE.match(text)
    if m:
        tz = m.group('tz')
        fmt = '%a %b %d %H:%M:%S ' + tz + ' %Y'
        try:
            dt = datetime.strptime(m.group('ts'), fmt)
            return Line(raw, text[m.end():], 'generic', dt, None, '', m.group('tail'), fmt, 0)
        except ValueError:
            pass

    for rx, fmt in GENERIC_FORMATS:
        m = rx.match(text)
        if not m:
            continue
        ts = m.group('ts')
        frac = len(ts.split('.', 1)[1]) if '%f' in fmt else 0
        try:
            dt = datetime.strptime(ts if frac <= 6 else ts[:len(ts) - frac + 6], fmt)
        except ValueError:
            continue
        return Line(raw, text[m.end():], 'generic', dt, None, m.group('head'), m.group('tail'), fmt, frac)

    return Line(raw, text)


def format_ts(dt: datetime, fmt: str, frac_digits: int) -> str:
    if '%f' not in fmt:
        return dt.strftime(fmt)
    base = dt.strftime(fmt.replace('%f', '@@FRAC@@'))
    frac = f'{dt.microsecond:06d}'
    frac = frac[:frac_digits] if frac_digits <= 6 else frac + '0' * (frac_digits - 6)
    return base.replace('@@FRAC@@', frac)


def group_records(physical: List[str]):
    """Join each rdk_logger line with the lines that continue its message.

    A message with embedded or trailing newlines spans several physical lines;
    only the first carries the rdk_logger prefix. Returns (raw, parsed) lists.
    """
    raws, parsed = [], []
    for text in physical:
        line = parse_line(text)
        if (line.kind == 'bare' and parsed and parsed[-1].kind == 'rdk'
                and not HEADER_RE.match(line.msg) and not AT_RE.match(line.msg)):
            prev = parsed[-1]
            raws[-1] += '\n' + text
            prev.raw = raws[-1]
            prev.msg += '\n' + text
            continue
        raws.append(text)
        parsed.append(line)
    return raws, parsed


def render(template: Line, dt: Optional[datetime], msg: str) -> str:
    """A line in the template's format carrying msg, stamped with dt."""
    if template.kind == 'bare' or template.ts_fmt is None or dt is None:
        return msg
    return template.head + format_ts(dt, template.ts_fmt, template.frac_digits) + template.tail + msg


# ---------------------------------------------------------------------------
# Summary metadata
# ---------------------------------------------------------------------------

HEADER_RE = re.compile(
    r'^\[SUPPRESS\] (?:"(?P<msg>.*)"|(?P<plen>\d+)-message pattern) repeated (?P<n>\d+) times '
    r'\((?:(?P<mode>burst|periodic|sporadic)(?: (?P<detail>[^,]*))?, '
    r'(?P<win>at \d{2}:\d{2}:\d{2}|\d{2}:\d{2}:\d{2}-\d{2}:\d{2}:\d{2})'
    r'|(?P<nots>no timestamp))\)\s*$', re.S)
AT_RE = re.compile(r'^\s*At: (?P<list>.*\S)\s*$')
SLOT_RE = re.compile(r'^\s*Suppressed: "(?P<msg>.*)" repeated (?P<n>\d+) times\s*$', re.S)
AT_ITEM_RE = re.compile(r'(?:\[(\d{2})-(\d{2})\]\s+)?(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?')

ONE_SECOND = timedelta(seconds=1)
TOLERANCE = timedelta(milliseconds=50)


def resolve_hms(hms: str, ref: datetime) -> datetime:
    """HH:MM:SS on the reference date, or the day before if that is later than ref."""
    h, m, s = (int(x) for x in hms.split(':'))
    dt = ref.replace(hour=h, minute=m, second=s, microsecond=0)
    if dt > ref + ONE_SECOND:
        dt -= timedelta(days=1)
    return dt


def parse_window(win: str, ref: datetime):
    if win.startswith('at '):
        t = resolve_hms(win[3:], ref)
        return t, t
    first, last = win.split('-')
    start = resolve_hms(first, ref)
    end = start.replace(hour=int(last[0:2]), minute=int(last[3:5]), second=int(last[6:8]))
    if end < start:
        end += timedelta(days=1)
    return start, end


def parse_at_list(text: str, ref: datetime) -> List[datetime]:
    out = []
    day = ref
    for m in AT_ITEM_RE.finditer(text):
        if m.group(1):
            mon, mday = int(m.group(1)), int(m.group(2))
            try:
                day = ref.replace(month=mon, day=mday)
            except ValueError:
                continue
            if day > ref + timedelta(days=1):
                day = day.replace(year=day.year - 1)
        usec = int((m.group(6) or '0').ljust(6, '0'))
        out.append(day.replace(hour=int(m.group(3)), minute=int(m.group(4)),
                               second=int(m.group(5)), microsecond=usec))
    return out


def detail_gaps(mode: str, detail: str, plen: int) -> List[float]:
    """Candidate cycle gaps (seconds) implied by the summary's timing detail."""
    gaps = []
    m = re.search(r'~(\d+) msg/s', detail or '')
    if m and int(m.group(1)) > 0:
        rate = float(m.group(1))
        gaps += [plen / rate, 1.0 / rate]       # rdk: messages/s; shell multi: cycles/s
    m = re.search(r'~every (\d+)(min|ms|s)', detail or '')
    if m:
        unit = {'min': 60.0, 's': 1.0, 'ms': 0.001}[m.group(2)]
        value = int(m.group(1)) * unit
        gaps += [value, value + unit / 2]       # the detail is truncated, not rounded
    return [g for g in gaps if g > 0]


# ---------------------------------------------------------------------------
# Expansion of one file
# ---------------------------------------------------------------------------

def same_message(line_msg: str, slot_msg: str, loose: bool) -> bool:
    """rdk_logger quotes the message verbatim; the shell suppressor trims it."""
    if loose:
        return line_msg.strip() == slot_msg.strip()
    return line_msg.rstrip('\r\n') == slot_msg


@dataclass
class Slot:
    msg: str
    count: int
    template: Line
    visible: List[int] = field(default_factory=list)   # file indexes, latest cycle first


@dataclass
class Event:
    dt: Optional[datetime]
    text: str
    src: Optional[int] = None        # source line index for unchanged lines


@dataclass
class FileStats:
    summaries: int = 0
    restored: int = 0
    warnings: List[str] = field(default_factory=list)


class FileExpander:
    def __init__(self, raw_lines: List[str], annotate: bool = False, name: str = ''):
        self.raw, self.lines = group_records(raw_lines)
        self.annotate = annotate
        self.name = name
        self.stats = FileStats()

    # -- helpers ------------------------------------------------------------

    def same_stream(self, line: Line, ref: Line) -> bool:
        """Lines a single rdk_logger process could have written (same pid)."""
        if ref.kind == 'rdk':
            return line.kind == 'rdk' and line.pid == ref.pid
        return True

    def collect_block(self, h: int):
        """At: and Suppressed: lines belonging to the header at index h."""
        header = self.lines[h]
        at_idx, slots, consumed = None, [], [h]
        j, skipped = h + 1, 0
        while j < len(self.lines) and skipped <= 20:
            line = self.lines[j]
            if not self.same_stream(line, header) or (header.kind == 'bare' and line.kind != 'bare'):
                if header.kind == 'rdk' and line.kind == 'rdk':
                    j, skipped = j + 1, skipped + 1
                    continue
                break
            if at_idx is None and not slots and AT_RE.match(line.msg):
                at_idx = j
            elif SLOT_RE.match(line.msg):
                slots.append(j)
            else:
                break
            consumed.append(j)
            j += 1
        return at_idx, slots, consumed

    def find_visible(self, h: int, header: Line, slots: List[Slot], cycles: int = 2):
        """Locate the visible cycles before index h, newest first.

        Fills slot.visible and returns a list of per-cycle dicts
        {slot_index: line_index}.
        """
        found = []
        order = list(range(len(slots) - 1, -1, -1))
        j = h - 1
        limit = max(0, h - 4000)
        for _ in range(cycles):
            cycle = {}
            for s in order:
                while j >= limit:
                    line = self.lines[j]
                    if header.kind == 'rdk' and not self.same_stream(line, header):
                        j -= 1
                        continue
                    break
                if j < limit or not same_message(self.lines[j].msg, slots[s].msg, header.kind != 'rdk'):
                    if cycle:
                        found.append(cycle)
                    return found
                cycle[s] = j
                j -= 1
            found.append(cycle)
        return found

    # -- timing ---------------------------------------------------------------

    def plan(self, header: Line, info, slots: List[Slot], cycles_vis, at_times):
        """Timestamps for every suppressed message, as (cycle, slot, dt, exact)."""
        C = max(s.count for s in slots)
        L = len(slots)
        mode, detail, win = info.get('mode'), info.get('detail'), info.get('win')

        cyc2 = cycles_vis[0] if cycles_vis else {}
        cyc1 = cycles_vis[1] if len(cycles_vis) > 1 else {}
        t_vis = [self.lines[i].dt for i in cyc2.values() if self.lines[i].dt]
        lower = max(t_vis) if t_vis else None
        t2 = self.lines[cyc2[0]].dt if 0 in cyc2 else None
        t1 = self.lines[cyc1[0]].dt if 0 in cyc1 else None

        ref = header.dt or lower
        upper = header.dt
        win_start = win_end = None
        if win and ref:
            win_start, win_end = parse_window(win, ref)
            if lower is None:
                lower = win_start
        if lower is None:
            lower = upper - ONE_SECOND if upper else None
        if lower is None:
            return [(c, s, None, False) for c in range(C) for s in range(L) if slots[s].count > c]

        # Offsets of each slot within a cycle, learned from the last visible cycle.
        offsets = [0.0] * L
        if t2 and len(cyc2) == L:
            for s in range(L):
                d = self.lines[cyc2[s]].dt
                offsets[s] = max((d - t2).total_seconds() if d else 0.0, offsets[s - 1] if s else 0.0)

        hi = upper
        if win_end is not None:
            hi = min(hi, win_end + ONE_SECOND) if hi else win_end + ONE_SECOND
        lo = max(lower, win_end) if win_end is not None else lower
        if hi is None:
            hi = lo + ONE_SECOND
        if hi <= lo:
            hi = lo + timedelta(microseconds=1000)

        last_slot = max(s for s in range(L) if slots[s].count >= C)

        starts, exact = None, [False] * C
        if at_times:
            at_times = sorted(t for t in at_times if t > lower - TOLERANCE)
        if at_times:
            starts, exact = self.starts_from_at(at_times, C, hi, header.kind == 'rdk')
        else:
            anchor = t2 or (win_start if win_start else lower)
            g = None
            candidates = []
            if t1 and t2 and t2 > t1:
                candidates.append((t2 - t1).total_seconds())
            candidates += detail_gaps(mode or '', detail or '', L)
            for cand in candidates:
                last = anchor + timedelta(seconds=C * cand + offsets[last_slot])
                if lo - TOLERANCE <= last < hi + TOLERANCE:
                    g = cand
                    break
            if g is None:
                target = lo + (hi - lo) / 2
                g = ((target - anchor).total_seconds() - offsets[last_slot]) / C
                if g <= 0:
                    g = max((hi - lower).total_seconds(), 1e-3) / (C + 1)
            starts = [anchor + timedelta(seconds=(c + 1) * g) for c in range(C)]

        events = []
        for c in range(C):
            nxt = starts[c + 1] if c + 1 < C else hi
            span = (nxt - starts[c]).total_seconds()
            scale = 1.0
            if L > 1 and offsets[-1] > 0 and span > 0 and offsets[-1] >= span:
                scale = 0.9 * span / offsets[-1]
            for s in range(L):
                if slots[s].count > c:
                    events.append((c, s, starts[c] + timedelta(seconds=offsets[s] * scale), exact[c] and s == 0))

        return self.clamp(events, lower, upper)

    @staticmethod
    def starts_from_at(at_times, C, hi, gated):
        """Cycle start times from an At: list.

        rdk_logger records a cycle start only when the wall-clock second differs
        from the last recorded one, so each missing cycle started later within
        the same second as a recorded one. The missing cycles are shared out in
        proportion to the time left in each such second and spread evenly.
        """
        if len(at_times) >= C:
            return at_times[:C], [True] * C
        extra = C - len(at_times)
        ends = []
        for i, t in enumerate(at_times):
            end = t.replace(microsecond=0) + ONE_SECOND if gated else hi
            if i + 1 < len(at_times):
                end = min(end, at_times[i + 1])
            end = min(end, hi)
            ends.append(end if end > t else t + timedelta(milliseconds=1))
        room = [(e - t).total_seconds() for t, e in zip(at_times, ends)]
        total = sum(room)
        share = [extra * r / total for r in room]
        per = [int(x) for x in share]
        for i in sorted(range(len(share)), key=lambda k: share[k] - per[k], reverse=True)[:extra - sum(per)]:
            per[i] += 1
        starts, exact = [], []
        for t, end, k in zip(at_times, ends, per):
            starts.append(t)
            exact.append(True)
            for j in range(k):
                starts.append(t + (end - t) * (j + 1) / (k + 1))
                exact.append(False)
        return starts, exact

    @staticmethod
    def clamp(events, lower, upper):
        """Keep times strictly increasing and inside (lower, upper)."""
        if not events:
            return events
        times = [e[2] for e in events]
        hi = upper if upper is not None and upper > lower else None
        if times[0] <= lower or (hi is not None and times[-1] >= hi):
            n = len(times)
            first, last = min(times), max(times)
            span = (last - first).total_seconds()
            end = hi if hi is not None else lower + (last - first) + ONE_SECOND
            room = (end - lower).total_seconds()
            new = []
            for k, t in enumerate(times):
                pos = (t - first).total_seconds() / span if span > 0 else (k / (n - 1) if n > 1 else 0.0)
                new.append(lower + timedelta(seconds=room * (1 + pos * (n - 1)) / (n + 1)))
            times = new
        for i in range(1, len(times)):
            if times[i] <= times[i - 1]:
                times[i] = times[i - 1] + timedelta(microseconds=1)
        return [(c, s, t, x) for (c, s, _, x), t in zip(events, times)]

    # -- main loop ------------------------------------------------------------

    def expand(self) -> List[str]:
        out: List[Event] = []
        skip = set()
        for i, line in enumerate(self.lines):
            if i in skip:
                continue
            hm = HEADER_RE.match(line.msg)
            if hm:
                try:
                    handled = self.expand_header(i, line, hm, out, skip)
                except Exception as exc:          # keep the original lines on any surprise
                    self.stats.warnings.append(f'line {i + 1}: {exc}')
                    handled = False
                if handled:
                    continue
            elif SLOT_RE.match(line.msg) and line.kind != 'bare':
                if self.expand_orphan_slots(i, out, skip):
                    continue
            out.append(Event(line.dt, self.raw[i], i))
        return [e.text for e in out]

    def expand_header(self, h, header, hm, out, skip) -> bool:
        info = hm.groupdict()
        n = int(info['n'])
        at_idx, slot_idx, consumed = self.collect_block(h)

        if info['msg'] is not None:
            slots = [Slot(info['msg'], n, header)]
        elif slot_idx:
            slots = []
            for j in slot_idx:
                sm = SLOT_RE.match(self.lines[j].msg)
                slots.append(Slot(sm.group('msg'), int(sm.group('n')), self.lines[j]))
        else:
            plen = int(info['plen'])
            slots = self.pattern_from_visible(h, header, plen, n)
            if not slots:
                self.stats.warnings.append(f'line {h + 1}: pattern lines not found, summary kept')
                return False

        if info['nots']:
            vis = self.find_visible(h, header, slots)
            texts = [self.lines[vis[0][s]].raw if vis and s in vis[0] else slot.msg
                     for s, slot in enumerate(slots)]
            restored = [texts[s] for _ in range(n) for s in range(len(slots))]
            for j in consumed:
                skip.add(j)
            out.extend(Event(None, r) for r in restored)
            self.stats.summaries += 1
            self.stats.restored += len(restored)
            return True

        cycles_vis = self.find_visible(h, header, slots)
        for s, slot in enumerate(slots):
            for cyc in cycles_vis:
                if s in cyc:
                    slot.visible.append(cyc[s])
            if slot.visible:
                slot.template = self.lines[slot.visible[0]]
                slot.msg = slot.template.msg
            elif slot.template.kind == 'bare' and header.kind == 'bare':
                slot.template = self.nearest_timestamped(h)

        ref = header.dt or (self.lines[max(cycles_vis[0].values())].dt if cycles_vis and cycles_vis[0] else None)
        at_times = None
        if at_idx is not None and ref is not None:
            at_times = parse_at_list(AT_RE.match(self.lines[at_idx].msg).group('list'), ref)

        events = self.plan(header, info, slots, cycles_vis, at_times)
        restored = []
        for c, s, dt, exact in events:
            text = render(slots[s].template, dt, slots[s].msg)
            if self.annotate:
                text += '  [expanded:%s]' % ('exact' if exact else 'estimated')
            restored.append(Event(dt, text))

        anchor = max((i for cyc in cycles_vis for i in cyc.values()), default=None)
        self.insert(out, restored, anchor)
        for j in consumed:
            skip.add(j)
        self.stats.summaries += 1
        self.stats.restored += len(restored)
        return True

    def pattern_from_visible(self, h, header, plen, n) -> List[Slot]:
        """Pattern for a multi-message summary without Suppressed: lines.

        The last visible cycle is the pattern, in order (rdk_logger), and the
        shell suppressor writes the two cycles right before its summary.
        """
        idx = []
        j = h - 1
        while j >= 0 and len(idx) < plen:
            if header.kind != 'rdk' or self.same_stream(self.lines[j], header):
                idx.append(j)
            j -= 1
        if len(idx) < plen:
            return []
        idx.reverse()
        return [Slot(self.lines[i].msg, n, self.lines[i]) for i in idx]

    def nearest_timestamped(self, h) -> Line:
        for j in range(h - 1, max(-1, h - 50), -1):
            if self.lines[j].kind != 'bare':
                return self.lines[j]
        return Line('', '', 'bare')

    def expand_orphan_slots(self, i, out, skip) -> bool:
        """Suppressed: lines whose header went to another file (other module).

        Without the header only the count is known, so the messages are spread
        evenly between their last visible occurrence and the breakdown line.
        """
        first = self.lines[i]
        group = [i]
        j = i + 1
        while j < len(self.lines) and SLOT_RE.match(self.lines[j].msg) and self.same_stream(self.lines[j], first):
            group.append(j)
            j += 1
        slots = []
        for k in group:
            sm = SLOT_RE.match(self.lines[k].msg)
            slots.append(Slot(sm.group('msg'), int(sm.group('n')), self.lines[k]))
        cycles_vis = self.find_visible(i, first, slots)
        for s, slot in enumerate(slots):
            if cycles_vis and s in cycles_vis[0]:
                slot.template = self.lines[cycles_vis[0][s]]
                slot.msg = slot.template.msg
        events = self.plan(first, {}, slots, cycles_vis, None)
        restored = [Event(dt, render(slots[s].template, dt, slots[s].msg)
                          + ('  [expanded:estimated]' if self.annotate else ''))
                    for c, s, dt, _ in events]
        anchor = max((k for cyc in cycles_vis for k in cyc.values()), default=None)
        self.insert(out, restored, anchor)
        skip.update(group)
        self.stats.summaries += 1
        self.stats.restored += len(restored)
        return True

    @staticmethod
    def insert(out: List[Event], restored: List[Event], anchor: Optional[int]):
        """Insert restored messages after the anchor line, merged by time with
        the lines that other processes wrote between the anchor and the summary."""
        pos = len(out)
        if anchor is not None:
            for k in range(len(out) - 1, -1, -1):
                if out[k].src == anchor:
                    pos = k + 1
                    break
        tail = out[pos:]
        del out[pos:]
        prev = out[-1].dt if out else None
        eff = []
        for e in tail:
            prev = e.dt or prev
            eff.append(prev)
        t = 0
        for r in restored:
            if r.dt is not None:
                while t < len(tail) and eff[t] is not None and eff[t] <= r.dt:
                    out.append(tail[t])
                    t += 1
            out.append(r)
        out.extend(tail[t:])


def expand_text(text: str, annotate: bool = False, name: str = ''):
    """Expand one file's text. Returns (new_text, FileStats)."""
    lines = text.split('\n')
    final_newline = lines and lines[-1] == ''
    if final_newline:
        lines = lines[:-1]
    fx = FileExpander(lines, annotate, name)
    result = fx.expand()
    return '\n'.join(result) + ('\n' if final_newline else ''), fx.stats


def has_summaries(data: bytes) -> bool:
    return b'[SUPPRESS] ' in data or b'Suppressed: "' in data


def expand_bytes(data: bytes, annotate=False, name=''):
    if not has_summaries(data) or b'\x00' in data[:8192]:
        return data, None
    text = data.decode('utf-8', errors='surrogateescape')
    new, stats = expand_text(text, annotate, name)
    if stats.summaries == 0:
        return data, stats
    return new.encode('utf-8', errors='surrogateescape'), stats


# ---------------------------------------------------------------------------
# Inputs and outputs
# ---------------------------------------------------------------------------

ARCHIVE_SUFFIXES = [('.tar.gz', 'gz'), ('.tgz', 'gz'), ('.tar.bz2', 'bz2'), ('.tbz2', 'bz2'),
                    ('.tar.xz', 'xz'), ('.txz', 'xz'), ('.tar', '')]


def archive_kind(path: str):
    low = path.lower()
    for suffix, comp in ARCHIVE_SUFFIXES:
        if low.endswith(suffix):
            return suffix, comp
    return None


def default_output(path: str) -> str:
    path = path.rstrip('/')
    kind = archive_kind(path)
    if kind:
        return path[:len(path) - len(kind[0])] + '_expanded' + path[len(path) - len(kind[0]):]
    root, ext = os.path.splitext(path)
    return (root + '_expanded' + ext) if not os.path.isdir(path) else path + '_expanded'


def report(name, stats):
    if stats and stats.summaries:
        print(f'  {name}: {stats.summaries} summaries, {stats.restored} messages restored', file=sys.stderr)
    if stats:
        for w in stats.warnings:
            print(f'  {name}: warning: {w}', file=sys.stderr)


def expand_archive(src: str, dst: str, annotate: bool):
    comp = archive_kind(dst)[1] if archive_kind(dst) else archive_kind(src)[1]
    totals = [0, 0, 0]
    with tarfile.open(src, 'r:*') as tin, tarfile.open(dst, 'w:' + comp if comp else 'w',
                                                       format=tin.format) as tout:
        for member in tin:
            if not member.isfile():
                tout.addfile(member)
                continue
            data = tin.extractfile(member).read()
            new, stats = expand_bytes(data, annotate, member.name)
            report(member.name, stats)
            if stats and stats.summaries:
                totals[0] += 1
                totals[1] += stats.summaries
                totals[2] += stats.restored
            info = copy.copy(member)
            info.size = len(new)
            tout.addfile(info, _BytesReader(new))
    return totals


class _BytesReader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def read(self, n=-1):
        if n is None or n < 0:
            n = len(self.data) - self.pos
        chunk = self.data[self.pos:self.pos + n]
        self.pos += len(chunk)
        return chunk


def expand_directory(src: str, dst: str, annotate: bool):
    totals = [0, 0, 0]
    for root, dirs, files in os.walk(src):
        rel = os.path.relpath(root, src)
        target = os.path.join(dst, rel) if rel != '.' else dst
        os.makedirs(target, exist_ok=True)
        for f in sorted(files):
            sp, tp = os.path.join(root, f), os.path.join(target, f)
            if os.path.islink(sp):
                os.symlink(os.readlink(sp), tp)
                continue
            with open(sp, 'rb') as fh:
                data = fh.read()
            new, stats = expand_bytes(data, annotate, os.path.join(rel, f))
            report(os.path.normpath(os.path.join(rel, f)), stats)
            with open(tp, 'wb') as fh:
                fh.write(new)
            shutil.copystat(sp, tp)
            if stats and stats.summaries:
                totals[0] += 1
                totals[1] += stats.summaries
                totals[2] += stats.restored
    return totals


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Restore log messages collapsed into [SUPPRESS] summaries by RDK log suppression.')
    parser.add_argument('input', help='log archive (.tgz/.tar[.gz|.bz2|.xz]), directory, or log file')
    parser.add_argument('-o', '--output',
                        help='output archive/directory/file (default: <input>_expanded; '
                             'a single log file goes to stdout)')
    parser.add_argument('-a', '--annotate', action='store_true',
                        help='tag restored lines with [expanded:exact|estimated]')
    args = parser.parse_args(argv)

    src = args.input
    if not os.path.exists(src):
        parser.error(f'input not found: {src}')

    if os.path.isdir(src) or (os.path.isfile(src) and tarfile.is_tarfile(src)):
        dst = args.output or default_output(src)
        if os.path.abspath(dst) == os.path.abspath(src):
            parser.error('output must differ from input')
        if os.path.isdir(src):
            if os.path.exists(dst):
                parser.error(f'output already exists: {dst}')
            files, summaries, restored = expand_directory(src, dst, args.annotate)
        else:
            if not archive_kind(dst):
                parser.error('archive output needs a .tgz/.tar.gz/.tar/.tar.bz2/.tar.xz name')
            files, summaries, restored = expand_archive(src, dst, args.annotate)
        print(f'{dst}: {files} files expanded, {summaries} summaries, {restored} messages restored',
              file=sys.stderr)
        return 0

    with open(src, 'rb') as fh:
        data = fh.read()
    new, stats = expand_bytes(data, args.annotate, src)
    report(os.path.basename(src), stats)
    if args.output:
        with open(args.output, 'wb') as fh:
            fh.write(new)
    else:
        sys.stdout.buffer.write(new)
    return 0


if __name__ == '__main__':
    sys.exit(main())
