# Suppressed Log Expander

Restores the log messages that RDK log suppression collapsed into `[SUPPRESS]`
summaries, so a device log upload can be read and analysed as if suppression
had been off.

The suppressor writes the first two cycles of a repeating pattern and replaces
the rest with metadata:

```
2026-12-15T11:56:36.016295 [INFO ] [HOTSPOT] [21650] [PERIODIC PAT] Step A
2026-12-15T11:56:36.116810 [INFO ] [HOTSPOT] [21650] [PERIODIC PAT] Step B
2026-12-15T11:56:36.317374 [INFO ] [HOTSPOT] [21650] [PERIODIC PAT] Step C
2026-12-15T11:57:03.024456 [INFO ] [HOTSPOT] [21650] [SUPPRESS] 3-message pattern repeated 8 times (periodic ~every 3s, 11:56:36-11:57:00)
2026-12-15T11:57:03.024593 [INFO ] [HOTSPOT] [21650]   Suppressed: "[PERIODIC PAT] Step A" repeated 8 times
2026-12-15T11:57:03.024630 [INFO ] [HOTSPOT] [21650]   Suppressed: "[PERIODIC PAT] Step B" repeated 8 times
2026-12-15T11:57:03.024662 [INFO ] [HOTSPOT] [21650]   Suppressed: "[PERIODIC PAT] Step C" repeated 8 times
```

The expander removes the metadata lines and puts the 24 suppressed messages
back in their original order, in the original line format, with reconstructed
timestamps.

## Usage

```bash
# Device log upload archive -> new archive (default name: <input>_expanded.tgz)
python3 expand_suppressed_logs.py D4_E2_CB_9D_58_D6_Logs_12-15-26-12-10PM.tgz
python3 expand_suppressed_logs.py Logs.tgz -o Logs_full.tgz

# Extracted log directory -> new directory (default: <dir>_expanded)
python3 expand_suppressed_logs.py 12-15-26-12-10PM/

# Single log file -> stdout, or a file with -o
python3 expand_suppressed_logs.py PAMlog.txt.0 > PAMlog_full.txt

# Tag restored lines with [expanded:exact] or [expanded:estimated]
python3 expand_suppressed_logs.py Logs.tgz --annotate
```

Archives may be `.tgz`, `.tar.gz`, `.tar`, `.tar.bz2` or `.tar.xz`. The output
archive keeps every member in the same order with the same name, mode, owner
and modification time, and the same compression. Files without summaries are
copied byte for byte. A per-file count of expanded summaries is printed to
stderr.

## What it restores

Both producers of summaries are supported.

**rdk_logger** (components that log through rdk-logger):

- Single-message (`"<message>" repeated N times`) and multi-message
  (`L-message pattern repeated N times`) summaries.
- Message order and counts come from the `Suppressed:` lines: suppression
  always resumes at the first listed message, and a message counted one more
  than the header was also dropped in a final, partial cycle.
- Each restored message keeps its own level, module and pid, taken from the
  original visible line (or its `Suppressed:` line).
- `Suppressed:` lines without a header in the same file (the pattern's first
  message belongs to a module that logs to another file) are restored too.
- Messages that span several physical lines (embedded or trailing `\n`/`\r`)
  are restored with all their lines.
- Lines that other processes wrote into the same file while the pattern was
  being suppressed are merged with the restored messages by timestamp.

**log_suppress.sh** (sysint-broadband; components that do not use rdk-logger):

- Bare `[SUPPRESS]` lines in the component's own timestamp format (ISO-8601,
  `YYMMDD-HH:MM:SS.us`, OneWifi, ctime with or without time zone, bracketed
  forms, syslog `Mon DD`, `YYYY.MM.DD`, `YYYYMMDD HHMMSS.us`) and
  `(no timestamp)` summaries.

## Timestamp accuracy

Message text, order and counts are restored exactly. Timestamps are exact or
estimated depending on what the summary recorded:

| Mode | Source | Accuracy |
|---|---|---|
| sporadic | `At:` cycle start times | exact for recorded cycles |
| periodic, burst | spacing of the two visible cycles, checked against the summary's time window; otherwise the window and rate | within tens of milliseconds in tests with jittered timing |
| sporadic, cycles less than 1 s apart | rdk_logger records at most one `At:` time per second; the other cycles are spread within those seconds | estimated |
| `Suppressed:` line without header | spread between the last visible line and the breakdown line | estimated |

Restored timestamps always fall between the last visible line and the summary
line, and increase within each process.

## Tests

```bash
python3 -m unittest test_expand_suppressed_logs
```

## Requirements

Python 3.7+ (standard library only).
