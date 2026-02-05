# PCAP to AI Prompt Exporter

This script converts a `.pcap` file into a text format that is easy to upload to LLMs (ChatGPT/GPT or Google Gemini).  
It exports **every packet** as a single line with key fields and wraps it in a ready‑to‑paste prompt.

## What It Does

- Reads a `.pcap` file with `tshark`.
- Exports these fields per packet:
  `NO | TIMESTAMP | DELTA | SOURCE -> DESTINATION | PROTOCOL | LENGTH | INFO`
- Writes a single output text file with a system prompt and the packet lines.
- Shows progress every N packets.

## Requirements

- Python 3.9+
- `tshark` (Wireshark command line)

### Install `tshark` (macOS)

1. Install Wireshark from the official site.
2. `tshark` is included in the app bundle:
   `/Applications/Wireshark.app/Contents/MacOS/tshark`

If `tshark` is not in your PATH, set:

```
export TSHARK_PATH="/Applications/Wireshark.app/Contents/MacOS/tshark"
```

## Usage

```
python prepare_dump.py <file.pcap>
```

Example:

```
python prepare_dump.py ./finder_capture_3nd.pcap
```

Output:

- A file named like:
  `finder_capture_3nd_prepared_20260205_2118.txt`

## Output Format

Header includes a system prompt and a data section:

```
--- DATA START ---
NO | TIMESTAMP | DELTA | SOURCE -> DESTINATION | PROTOCOL | LENGTH | INFO
1 | 0.000000 | 0.000000 | 10.0.0.1 -> 10.0.0.2 | TCP | 66 | 443 → 49321 [SYN]
...
--- DATA END ---
```

- `TIMESTAMP` is **seconds since capture start**.
- `DELTA` is **time since the previous packet**.

If you want epoch timestamps instead, change this line in `prepare_dump.py`:

```
("TIMESTAMP", "frame.time_relative")
```

to:

```
("TIMESTAMP", "frame.time_epoch")
```

## Configuration

Edit these constants in `prepare_dump.py`:

- `PACKET_LIMIT`
  - `0` = process all packets (default)
  - Set to a number to cap output
- `PROGRESS_EVERY`
  - Print a progress line every N packets

## Upload to GPT (ChatGPT)

1. Open ChatGPT.
2. Drag and drop the generated `.txt` file, or copy/paste the contents.
3. Ask:  
   “Analyze this capture for connection errors, latency spikes, and anomalies.”

## Upload to Gemini

1. Open Gemini.
2. Use the file upload button (paperclip) and select the `.txt` output.
3. Ask:  
   “Summarize the traffic and identify retransmits, resets, and suspicious gaps.”

## Troubleshooting

- **`tshark not found`**
  - Set `TSHARK_PATH` as described above.
  - Or add `tshark` to your PATH.

- **Only a few packets exported**
  - Set `PACKET_LIMIT = 0` (default) to export all packets.

- **Very large output**
  - Increase `PACKET_LIMIT` to trim output.
  - Or apply a `tshark` display filter (can be added if needed).

## Notes

This script exports **all packets** with raw fields and is designed for LLM ingestion.  
If you want to filter protocols, add a `display_filter` step in the script.
