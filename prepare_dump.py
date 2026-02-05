import os
import time
import shutil
import subprocess
from datetime import datetime

# --- SETTINGS ---
# Set a limit to avoid hitting the character limit of web chats (usually 32k-100k)
# Set to 0 to process all packets.
PACKET_LIMIT = 0
# Print progress every N packets (set to 0 to disable)
PROGRESS_EVERY = 100

FIELDS = [
    ("NO", "frame.number"),
    ("TIMESTAMP", "frame.time_relative"),
    ("DELTA", "frame.time_delta_displayed"),
    ("SOURCE", "_ws.col.Source"),
    ("DESTINATION", "_ws.col.Destination"),
    ("PROTOCOL", "_ws.col.Protocol"),
    ("LENGTH", "frame.len"),
    ("INFO", "_ws.col.Info"),
]

def find_tshark():
    env_path = os.environ.get("TSHARK_PATH")
    if env_path and os.path.isfile(env_path) and os.access(env_path, os.X_OK):
        return env_path

    tshark_path = shutil.which("tshark")
    if tshark_path:
        return tshark_path

    common_paths = [
        "/Applications/Wireshark.app/Contents/MacOS/tshark",
        "/usr/local/bin/tshark",
        "/opt/homebrew/bin/tshark",
    ]
    for path in common_paths:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None

def build_tshark_command(input_file):
    tshark_path = find_tshark()
    if not tshark_path:
        raise RuntimeError(
            "tshark not found. Install Wireshark/tshark or set TSHARK_PATH to the tshark binary."
        )

    cmd = [
        tshark_path,
        "-r", input_file,
        "-n",
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "quote=d",
    ]
    for _, field in FIELDS:
        cmd.extend(["-e", field])
    return cmd

def prepare_pcap_for_ai(input_file):
    base_name = os.path.splitext(input_file)[0]
    timestamp = datetime.now().strftime("%Y%m%d_%H%M")
    output_file = f"{base_name}_prepared_{timestamp}.txt"

    print(f"[*] Processing {input_file}...")
    
    try:
        cmd = build_tshark_command(input_file)
        total_processed = 0
        last_report_time = time.monotonic()
        last_report_count = 0

        with open(output_file, "w", encoding="utf-8") as f:
            header_cols = " | ".join([name for name, _ in FIELDS])
            f.write(f"""SYSTEM INSTRUCTION:
You are a Senior Network Engineer. I am uploading a full packet capture (text export).
Please analyze this traffic for:
1. Connection errors (TCP Resets, Retransmissions, etc.)
2. Latency issues or unusual time gaps between packets.
3. Protocol anomalies.
Provide a summary of the 'story' of this capture in plain human language.
Note: TIMESTAMP is seconds since capture start; DELTA is time since previous packet.

--- DATA START ---
{header_cols}
""")

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            terminated_early = False
            try:
                for i, raw in enumerate(proc.stdout, start=1):
                    if PACKET_LIMIT > 0 and i > PACKET_LIMIT:
                        print(f"[!] Reached limit of {PACKET_LIMIT} packets. Stopping.")
                        terminated_early = True
                        break

                    parts = raw.rstrip("\n").split("\t")
                    if len(parts) < len(FIELDS):
                        parts.extend([""] * (len(FIELDS) - len(parts)))

                    line = (
                        f"{parts[0]} | {parts[1]} | {parts[2]} | "
                        f"{parts[3]} -> {parts[4]} | {parts[5]} | {parts[6]} | {parts[7]}"
                    )
                    f.write(line + "\n")
                    total_processed = i

                    if PROGRESS_EVERY and i % PROGRESS_EVERY == 0:
                        now = time.monotonic()
                        elapsed = max(now - last_report_time, 1e-6)
                        rate = (i - last_report_count) / elapsed
                        print(f"[*] Processed {i} packets ({rate:.1f} pkt/s)...")
                        last_report_time = now
                        last_report_count = i
            finally:
                if terminated_early:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

                if proc.returncode not in (0, None) and not terminated_early:
                    err = proc.stderr.read().strip()
                    if err:
                        raise RuntimeError(err)

            f.write("--- DATA END ---\n")

        print(f"[+] Success! File saved as: {output_file}")
        print(f"[*] Total packets processed: {total_processed}")
        print("\n--- ACTION ---")
        print(f"Simply upload or copy-paste the contents of '{output_file}' into your AI chat.")

    except Exception as e:
        print(f"[!] Error: {e}")

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python prepare_dump.py example.pcap")
    else:
        prepare_pcap_for_ai(sys.argv[1])
