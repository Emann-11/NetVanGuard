"""Tkinter window for NetVanguard. It runs the C++ program and shows the results.

Run from anywhere:  python gui/netvanguard_gui.py
"""
import json
import os
import queue
import subprocess
import tempfile
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

ROOT = Path(__file__).resolve().parent.parent
COLUMNS = [("timestamp", "Time (UTC)", 210), ("rule_id", "Rule", 100), ("src_ip", "Source", 130),
           ("dest_ip", "Destination", 130), ("severity", "Severity", 70), ("message", "Message", 460)]


def find_program():
    name = "netvanguard.exe" if os.name == "nt" else "netvanguard"
    for folder in ("build", "build/Debug", "build/Release", "."):
        path = ROOT / folder / name
        if path.is_file():
            return path
    return None


def analyze(program, capture, skip_checksum):
    """Run one analysis in its own folder. Returns (output, alerts, report path or None)."""
    # A new folder each time, because the program appends to alerts.json.
    run_dir = Path(tempfile.mkdtemp(prefix="netvanguard_"))
    command = [str(program), str(Path(capture).resolve()), "--config", str(ROOT / "config.json")]
    if skip_checksum:
        command.append("--skip-checksum")
    result = subprocess.run(command, cwd=run_dir, capture_output=True, text=True, errors="replace",
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    output = result.stdout + result.stderr
    if result.returncode != 0:
        raise RuntimeError(output.strip() or f"NetVanguard stopped with code {result.returncode}")
    alerts = json.loads((run_dir / "alerts.json").read_text(encoding="utf-8"))
    report = run_dir / "report.html"
    return output, alerts, report if report.is_file() else None


class App:
    def __init__(self, root):
        self.root = root
        self.capture = tk.StringVar()
        self.skip = tk.BooleanVar()
        self.status = tk.StringVar(value="Choose a capture file.")
        self.report = None
        self.results = queue.Queue()

        root.title("NetVanguard")
        root.geometry("1100x600")

        top = ttk.Frame(root, padding=8)
        top.pack(fill="x")
        ttk.Button(top, text="Choose file...", command=self.choose).pack(side="left")
        ttk.Entry(top, textvariable=self.capture).pack(side="left", fill="x", expand=True, padx=8)
        ttk.Checkbutton(top, text="Skip checksum check", variable=self.skip).pack(side="left")
        self.run_button = ttk.Button(top, text="Analyze", command=self.start)
        self.run_button.pack(side="left", padx=8)
        self.report_button = ttk.Button(top, text="Open report", command=self.open_report, state="disabled")
        self.report_button.pack(side="left")

        ttk.Label(root, textvariable=self.status, padding=(8, 0)).pack(anchor="w")

        middle = ttk.Frame(root, padding=8)
        middle.pack(fill="both", expand=True)
        self.table = ttk.Treeview(middle, columns=[c[0] for c in COLUMNS], show="headings")
        for key, title, width in COLUMNS:
            self.table.heading(key, text=title)
            self.table.column(key, width=width, stretch=key == "message")
        scroll = ttk.Scrollbar(middle, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(side="left", fill="both", expand=True)

        self.log = tk.Text(root, height=10, state="disabled")
        self.log.pack(fill="x", padx=8, pady=(0, 8))

    def choose(self):
        path = filedialog.askopenfilename(
            initialdir=ROOT / "samples",
            filetypes=[("Capture files", "*.pcap *.pcapng"), ("All files", "*.*")])
        if path:
            self.capture.set(path)

    def set_log(self, text):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("end", text)
        self.log.configure(state="disabled")

    def start(self):
        if not Path(self.capture.get()).is_file():
            messagebox.showerror("NetVanguard", "Choose an existing capture file first.")
            return
        program = find_program()
        if program is None:
            messagebox.showerror("NetVanguard", "Program not found. Build it first:\n\n"
                                 "cmake -S . -B build\ncmake --build build")
            return
        self.table.delete(*self.table.get_children())
        self.set_log("")
        self.report = None
        self.report_button.configure(state="disabled")
        self.run_button.configure(state="disabled")
        self.status.set("Analyzing...")
        args = (program, self.capture.get(), self.skip.get())
        threading.Thread(target=self.work, args=args, daemon=True).start()
        self.root.after(100, self.poll)

    def work(self, *args):  # background thread: must not touch Tk widgets
        try:
            self.results.put((analyze(*args), None))
        except Exception as error:
            self.results.put((None, error))

    def poll(self):
        try:
            result, error = self.results.get_nowait()
        except queue.Empty:
            self.root.after(100, self.poll)
            return
        self.run_button.configure(state="normal")
        if error:
            self.status.set("Analysis failed.")
            self.set_log(str(error))
            return
        output, alerts, self.report = result
        for alert in alerts:
            self.table.insert("", "end", values=[alert.get(c[0], "") for c in COLUMNS])
        self.set_log(output)
        self.status.set(f"Done. Alerts: {len(alerts)}")
        if self.report:
            self.report_button.configure(state="normal")

    def open_report(self):
        if self.report:
            webbrowser.open(self.report.as_uri())


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
