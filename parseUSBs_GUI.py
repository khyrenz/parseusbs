#!/usr/bin/env python3
"""Desktop interface for parseUSBs.py. Keep both scripts in the same directory."""

import csv
import ctypes
import io
import locale
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from dataclasses import dataclass

REPORTS = ("usb-info.csv", "usb-timeline.csv")
CAPTIONS = ("USB devices", "Connection timeline")


@dataclass
class TableData:
    headers: list
    rows: list
    sources: list
    skipped: int = 0


def read_table(path):
    """Read the parser's CSV, retaining evidence values as strings."""
    raw = path.read_bytes()
    for encoding in dict.fromkeys(("utf-8-sig", locale.getpreferredencoding(False), "cp1252")):
        try:
            content = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise ValueError(f"Cannot decode {path.name}")
    reader = csv.reader(io.StringIO(content, newline=""), strict=True)
    header = next(reader, None)
    if not header:
        raise ValueError(f"Missing CSV header: {path.name}")
    is_summary = header[0] == "Value:"
    if not is_summary and header[0] != "Timestamp":
        raise ValueError(f"Unexpected CSV header: {path.name}")
    start = int(is_summary)
    result = TableData(header[start:], [], [])
    for row in reader:
        if not row or not any(row):
            continue
        if len(row) != len(header):
            result.skipped += 1
        elif is_summary and row[0] == "Source:":
            result.sources = row[start:]
        elif is_summary and row[0] != "":
            result.skipped += 1
        else:
            result.rows.append(tuple(row[start:]))
    return result


def mounted_volumes():
    if os.name == "nt":
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        return [f"{chr(65 + i)}:\\" for i in range(26) if mask & (1 << i)]
    paths = set()
    for base in (Path("/mnt"), Path("/media"), Path("/run/media")):
        try:
            paths.update(str(p) for p in base.iterdir() if p.is_dir()
                         and p.name not in ("wsl", "wslg"))
        except OSError:
            pass
    try:
        with open("/proc/self/mountinfo", encoding="utf-8") as mounts:
            for line in mounts:
                mount = line.split()[4].replace("\\040", " ")
                if mount.startswith(("/mnt/", "/media/", "/run/media/")):
                    paths.add(mount)
    except (OSError, IndexError):
        pass
    return sorted(paths)


def parser_command():
    if getattr(sys, "frozen", False):
        folder = Path(sys.executable).resolve().parent
        engine = folder / ("parseUSBs.exe" if os.name == "nt" else "parseUSBs")
        command = [str(engine)]
    else:
        folder = Path(__file__).resolve().parent
        engine = folder / "parseUSBs.py"
        command = [sys.executable, "-u", str(engine)]
    if not engine.is_file():
        raise FileNotFoundError(f"Parser not found: {engine}\nKeep the GUI and parser together.")
    return command, folder


class AnalysisRunner:
    """Run the unmodified command-line parser and send messages to the GUI."""

    def __init__(self, volume, directory, messages, command, cwd):
        self.volume, self.directory = volume, directory
        self.messages, self.command, self.cwd = messages, command, cwd
        self.cancelled = threading.Event()
        self.lock = threading.Lock()
        self.process = None

    def cancel(self):
        self.cancelled.set()
        with self.lock:
            if self.process and self.process.poll() is None:
                try:
                    self.process.terminate()
                except OSError:
                    pass

    def run(self):
        try:
            args = [*self.command, "-v", self.volume.as_posix(),
                    "-o", "csv", "-d", self.directory.as_posix()]
            env = os.environ.copy()
            env.update(PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
            with self.lock:
                if self.cancelled.is_set():
                    self.messages.put(("cancelled", None))
                    return
                self.process = subprocess.Popen(
                    args, cwd=self.cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    encoding="utf-8", errors="replace", env=env,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            no_devices = False
            with self.process.stdout as output:
                for line in output:
                    no_devices |= "No USB device connections found" in line
                    self.messages.put(("log", line))
            code = self.process.wait()
            if self.cancelled.is_set():
                self.messages.put(("cancelled", None))
            elif code != 0:
                self.messages.put(("error", f"Parser exited with code {code}. See the processing log."))
            else:
                files = [self.directory / name for name in REPORTS]
                if all(p.is_file() for p in files):
                    tables = [read_table(p) for p in files]
                    self.messages.put(("done", tables))
                elif no_devices and not files[0].exists():
                    self.messages.put(("empty", None))
                else:
                    missing = ", ".join(p.name for p in files if not p.is_file())
                    self.messages.put(("error", f"Missing report(s): {missing}. See the processing log."))
        except Exception as exc:
            if self.cancelled.is_set():
                self.messages.put(("cancelled", None))
            else:
                self.messages.put(("error", str(exc)))


class ReportView(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=(8, 8, 8, 8))
        self.data = TableData([], [], [])
        self.reverse = {}
        self.order = []
        self.count = tk.StringVar(value="No results")
        self.tree = ttk.Treeview(self, show="headings", selectmode="extended")
        y = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        x = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        y.grid(row=0, column=1, sticky="ns")
        x.grid(row=1, column=0, sticky="ew")
        bar = ttk.Frame(self)
        bar.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Label(bar, textvariable=self.count).pack(side="left")
        ttk.Button(bar, text="Copy selected rows", command=self.copy).pack(side="right")
        ttk.Button(bar, text="Row details", command=self.details).pack(side="right", padx=6)
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.tree.bind("<Double-1>", self.double_click)
        self.tree.bind("<Control-c>", lambda _: self.copy())
        self.tree.tag_configure("alternate", background="#f0f4f8")

    def load(self, data):
        self.data = data
        self.reverse.clear()
        self.order = list(range(len(data.rows)))
        columns = [f"c{i}" for i in range(len(data.headers))]
        self.tree.delete(*self.tree.get_children())
        self.tree.configure(columns=columns)
        for i, (ident, header) in enumerate(zip(columns, data.headers)):
            width = 140
            if header in ("DeviceFriendlyName", "Notes", "VolumeGUIDs", "VolumeGUID", "DiskID"):
                width = 260
            elif header == "Timestamp" or header.endswith("Connected") or header == "LastRemoved":
                width = 255
            elif header in ("OtherConnections", "OtherDisconnections"):
                width = 220
            elif header in ("Type", "iSerialNumber", "iSerialNumber(|otherSerialNumbers)", "VolumeSerials"):
                width = 210
            self.tree.heading(ident, text=header, command=lambda n=i: self.sort(n))
            self.tree.column(ident, width=width, minwidth=75, stretch=False)
        self.show("")

    def show(self, query):
        self.query = query.casefold().strip()
        self.tree.delete(*self.tree.get_children())
        shown = 0
        for i in self.order:
            row = self.data.rows[i]
            if self.query and not any(self.query in val.casefold() for val in row):
                continue
            self.tree.insert("", "end", iid=str(i), values=row,
                             tags=("alternate",) if shown % 2 else ())
            shown += 1
        note = f" | {self.data.skipped} malformed CSV row(s) not displayed" if self.data.skipped else ""
        self.count.set(f"{shown:,} of {len(self.data.rows):,} rows{note}")

    def sort(self, column):
        descending = self.reverse.get(column, False)
        header = self.data.headers[column]
        numeric = header in ("DeviceSize", "ConnectDuration(secs)", "ReadBytes", "WriteBytes", "VolumeCount")

        def key(i):
            value = self.data.rows[i][column]
            if numeric:
                try:
                    return (0, float(value))
                except ValueError:
                    return (1, value.casefold())
            return (0, value.casefold())

        self.order.sort(key=key, reverse=descending)
        self.reverse[column] = not descending
        self.show(self.query)

    def copy(self):
        selection = self.tree.selection()
        if not selection:
            return
        output = io.StringIO()
        writer = csv.writer(output, delimiter="\t", lineterminator="\n")
        writer.writerow(self.data.headers)
        writer.writerows(self.data.rows[int(i)] for i in selection)
        self.clipboard_clear()
        self.clipboard_append(output.getvalue())

    def double_click(self, event):
        if self.tree.identify_region(event.x, event.y) == "cell":
            self.details()

    def details(self):
        selection = self.tree.selection()
        if not selection:
            return
        row = self.data.rows[int(selection[0])]
        popup = tk.Toplevel(self)
        popup.title("Result details")
        popup.geometry("820x570")
        pane = ttk.Frame(popup, padding=12)
        pane.pack(fill="both", expand=True)
        display = tk.Text(pane, wrap="word", padx=10, pady=10)
        scroll = ttk.Scrollbar(pane, command=display.yview)
        display.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        display.pack(side="left", fill="both", expand=True)
        display.tag_configure("heading", font=("TkDefaultFont", 10, "bold"))
        for i, (header, value) in enumerate(zip(self.data.headers, row)):
            display.insert("end", header + "\n", "heading")
            display.insert("end", (value or "(blank)") + "\n")
            if self.data.sources and self.data.sources[i]:
                display.insert("end", "Source(s): " + self.data.sources[i] + "\n")
            display.insert("end", "\n")
        display.configure(state="disabled")


class USBApp:
    def __init__(self, root):
        self.root = root
        self.messages = queue.Queue()
        self.runner = None
        self.temp = None
        self.volume = None
        self.ready = False
        self.saved = False
        self.closing = False
        root.title("ParseUSBs | USB forensic analysis")
        root.geometry("1320x780")
        root.minsize(760, 420)
        style = ttk.Style(root)
        style.configure("Treeview", rowheight=25)
        style.configure("Treeview.Heading", font=("TkDefaultFont", 9, "bold"))
        style.configure("Title.TLabel", font=("TkDefaultFont", 20, "bold"))

        main = ttk.Frame(root, padding=16)
        main.pack(fill="both", expand=True)
        ttk.Label(main, text="ParseUSBs", style="Title.TLabel").pack(anchor="w")
        ttk.Label(main, text="Mounted Windows volume or KAPE triage folder").pack(anchor="w", pady=(3, 10))
        controls = ttk.Frame(main)
        controls.pack(fill="x")
        self.path = tk.StringVar()
        self.drive = ttk.Combobox(controls, textvariable=self.path, values=mounted_volumes(),
                                  postcommand=lambda: self.drive.configure(values=mounted_volumes()))
        self.drive.pack(side="left", fill="x", expand=True)
        self.browse = ttk.Button(controls, text="Browse...", command=self.choose)
        self.browse.pack(side="left", padx=(6, 0))
        self.analyze = ttk.Button(controls, text="Analyse", command=self.start)
        self.analyze.pack(side="left", padx=(12, 0))
        self.cancel = ttk.Button(controls, text="Cancel", command=self.stop, state="disabled")
        self.cancel.pack(side="left", padx=(6, 0))

        tools = ttk.Frame(main)
        tools.pack(fill="x", pady=(14, 8))
        self.filter = tk.StringVar()
        ttk.Label(tools, text="Filter results:").pack(side="left")
        search = ttk.Entry(tools, textvariable=self.filter, width=38)
        search.pack(side="left", padx=6)
        ttk.Button(tools, text="Clear", command=lambda: self.filter.set("")).pack(side="left")
        self.save = ttk.Button(tools, text="Save both CSVs...", command=self.export, state="disabled")
        self.save.pack(side="right")

        self.tabs = ttk.Notebook(main)
        self.tabs.pack(fill="both", expand=True)
        self.views = [ReportView(self.tabs) for _ in REPORTS]
        for view, caption in zip(self.views, CAPTIONS):
            self.tabs.add(view, text=caption)
        logtab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(logtab, text="Processing log")
        self.log = tk.Text(logtab, wrap="word", font="TkFixedFont", state="disabled")
        logscroll = ttk.Scrollbar(logtab, command=self.log.yview)
        self.log.configure(yscrollcommand=logscroll.set)
        logscroll.pack(side="right", fill="y")
        self.log.pack(side="left", fill="both", expand=True)
        self.status = tk.StringVar(value="Select the mounted Windows volume to begin.")
        footer = ttk.Frame(main)
        footer.pack(fill="x", pady=(10, 0))
        ttk.Label(footer, textvariable=self.status, wraplength=850).pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(footer, mode="indeterminate", length=130)
        self.progress.pack(side="right")
        self.filter.trace_add("write", self.apply_filter)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(80, self.poll)

    def choose(self):
        folder = filedialog.askdirectory(title="Select the mounted Windows volume", mustexist=True)
        if folder:
            self.path.set(folder)

    def apply_filter(self, *_):
        for view in self.views:
            view.show(self.filter.get())

    def clear_results(self):
        self.ready = self.saved = False
        self.save.configure(state="disabled")
        for view, caption in zip(self.views, CAPTIONS):
            view.load(TableData([], [], []))
            self.tabs.tab(view, text=caption)
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self.filter.set("")
        if self.temp:
            self.temp.cleanup()
            self.temp = None

    def start(self):
        if self.runner:
            return
        if not self.path.get().strip():
            messagebox.showwarning("Select volume", "Choose a mounted volume or triage folder first.")
            return
        try:
            path = Path(self.path.get().strip()).resolve(strict=True)
            if not path.is_dir():
                raise ValueError("Select a directory or drive root.")
            command, cwd = parser_command()
        except Exception as exc:
            messagebox.showerror("Cannot start analysis", str(exc))
            return
        if self.ready and not self.saved and not messagebox.askyesno(
                "Unsaved results", "Discard the current unsaved results and begin a new analysis?"):
            return
        try:
            temp_root = Path(tempfile.gettempdir()).resolve()
            if temp_root == path or path in temp_root.parents:
                raise ValueError("The temporary directory is inside the selected volume. "
                                 "Set TEMP/TMP (Windows) or TMPDIR (WSL) to a location outside the evidence.")
            self.clear_results()
            self.temp = tempfile.TemporaryDirectory(prefix="parseusbs-gui-", dir=temp_root)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Cannot create temporary reports", str(exc))
            return
        self.volume = path
        self.runner = AnalysisRunner(path, Path(self.temp.name), self.messages, command, cwd)
        for widget in (self.drive, self.browse, self.analyze):
            widget.configure(state="disabled")
        self.cancel.configure(state="normal")
        self.status.set(f"Analysing {path} ...")
        self.tabs.select(2)
        self.progress.start(12)
        threading.Thread(target=self.runner.run, daemon=True).start()

    def stop(self):
        if self.runner:
            self.cancel.configure(state="disabled")
            self.status.set("Cancelling analysis...")
            self.runner.cancel()

    def poll(self):
        lines = []
        terminal = None
        for _ in range(800):
            try:
                kind, value = self.messages.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                lines.append(value)
            else:
                terminal = kind, value
                break
        if lines:
            self.log.configure(state="normal")
            self.log.insert("end", "".join(lines))
            self.log.see("end")
            self.log.configure(state="disabled")
        if terminal:
            self.finish(*terminal)
            if self.closing:
                return
        self.root.after(80, self.poll)

    def finish(self, kind, value):
        self.runner = None
        self.progress.stop()
        for widget in (self.drive, self.browse, self.analyze):
            widget.configure(state="normal")
        self.cancel.configure(state="disabled")
        if self.closing:
            self.destroy()
            return
        if kind == "done":
            for view, caption, table in zip(self.views, CAPTIONS, value):
                view.load(table)
                self.tabs.tab(view, text=f"{caption} ({len(table.rows):,})")
            self.apply_filter()
            self.ready = True
            self.save.configure(state="normal")
            self.tabs.select(0)
            skipped = sum(t.skipped for t in value)
            self.status.set(f"Complete: {len(value[0].rows):,} devices, {len(value[1].rows):,} timeline events."
                            + (f" {skipped} malformed CSV row(s) omitted from display; original CSVs unchanged."
                               if skipped else ""))
        elif kind == "empty":
            self.status.set("No USB device connections found. No device report was generated.")
            self.tabs.select(0)
        elif kind == "cancelled":
            self.status.set("Analysis cancelled.")
        else:
            self.status.set("Analysis failed. See the processing log.")
            messagebox.showerror("Analysis failed", value)

    def export(self):
        if not self.ready or not self.temp:
            return
        folder = filedialog.askdirectory(title="Choose a destination for both CSV reports", mustexist=True)
        if not folder:
            return
        try:
            target = Path(folder).resolve()
            if target == self.volume or self.volume in target.parents:
                raise ValueError("Select a destination outside the analysed evidence volume or folder.")
            destinations = [target / name for name in REPORTS]
            if any(p.exists() for p in destinations):
                if not messagebox.askyesno("Replace CSV files?", "CSV files with these names already exist. Replace them?"):
                    return
            # Replace destination entries instead of following existing symlinks/hard links.
            with tempfile.TemporaryDirectory(prefix=".parseusbs-export-", dir=target) as staging:
                for name in REPORTS:
                    shutil.copyfile(Path(self.temp.name) / name, Path(staging) / name)
                for name, destination in zip(REPORTS, destinations):
                    os.replace(Path(staging) / name, destination)
            self.saved = True
            self.status.set(f"Both original CSV files saved to {target}")
        except (OSError, ValueError) as exc:
            messagebox.showerror("Cannot save reports", str(exc))

    def close(self):
        if self.runner:
            if messagebox.askyesno("Analysis in progress", "Cancel the analysis and close ParseUSBs?"):
                self.closing = True
                self.stop()
        elif not self.ready or self.saved or messagebox.askyesno(
                "Unsaved results", "Close without saving the CSV reports?"):
            self.destroy()

    def destroy(self):
        try:
            if self.temp:
                self.temp.cleanup()
        finally:
            self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    USBApp(root)
    root.mainloop()

