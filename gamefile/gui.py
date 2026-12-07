"""Small desktop UI for Windows/macOS/Linux with Tk installed."""

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .core import MAX_PREVIEW, decode_bytes, export_text, inspect_directory, inspect_file, read_member, recover_mojibake, scan_file_strings


class Inspector(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("游戏文件与乱码识别工具")
        self.geometry("1000x700")
        self.path = tk.StringVar()
        self.encoding = tk.StringVar(value="auto")
        self.language = tk.StringVar(value="auto")
        self.member = tk.StringVar()
        self.status = tk.StringVar(value="选择一个文件；分析过程仅在本机进行")
        self._build()

    def _build(self):
        toolbar = ttk.Frame(self, padding=8)
        toolbar.pack(fill="x")
        ttk.Entry(toolbar, textvariable=self.path).pack(side="left", expand=True, fill="x")
        ttk.Button(toolbar, text="选择文件", command=self.open_file).pack(side="left", padx=4)
        ttk.Button(toolbar, text="扫描游戏目录", command=self.open_folder).pack(side="left", padx=4)
        ttk.Button(toolbar, text="分析", command=self.inspect).pack(side="left")
        settings = ttk.Frame(self, padding=(8, 0, 8, 8))
        settings.pack(fill="x")
        ttk.Label(settings, text="编码").pack(side="left")
        ttk.Combobox(settings, textvariable=self.encoding, width=15, values=("auto", "utf-8", "cp932", "gb18030", "big5", "euc_jp", "utf-16", "utf-16-le", "utf-16-be", "cp1252", "latin-1")).pack(side="left", padx=4)
        ttk.Label(settings, text="语言提示").pack(side="left")
        ttk.Combobox(settings, textvariable=self.language, width=8, state="readonly", values=("auto", "ja", "zh")).pack(side="left", padx=4)
        ttk.Label(settings, text="压缩包内路径").pack(side="left")
        ttk.Entry(settings, textvariable=self.member, width=29).pack(side="left", padx=4)
        ttk.Button(settings, text="预览文本", command=self.preview).pack(side="left", padx=3)
        ttk.Button(settings, text="扫描字符串", command=self.strings).pack(side="left", padx=3)
        ttk.Button(settings, text="导出 UTF-8", command=self.export).pack(side="left", padx=3)
        repair = ttk.Frame(self, padding=(8, 0, 8, 8))
        repair.pack(fill="x")
        ttk.Label(repair, text="已有乱码：误用编码").pack(side="left")
        self.wrong = tk.StringVar(value="cp1252")
        self.actual = tk.StringVar(value="utf-8")
        ttk.Combobox(repair, textvariable=self.wrong, width=12, values=("cp1252", "latin-1", "gb18030", "cp932")).pack(side="left", padx=3)
        ttk.Label(repair, text="原始编码").pack(side="left")
        ttk.Combobox(repair, textvariable=self.actual, width=12, values=("utf-8", "cp932", "gb18030", "big5")).pack(side="left", padx=3)
        ttk.Button(repair, text="修复当前文本", command=self.repair).pack(side="left", padx=4)
        ttk.Button(repair, text="另存当前文本", command=self.save_text).pack(side="left", padx=4)
        self.output = tk.Text(self, wrap="none", undo=True, font=("Consolas", 11))
        self.output.pack(fill="both", expand=True, padx=8)
        ttk.Label(self, textvariable=self.status, padding=8).pack(fill="x")

    def _show(self, value, status="完成"):
        self.output.delete("1.0", "end")
        self.output.insert("1.0", value)
        self.status.set(status)

    def _run(self, fn):
        try:
            fn()
        except (OSError, ValueError, UnicodeError, LookupError, EOFError, KeyError) as exc:
            messagebox.showerror("无法处理", str(exc))

    def open_file(self):
        name = filedialog.askopenfilename()
        if name:
            self.path.set(name)
            self.inspect()

    def inspect(self):
        self._run(lambda: self._show(json.dumps(inspect_file(self.path.get(), self.language.get()), ensure_ascii=False, indent=2), "只读分析；PE 结构最多 64 MiB"))

    def open_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self._run(lambda: self._show(json.dumps(inspect_directory(folder, self.language.get()), ensure_ascii=False, indent=2), "目录扫描默认最多 100 个文件；查看命令行 --limit 可调整"))

    def _bytes(self):
        if self.member.get():
            return read_member(self.path.get(), self.member.get())
        with open(self.path.get(), "rb") as stream:
            return stream.read(MAX_PREVIEW)

    def preview(self):
        def action():
            data = self._bytes()
            result = decode_bytes(data, self.encoding.get(), self.language.get())
            self._show(result["text"][:150000], f"{result['encoding']}；候选 {result['candidates']}；仅预览前 2 MiB")
        self._run(action)

    def strings(self):
        def action():
            if self.member.get():
                from .core import scan_strings
                values = scan_strings(self._bytes(), language=self.language.get())
                summary = "压缩包成员"
            else:
                report = scan_file_strings(self.path.get(), language=self.language.get())
                values = report["strings"]
                summary = "最多扫描 64 MiB" + ("；文件已截断" if report["truncated"] else "")
            self._show("\n".join(f"{v['offset']:08X} [{v['encoding']}] {v['text']}" for v in values), f"发现 {len(values)} 条线索；{summary}")
        self._run(action)

    def export(self):
        target = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("UTF-8 text", "*.txt"), ("All files", "*.*")])
        if target:
            self._run(lambda: self.status.set(str(export_text(self.path.get(), target, self.encoding.get(), self.language.get(), self.member.get() or None))))

    def repair(self):
        self._run(lambda: self._show(recover_mojibake(self.output.get("1.0", "end-1c"), self.wrong.get(), self.actual.get()), "已修复预览；请核对后另存"))

    def save_text(self):
        target = filedialog.asksaveasfilename(defaultextension=".txt")
        if target:
            def action():
                if self.path.get() and Path(target).resolve() == Path(self.path.get()).resolve():
                    raise ValueError("请选择不同于原文件的输出路径")
                Path(target).write_text(self.output.get("1.0", "end-1c"), encoding="utf-8")
                self.status.set(f"已保存 {target}")
            self._run(action)


def main():
    Inspector().mainloop()


if __name__ == "__main__":
    main()
