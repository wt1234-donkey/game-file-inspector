# 游戏文件识别与乱码恢复工具

本地只读分析游戏文件、脚本和压缩包。提供 Windows 桌面界面和 Python 命令行，不上传游戏文件，不修改原始文件。适合先判断 Galgame 目录中有哪些资源、脚本是否为 CP932／Shift-JIS 编码、乱码能否恢复。

## 安装和启动

安装 Python 3.10 以上版本（Windows 安装时勾选 **Add Python to PATH**）。下载本仓库 ZIP 并解压，在解压目录的终端执行：

```powershell
python -m gamefile.gui
```

若没有 Tk 图形组件，仍可使用命令行：

```powershell
python -m gamefile --help
python -m gamefile inspect "D:\Games\Game\script.ks" --language ja
python -m gamefile scan "D:\Games\Game" --limit 300
python -m gamefile decode "D:\Games\Game\script.ks" --encoding cp932 -o "D:\Games\script_utf8.txt"
python -m gamefile strings "D:\Games\Game\DATA\EGA_010.HXP" --language ja
python -m gamefile inspect "D:\Games\R11_chs.exe"
python -m gamefile strings "D:\Games\R11_chs.exe" --section .rsrc --language ja
python -m gamefile strings "D:\Games\r11_sc_beta.exe" --section "[overlay]" --max-results 50
python -m gamefile list "D:\Games\Game\data.zip"
python -m gamefile decode "D:\Games\Game\data.zip" --member "scenario/start.txt" --encoding cp932 -o "D:\Games\start_utf8.txt"
```

无需第三方依赖。命令在仓库根目录运行；也可通过 `pip install .` 安装，再在其他目录执行 `python -m gamefile ...`。

## 支持边界

| 文件 | 已实现的能力 |
| --- | --- |
| `.txt`、`.ks`、`.rpy`、`.tjs`、`.json` 等文本 | 编码候选、严格解码、UTF-8 导出 |
| CP932、GB18030、Big5、EUC-JP、UTF-8、UTF-16 | 自动候选排序、手动指定编码；UTF-16 优先依据 BOM 或 NUL 分布 |
| ZIP／TAR、部分 GZIP/TAR | 列出文件、受限读取单个文本成员，绝不展开到磁盘 |
| XP3、RPA、UnityFS、Ren'Py `.rpyc` | 识别已知签名或扩展名；目前不解包、不解密 |
| HXP、ARC、PAK、DAT | 未知封包的扩展名提示、头部线索和可读字符串扫描；不声称支持内部结构 |
| PNG、JPEG、Ogg、RIFF、PDF | 文件类型及部分头部元数据 |
| Windows PE EXE | 节表、文件偏移、大小、熵值、附加区、Win32 资源目录；RT_STRING 的 UTF-16 文本。可指定节名扫描，默认跳过高熵区域 |

`inspect` 会报告 EXE 的节和资源，资源条目中的 `offset` 是原文件的字节偏移。`strings` 会显示字符串对应的节和偏移；`--section Sdata` 可单独查看节，`--section "[overlay]"` 可查看文件末尾的附加数据。命令行和桌面版在 PE 文件中默认跳过前 64 KiB 样本熵值高于 7.85 bit/byte 的区域，并在 `skipped_high_entropy_regions` 列出它们。熵值只是判断直接解码是否有意义的线索，不等于压缩或加密的证明。显式指定节仍可查看原始扫描结果，随机字节也可能被误识别为汉字。

以用户提供的两个样本验证：`R11_chs.exe` 的资源字符串可读到 `Memories Off 想い出にかわる君`（资源标签不一定是游戏正式名称），菜单中有分辨率选项，其他节包含 `Save Game` 等界面词；`r11_sc_beta.exe` 有约 1.45 MiB 附加区，其样本熵值很高，直接把字节当作中文解码会得到伪文本。它们的剧情对白不因 PE 结构可解析而自动可提取。两个原始 EXE 不纳入仓库。

对于 `HXP`，不同游戏的结构可能不同；这个版本**不能**从 `EGA_010.HXP` 直接提取全部剧情或翻译后的句子。提供一份无版权问题的小型样本和格式说明后，才适合增加针对性解析器。加密、压缩、字库映射、游戏专有控制码也不能靠字符编码转换还原。

## 两种乱码问题

1. **原始字节选错编码**：在 GUI 中指定 `cp932` 或 `gb18030` 后预览，再导出 UTF-8；如命令行 `decode --encoding cp932`。自动候选只是猜测，请核对台词和标点。
2. **文本已经错误解码后被保存**：如 `ã“` 一类字符，GUI 点击“修复当前文本”，或：

   ```powershell
   python -m gamefile repair broken.txt -o repaired.txt --input-encoding utf-8 --wrong-encoding cp1252 --actual-encoding utf-8
   ```

   运算是 `乱码文字.encode(误用编码).decode(原始编码)`。若错误保存过程中已出现 `�` 或 `?` 替换，丢失的字节无法凭空恢复，应回到原始游戏文件。

## 限制和安全

- 通用文件预览最多读取前 2 MiB；PE 详细结构分析最多读取 64 MiB，超限会在结果中报告。字符串扫描最多读取 64 MiB，返回结果数量有限，并报告截断或跳过区域。完整文本导出最多 64 MiB，超过会明确报错。
- 目录扫描默认至多 100 个普通文件（可设为 1～1000），不跟随符号链接，报告扩展名统计、已识别类型和扫描截断状态。
- 压缩包成员最多读取 8 MiB，并拒绝异常压缩比；无路径解压。ZIP 加密成员不能读取。
- 自动编码判断不能保证日文与中文都准确，尤其是短文本、纯 ASCII、混合编码、错误校验码和二进制中的偶然文字。手动试不同候选，保留原文件。
- 这个工具用于分析自己有权访问的游戏文件；不会绕过 DRM 或复制加密资源。

## 开发

```powershell
python -m unittest discover -s tests -v
```
