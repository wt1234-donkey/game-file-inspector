# 游戏文件识别与乱码恢复工具

本地只读分析游戏文件、脚本和压缩包。提供 Windows 桌面界面和 Python 命令行，不上传游戏文件，不修改原始文件。适合先判断 Galgame 目录中有哪些资源、脚本是否为 CP932／Shift-JIS 编码、乱码能否恢复。

## 免安装网页版

打开 [GitHub Pages 网页版](https://wt1234-donkey.github.io/game-file-inspector/) 并选择文件，即可在浏览器内分析，不需要安装 Python。网页只读取你明确选择的文件；文件内容不会传到 GitHub、本站或其他服务器。实际解析仍在你的设备浏览器里运行，关闭页面后不保留所选文件。

网页版支持：AFS 目录及成员按需读取、名称筛选与分页、单个原始成员另存和可播放音频预览；PE EXE 节表与 Win32 资源字符串；ZIP 目录筛选、旧版文件名编码切换、单个存储或 Deflate 成员的校验、预览与另存；普通文本的 UTF-8、CP932、GB18030、Big5 等编码预览、乱码逆转和 UTF-8 导出。文本页根据假名、控制字符、字节顺序标记等给出编码候选，可点击候选重新预览；候选排序不是语言翻译，也不能保证自动判断正确。AFS 中几百 MB 的语音包不会整包载入内存。网页显示实际成员文件头，名称是 `.ADX` 但文件头是 Ogg 时会说明。

EXE 的「文字线索」默认略过 `.text` 机器码及图标，优先显示版本信息、外部文件名和数据区中的候选文字。手动选择「原始扫描」仍会看到大量无意义的字节片段；低熵和可打印字符并不能证明那是游戏对白。比如 `EGA(4).EXE` 的版本资源写着 `HIMAURI Script Engine Ver2.0`，数据区引用 `initial.hxp`、`initial.hst` 等文件名，这些不是已经解出的剧情。要提取对应脚本，需要再分析游戏数据文件的具体格式。

「文字线索」按游戏与引擎、界面与场景、文件与配置、音视频与输入、系统函数与依赖、运行库与错误、资源与元数据等分类，逐条保留原文和偏移，在后面显示中文释义。释义来自网页内置离线术语表，专有标识或未收录项会注明无法可靠翻译；不接入外部翻译服务，也不会上传文件或扫描结果。函数名的中文释义用于理解程序行为，并非游戏剧情翻译。

页面默认先展示引擎、界面、文件和媒体线索，将系统 API、运行库错误和资源标识折叠。EXE 结构页会把发现的外部文件名与当前已导入文件精确匹配，点击已导入文件即可继续分析；未导入时可选择对应数据文件。AFS 成员详情只读取开头 16 KiB，给出候选编码文本或十六进制字节，保留成员原始下载及完整文本预览入口。点击扫描结果的偏移可核对原始字节，亦可导出含原文、释义、分类及来源的 CSV。匹配文件名或显示候选文字并不等于识别了专有脚本格式。

网页有意限制单段扫描最多 64 MiB，单个文本预览最多 32 MiB，AFS 成员文本预览最多 64 MiB，单个 ZIP 成员的压缩与解压大小各不超过 32 MiB。ZIP 支持存储和 Deflate 成员并校验 CRC32，不支持加密、ZIP64、分卷和其他压缩方法。ZIP 文件名优先采用 UTF-8 标志或经 CRC 验证的 Unicode 路径；旧版未声明编码的文件名默认猜测 CP932，乱码时可在目录中切换为 GB18030、Big5 或 CP932，目录搜索及另存名称也随之更新。这里调整的是文件名，成员内的日文和中文请使用「文本与乱码」页独立选择编码；ZIP 文本线索的偏移相对于解压后的成员。高熵 PE 区段默认不扫描，专有 BIP/T2P 和游戏脚本仍需专用解析器。网页源码在仓库根目录，可用 GitHub Pages 的 `main / (root)` 发布。

文本页最多显示前 20 万字符以保持界面流畅；未编辑时「导出完整 UTF-8」会保存这次已经解码的全部文字。如果修改了预览或执行乱码逆转，导出只保存当前编辑区的内容，并明确提示不会附加未显示的部分。切换文件或包内成员时会清除上一个文本结果。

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
python -m gamefile list "D:\Games\R11\voice.afs" --start 2000 --limit 100
python -m gamefile extract "D:\Games\R11\bgmpc.afs" --member 0 -o "D:\Games\sample.ogg"
python -m gamefile decode "D:\Games\Game\data.zip" --member "scenario/start.txt" --encoding cp932 -o "D:\Games\start_utf8.txt"
```

无需第三方依赖。命令在仓库根目录运行；也可通过 `pip install .` 安装，再在其他目录执行 `python -m gamefile ...`。

## 支持边界

| 文件 | 已实现的能力 |
| --- | --- |
| `.txt`、`.ks`、`.rpy`、`.tjs`、`.json` 等文本 | 编码候选、严格解码、UTF-8 导出 |
| CP932、GB18030、Big5、EUC-JP、UTF-8、UTF-16 | 自动候选排序、手动指定编码；UTF-16 优先依据 BOM 或 NUL 分布 |
| ZIP／TAR、部分 GZIP/TAR | 列出文件、受限读取单个文本成员，绝不展开到磁盘 |
| CRI AFS (`.afs`) | 读取成员数量、名称（如有）、偏移、大小及文件头；按索引分页列出成员，单个成员可另存（最多 8 MiB） |
| XP3、RPA、UnityFS、Ren'Py `.rpyc` | 识别已知签名或扩展名；目前不解包、不解密 |
| HXP、ARC、PAK、DAT | 未知封包的扩展名提示、头部线索和可读字符串扫描；不声称支持内部结构 |
| PNG、JPEG、Ogg、RIFF、PDF | 文件类型及部分头部元数据 |
| Windows PE EXE | 节表、文件偏移、大小、熵值、附加区、Win32 资源目录；RT_STRING 的 UTF-16 文本。可指定节名扫描，默认跳过高熵区域 |

`inspect` 会报告 EXE 的节和资源，资源条目中的 `offset` 是原文件的字节偏移。`strings` 会显示字符串对应的节和偏移；`--section Sdata` 可单独查看节，`--section "[overlay]"` 可查看文件末尾的附加数据。命令行和桌面版在 PE 文件中默认跳过前 64 KiB 样本熵值高于 7.85 bit/byte 的区域，并在 `skipped_high_entropy_regions` 列出它们。熵值只是判断直接解码是否有意义的线索，不等于压缩或加密的证明。显式指定节仍可查看原始扫描结果，随机字节也可能被误识别为汉字。

AFS 的 `list` 返回索引 `index`、原始文件名 `original_name`、实际文件头推测的 `signature_type`，名称仅作参考。指定 `--start`、`--limit` 可浏览大型语音包的后续成员。使用 `extract --member 0 -o sample.ogg` 可复制第 0 个原始成员到新文件；工具不会转换音频或图像格式，也不会覆盖已有文件。桌面界面的“压缩包内路径”可填写 AFS 成员的数字索引，然后预览适合文本的成员；`BIP`／`T2P` 的专有结构目前不解码。

对用户提供的八个 AFS 样本逐一读取目录：`bg.afs` 974 项、`chr.afs` 1894 项、`ev.afs` 316 项，主要是 `.BIP`／`.T2P` 图像；`etc.afs` 25 项，包括字体和界面文件；`bgmpc.afs` 74 项虽名为 `.ADX`，成员实际以 `OggS` 开头；`se.afs` 468 项（425 个 Ogg 和 43 个 RIFF）；`voice.afs` 12158 项，成员头均为 Ogg；`bgm.afs` 74 项无内置名称表，文件头未识别。`file.dir` 是纯文本清单，列有未提供的 `mac.afs`。当前这些包的成员目录没有直接显示剧情脚本，剧情文本需要进一步检查 `mac.afs` 或其他游戏数据。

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
