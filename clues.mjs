// Small, auditable offline glossary. These labels describe program strings;
// they are not a translation of game dialogue or a claim about file contents.
export const clueCategories = [
  ['game','游戏与引擎'],
  ['scene','界面与场景'],
  ['files','文件与配置'],
  ['media','音视频与输入'],
  ['system','系统函数与依赖'],
  ['errors','运行库与错误'],
  ['metadata','资源与元数据'],
  ['other','其他标识']
];

const exact = new Map(Object.entries({
  'MF DEBUG WINDOW':['game','调试窗口'],
  'Matrilineal Family Class':['game','《女系家族》程序类名'],
  'HIMAURI Script Engine Ver2.0':['game','HIMAURI 脚本引擎 2.0 版'],
  'HIMAURI Script Engine 2.0':['game','HIMAURI 脚本引擎 2.0'],
  'HIMAURI ENGINE VER 2.0':['game','HIMAURI 引擎 2.0 版'],
  'HIMAURI Engine (C)HIMAURI':['game','HIMAURI 引擎版权标识'],
  'ERROR - HIMAURI Script Engine':['errors','HIMAURI 脚本引擎错误'],
  'InstType':['files','安装类型'],
  'InstPath':['files','安装路径'],
  'High Color(16bit)':['scene','高彩色（16 位）'],
  'GameDataScreenIn':['scene','游戏数据画面进入（据名称推测）'],
  'SceneTip':['scene','场景提示（据名称推测）'],
  'SceneScrn':['scene','场景画面（据名称推测）'],
  'SoundTip':['scene','声音提示（据名称推测）'],
  'SoundScrn':['scene','声音画面（据名称推测）'],
  'TitleTip':['scene','标题画面提示（据名称推测）'],
  'TitleScrn00':['scene','标题画面 00（据名称推测）'],
  'TitleScrn01':['scene','标题画面 01（据名称推测）'],
  'DirectSound':['media','DirectSound 音频接口'],
  'DirectDraw':['media','DirectDraw 图形接口'],
  'DirectDrawCreate':['media','创建 DirectDraw 图形对象'],
  'COM Library':['system','COM 组件库'],
  'DriverProc':['media','驱动程序入口函数'],
  'aldSoundLibrary':['media','音频库标识（具体实现未确认）'],
  'HEDll_Entry':['system','引擎 DLL 入口函数'],
  'HEDll_Initialize':['system','初始化引擎 DLL'],
  'HEDll_Uninitialize':['system','解除引擎 DLL 初始化'],
  'runtime error':['errors','运行时错误'],
  'Runtime Error!':['errors','运行时错误'],
  'TLOSS error':['errors','数学函数精度损失错误'],
  'SING error':['errors','数学函数奇点错误'],
  'DOMAIN error':['errors','数学函数定义域错误'],
  'Microsoft Visual C++ Runtime Library':['errors','微软 Visual C++ 运行库'],
  'abnormal program termination':['errors','程序异常终止'],
  'VS_VERSION_INFO':['metadata','Windows 版本信息资源'],
  'StringFileInfo':['metadata','版本字符串信息'],
  'CompanyName':['metadata','公司名称字段'],
  'FileDescription':['metadata','文件描述字段'],
  'FileVersion':['metadata','文件版本字段'],
  'InternalName':['metadata','内部名称字段'],
  'LegalCopyright':['metadata','版权声明字段'],
  'OriginalFilename':['metadata','原始文件名字段'],
  'ProductName':['metadata','产品名称字段'],
  'ProductVersion':['metadata','产品版本字段'],
  'VarFileInfo':['metadata','版本语言及代码页信息'],
  'Translation':['metadata','语言与代码页字段'],
  'Comments':['metadata','备注字段'],
  'SunMonTueWedThuFriSat':['system','星期日到星期六的英文缩写表'],
  'JanFebMarAprMayJunJulAugSepOctNovDec':['system','一月到十二月的英文缩写表'],
  'Windows NT %d.%d':['system','Windows NT 版本号格式'],
  'GetLastError':['system','获取上一次系统错误码'],
  'GetActiveWindow':['system','获取当前活动窗口'],
  'GetLastActivePopup':['system','获取最近活动的弹出窗口'],
  'MessageBoxA':['system','显示 ANSI 消息框'],
  'CloseHandle':['system','关闭系统句柄'],
  'CreateEventA':['system','创建事件（ANSI 接口）'],
  'WaitForSingleObject':['system','等待单个对象'],
  'WaitForMultipleObjects':['system','等待多个对象'],
  'SetEvent':['system','触发事件'],
  'ResetEvent':['system','重置事件'],
  'SetFilePointer':['system','设置文件指针位置'],
  'CreateFileA':['system','打开或创建文件（ANSI）'],
  'ReadFile':['system','读取文件'],
  'WriteFile':['system','写入文件'],
  'OpenMutexA':['system','打开互斥量（ANSI 接口）'],
  'PathRemoveFileSpecA':['system','移除路径末尾的文件名（ANSI）'],
  'timeGetTime':['system','获取多媒体计时器时间'],
  'ImmGetCompositionStringA':['media','获取输入法组合文字（ANSI）'],
  'ImmGetContext':['media','获取输入法上下文'],
  'ImmReleaseContext':['media','释放输入法上下文'],
  'ImmSetOpenStatus':['media','设置输入法启用状态'],
  'ImmGetOpenStatus':['media','获取输入法启用状态'],
  'acmStreamOpen':['media','打开音频转换流'],
  'acmStreamClose':['media','关闭音频转换流'],
  'acmStreamSize':['media','查询音频转换流所需缓冲区大小'],
  'acmStreamConvert':['media','转换音频流'],
  'acmStreamPrepareHeader':['media','准备音频转换流缓冲区'],
  'acmStreamUnprepareHeader':['media','解除音频转换流缓冲区准备'],
  'acmFormatSuggest':['media','建议音频格式'],
  'acmDriverOpen':['media','打开音频转换驱动'],
  'acmDriverClose':['media','关闭音频转换驱动'],
  'acmDriverAddA':['media','注册音频转换驱动（ANSI）'],
  'acmDriverRemove':['media','移除音频转换驱动']
}));

const errorFragments = new Map(Object.entries({
  'unable to initialize heap':'无法初始化堆内存',
  'not enough space for lowio initialization':'低层输入输出初始化空间不足',
  'not enough space for stdio initialization':'标准输入输出初始化空间不足',
  'pure virtual function call':'调用了纯虚函数',
  'not enough space for _onexit/atexit table':'退出回调表空间不足',
  'unable to open console device':'无法打开控制台设备',
  'unexpected heap error':'意外的堆内存错误',
  'unexpected multithread lock error':'意外的多线程锁错误',
  'not enough space for thread data':'线程数据空间不足',
  'not enough space for environment':'环境变量空间不足',
  'not enough space for arguments':'命令行参数空间不足',
  'floating point not loaded':'浮点支持模块未加载'
}));

const fileKinds = {hxp:'HXP 游戏数据文件',hst:'HST 数据文件',hsb:'HSB 数据文件',mfs:'MFS 专有文件',mfd:'MFD 数据文件',ini:'INI 配置文件',txt:'文本文件',dll:'Windows 动态链接库',acm:'音频编解码组件',nff:'字体文件',exe:'可执行程序',afs:'AFS 资源包',arc:'游戏资源包',dat:'数据文件',pak:'资源包'};
const apiPrefixes = /^(?:Get|Set|Create|Open|Close|Read|Write|Wait|Find|Delete|Load|Free|Heap|File|Path|Global|Local|Initialize|Enter|Leave|Release|Terminate|Raise|Flush|MessageBox|lstr|Imm|acm)[A-Z0-9_a-z]*$/;

export function classifyClue(raw, region='') {
  const value=raw.trim();
  if (!value) return {category:'other',translation:'空白片段，无法翻译',reliable:false};
  const known=exact.get(value);
  if (known) return {category:known[0],translation:known[1],reliable:true};
  if (errorFragments.has(value.replace(/^-\s*/,''))) return {category:'errors',translation:errorFragments.get(value.replace(/^-\s*/,'')),reliable:true};
  if (/^\s*<[^>]+>/.test(value)) return {category:'metadata',translation:'Windows 应用清单 XML 配置片段（原文保留）',reliable:false};
  if (/^Software\\/i.test(value)) return {category:'files',translation:'Windows 注册表中的软件配置路径（路径原样保留）',reliable:false};
  const match=value.match(/(?:^|[\\/])([^\\/]+)\.([a-z0-9]{2,5})$/i);
  if (match) {
    const ext=match[2].toLowerCase();
    if (fileKinds[ext]) {
      const category=ext==='acm'||(ext==='dll'&&/^(?:winmm|msacm32|ddraw|dsound)$/i.test(match[1]))?'media':ext==='dll'?'system':'files';
      return {category,translation:`${fileKinds[ext]}：${match[1]}（文件名原样保留）`,reliable:true};
    }
  }
  if (/^资源 (?:VERSION|STRING|MANIFEST|DIALOG|MENU|MESSAGETABLE)/.test(region)) return {category:'metadata',translation:'程序资源中的标识或文字；未收录可靠译法',reliable:false};
  if (/^(?:KERNEL32|USER32|GDI32|WINMM|MSACM32|DDRAW)(?:\.dll)?$/i.test(value)) return {category:'system',translation:'Windows 系统组件（名称原样保留）',reliable:true};
  if (/^(?:runtime error|error|fatal error|warning)/i.test(value)) return {category:'errors',translation:'程序错误信息；未收录完整译法',reliable:false};
  if (/^(?:acm|DirectSound|DirectDraw|Imm)[A-Z_a-z0-9]+$/.test(value)) return {category:'media',translation:'音频、图形或输入法函数；具体含义未确认',reliable:false};
  if (apiPrefixes.test(value)) return {category:'system',translation:'Windows 系统函数名；具体含义未确认',reliable:false};
  if (/(?:Screen|Scrn|Scene|Title|Sound|GameData|Tip|Font|Color)/i.test(value) && /^[\w.() -]+$/.test(value)) return {category:'scene',translation:'界面或场景内部标识；具体含义未确认',reliable:false};
  if (/^\s*[-<]?(?:not enough|unable to|unexpected|abnormal)/i.test(value)) return {category:'errors',translation:'运行库错误信息；未收录完整译法',reliable:false};
  return {category:'other',translation:'专有标识或数据片段，未找到可靠中文译法',reliable:false};
}
