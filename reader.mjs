const MiB = 1024 * 1024;
const MAX_ENTRIES = 100000;
const resourceTypes = {1:'CURSOR',2:'BITMAP',3:'ICON',4:'MENU',5:'DIALOG',6:'STRING',7:'FONTDIR',8:'FONT',9:'ACCELERATOR',10:'RCDATA',11:'MESSAGETABLE',12:'GROUP_CURSOR',14:'GROUP_ICON',16:'VERSION',24:'MANIFEST'};
const decoder = (name, fatal = false) => new TextDecoder(name, {fatal});
const u16 = (v, o) => v.getUint16(o, true);
const u32 = (v, o) => v.getUint32(o, true);
const view = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const ascii = bytes => String.fromCharCode(...bytes);
const safe = (v, o, n) => o >= 0 && n >= 0 && o + n <= v.byteLength;
export async function bytesAt(file, start, size) {
  if (start < 0 || size < 0 || start + size > file.size) throw Error('文件区域越界');
  return new Uint8Array(await file.slice(start, start + size).arrayBuffer());
}
export function entropy(bytes) {
  if (!bytes.length) return 0;
  const counts = new Uint32Array(256);
  for (const b of bytes) counts[b]++;
  let value = 0;
  for (const n of counts) if (n) { const p = n / bytes.length; value -= p * Math.log2(p); }
  return Math.round(value * 1000) / 1000;
}
export function detect(bytes, filename = '') {
  const lead = ascii(bytes.subarray(0, Math.min(8, bytes.length)));
  if (lead.startsWith('AFS\0')) return 'afs';
  if (lead.startsWith('MZ')) return 'pe';
  if (lead.startsWith('PK\x03\x04')) return 'zip';
  if (lead.startsWith('XP3\r\n')) return 'xp3';
  if (lead.startsWith('RPA-')) return 'rpa';
  if (lead.startsWith('UnityFS')) return 'unity';
  if (lead.startsWith('OggS')) return 'ogg';
  if (lead.startsWith('RIFF')) return 'riff';
  if (lead.startsWith('\x89PNG')) return 'png';
  if (/\.(txt|ks|tjs|rpy|json|xml|ini|cfg|csv|dir|md|log|srt|ass)$/i.test(filename)) return 'text';
  return 'unknown';
}
export function signatureType(bytes) {
  const type = detect(bytes);
  if (type === 'ogg') return 'Ogg 音频';
  if (type === 'riff') return 'RIFF 音频/视频';
  if (type === 'png') return 'PNG 图像';
  if (type === 'afs') return 'AFS 资源包';
  if (type === 'zip') return 'ZIP 压缩包';
  if (type === 'pe') return 'Windows 程序';
  if (type === 'xp3') return 'XP3 游戏包';
  if (type === 'rpa') return 'Ren’Py 包';
  if (ascii(bytes.subarray(0, 16)).includes('\x7fTIM2')) return 'TIM2 纹理';
  return '未知/专有格式';
}
export async function parseAFS(file) {
  const head = await bytesAt(file, 0, Math.min(file.size, 8));
  if (head.length < 8 || detect(head) !== 'afs') throw Error('不是有效 AFS 文件');
  const count = u32(view(head), 4);
  if (count > MAX_ENTRIES || 16 + 8 * count > file.size) throw Error('AFS 目录大小无效');
  const table = await bytesAt(file, 8, count * 8 + 8);
  const tv = view(table);
  const nameOffset = u32(tv, count * 8), nameSize = u32(tv, count * 8 + 4);
  const hasNames = nameOffset > 0 && nameSize >= count * 48 && nameOffset + count * 48 <= file.size;
  const names = hasNames ? await bytesAt(file, nameOffset, count * 48) : null;
  const items = [];
  for (let i = 0; i < count; i++) {
    const offset = u32(tv, i * 8), size = u32(tv, i * 8 + 4);
    if (offset < 8 + 8 * count || offset + size > file.size) throw Error(`AFS 成员 ${i} 越界`);
    let name = '';
    if (names) {
      const raw = names.subarray(i * 48, i * 48 + 32);
      const end = raw.indexOf(0);
      name = decoder('shift_jis').decode(end < 0 ? raw : raw.subarray(0, end));
    }
    items.push({index:i, name, offset, size});
  }
  return {kind:'afs', count, named:hasNames, items, note:'按需读取目录和选中的成员；成员扩展名可能与真实格式不同。'};
}
export async function afsMember(file, item) {
  if (item.size > 64 * MiB) throw Error('单个成员超过 64 MiB 网页读取上限');
  return bytesAt(file, item.offset, item.size);
}
export async function parsePE(file) {
  const head = await bytesAt(file, 0, Math.min(file.size, MiB));
  const v = view(head);
  if (!safe(v, 0x3c, 4)) throw Error('EXE 头不完整');
  const pe = u32(v, 0x3c);
  if (!safe(v, pe, 24) || ascii(head.subarray(pe, pe + 4)) !== 'PE\0\0') throw Error('没有有效的 PE 头');
  const count = u16(v, pe + 6), opt = pe + 24, optSize = u16(v, pe + 20), table = opt + optSize;
  if (count > 96 || !safe(v, table, count * 40)) throw Error('PE 节表超出读取上限');
  const magic = u16(v, opt);
  if (magic !== 0x10b && magic !== 0x20b) throw Error('暂不支持该 PE 可选头');
  const dirs = opt + (magic === 0x20b ? 112 : 96);
  const dirCount = u32(v, opt + (magic === 0x20b ? 108 : 92));
  const resourceRVA = dirCount > 2 && safe(v, dirs + 16, 8) ? u32(v, dirs + 16) : 0;
  const resourceSize = resourceRVA ? u32(v, dirs + 20) : 0;
  const sections = [];
  let end = table + count * 40;
  for (let i = 0; i < count; i++) {
    const p = table + i * 40;
    const name = ascii(head.subarray(p, p + 8)).split('\0')[0];
    const virtualSize = u32(v, p + 8), rva = u32(v, p + 12), rawSize = u32(v, p + 16), offset = u32(v, p + 20);
    const available = offset ? Math.max(0, Math.min(rawSize, file.size - offset)) : 0;
    if (offset && rawSize) end = Math.max(end, Math.min(file.size, offset + rawSize));
    const sample = available ? await bytesAt(file, offset, Math.min(65536, available)) : new Uint8Array();
    sections.push({name, rva, virtualSize, offset, rawSize, available, entropy:entropy(sample)});
  }
  const resources = [];
  const warnings = [];
  const section = sections.find(s => resourceRVA >= s.rva && resourceRVA < s.rva + s.available);
  if (section && resourceSize && resourceSize <= 8 * MiB && resourceRVA - section.rva + resourceSize <= section.available) {
    const baseOffset = section.offset + resourceRVA - section.rva;
    const raw = await bytesAt(file, baseOffset, resourceSize), rv = view(raw), visited = new Set();
    const ident = x => {
      if (!(x & 0x80000000)) return x;
      const p = x & 0x7fffffff;
      if (!safe(rv, p, 2)) return '[无效名称]';
      const len = u16(rv, p);
      return len <= 256 && safe(rv, p + 2, len * 2) ? decoder('utf-16le').decode(raw.subarray(p + 2, p + 2 + len * 2)) : '[无效名称]';
    };
    const mapRVA = (rva, length) => {
      const s = sections.find(x => rva >= x.rva && rva - x.rva + length <= x.available);
      return s ? s.offset + rva - s.rva : null;
    };
    async function walk(rel, route = [], depth = 0) {
      if (depth > 3 || visited.has(rel) || resources.length >= 2000 || !safe(rv, rel, 16)) return;
      visited.add(rel);
      const n = u16(rv, rel + 12) + u16(rv, rel + 14);
      if (n > 2000 || !safe(rv, rel + 16, n * 8)) return;
      for (let i = 0; i < n && resources.length < 2000; i++) {
        const p = rel + 16 + i * 8, target = u32(rv, p + 4), names = [...route, ident(u32(rv, p))];
        if (target & 0x80000000) { await walk(target & 0x7fffffff, names, depth + 1); continue; }
        if (!safe(rv, target, 16)) continue;
        const dataRVA = u32(rv, target), size = u32(rv, target + 4), off = mapRVA(dataRVA, size), type = names[0];
        const entry = {type:resourceTypes[type] || type, name:names[1] ?? '', language:names[2] ?? '', offset:off, size, strings:[]};
        if (type === 16 && off !== null && size <= 65536) {
          const block = await bytesAt(file, off, size);
          entry.strings = scanBuffer(block, off, 5, 100)
            .filter(x => x.encoding === 'UTF-16LE' && /[A-Za-z]{4}/.test(x.text))
            .map(x => ({id:'版本信息', text:x.text}));
        }
        if (type === 6 && off !== null && size <= 65536) {
          const block = await bytesAt(file, off, size), bv = view(block);
          let cursor = 0;
          for (let slot = 0; slot < 16 && safe(bv, cursor, 2); slot++) {
            const len = u16(bv, cursor); cursor += 2;
            if (!safe(bv, cursor, len * 2)) break;
            if (len) entry.strings.push({id:typeof names[1] === 'number' ? (names[1] - 1) * 16 + slot : slot, text:decoder('utf-16le').decode(block.subarray(cursor, cursor + len * 2))});
            cursor += len * 2;
          }
        }
        resources.push(entry);
      }
    }
    await walk(0);
  } else if (resourceRVA) warnings.push('资源目录未映射、过大或不完整');
  const fileReferences=[];
  for (const section of sections.filter(s=>['.data','.rdata'].includes(s.name.toLowerCase())&&s.available)) {
    const raw=await bytesAt(file,section.offset,Math.min(section.available,MiB));
    for(const item of scanBuffer(raw,section.offset,6,2000)) {
      if (/^[\w.-]+\.(?:hxp|hst|hsb|mfs|mfd|nff|ini|txt|arc|afs|dat|pak|mes|adx)$/i.test(item.text)) fileReferences.push(item.text);
    }
  }
  let overlay = null;
  if (end < file.size) {
    const size = file.size - end;
    overlay = {name:'[overlay]', offset:end, available:size, rawSize:size, entropy:entropy(await bytesAt(file,end,Math.min(size,65536)))};
  }
  return {kind:'pe', machine:u16(v, pe + 4).toString(16), timestamp:u32(v, pe + 8), entryPoint:u32(v, opt + 16), sections, resources, overlay, warnings, fileReferences:[...new Set(fileReferences)]};
}
export async function parseZIP(file) {
  const tailSize = Math.min(file.size, 65557), tail = await bytesAt(file, file.size - tailSize, tailSize), tv = view(tail);
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) if (u32(tv,i) === 0x06054b50 && i + 22 + u16(tv,i+20) === tail.length) { eocd = i; break; }
  if (eocd < 0) throw Error('ZIP 中央目录未找到');
  const count = u16(tv,eocd+10), size = u32(tv,eocd+12), offset = u32(tv,eocd+16);
  if (u16(tv,eocd+4)!==0 || u16(tv,eocd+6)!==0 || u16(tv,eocd+8)!==count) throw Error('暂不支持分卷 ZIP');
  if (count===0xffff || size===0xffffffff || offset===0xffffffff) throw Error('暂不支持 ZIP64 目录');
  if (count > 10000 || size > 8 * MiB || offset + size > file.size - tailSize + eocd) throw Error('ZIP 目录超出网页上限');
  const raw = await bytesAt(file,offset,size), v=view(raw), items=[];
  let p=0;
  for (let i=0; i<count; i++) {
    if (!safe(v,p,46) || u32(v,p)!==0x02014b50) throw Error('ZIP 目录损坏');
    const nameLen=u16(v,p+28), extra=u16(v,p+30), comment=u16(v,p+32);
    if (!safe(v,p+46,nameLen+extra+comment)) throw Error('ZIP 文件名越界');
    const flags=u16(v,p+8),nameBytes=raw.slice(p+46,p+46+nameLen), extraBytes=raw.slice(p+46+nameLen,p+46+nameLen+extra);
    const {name,nameEncoding}=decodeZIPName(nameBytes,flags,extraBytes);
    const packed=u32(v,p+20),size=u32(v,p+24),localOffset=u32(v,p+42),disk=u16(v,p+34);
    if(packed===0xffffffff||size===0xffffffff||localOffset===0xffffffff) throw Error('暂不支持 ZIP64 成员');
    if(disk!==0||localOffset+30>file.size) throw Error('ZIP 成员位置无效或属于其他分卷');
    items.push({index:i,name,nameEncoding,nameBytes,extraBytes,offset:localOffset,size,packed,method:u16(v,p+10),flags,crc:u32(v,p+16),directory:name.endsWith('/')});
    p+=46+nameLen+extra+comment;
  }
  return {kind:'zip',count,items,nameEncoding:'auto',note:'点击成员按需解压和预览。旧 ZIP 文件名编码未声明时可切换目录编码；不运行成员文件。'};
}
function crc32(bytes){let crc=0xffffffff;for(const byte of bytes){crc^=byte;for(let j=0;j<8;j++)crc=crc&1?(crc>>>1)^0xedb88320:crc>>>1;}return (crc^0xffffffff)>>>0;}
export function decodeZIPName(nameBytes,flags=0,extraBytes=new Uint8Array(),encoding='auto') {
  if(flags&0x800)return {name:decodeText(nameBytes,'utf-8'),nameEncoding:'UTF-8 标志'};
  // Info-ZIP 0x7075 stores a UTF-8 path with a CRC of the original name.
  const extra=view(extraBytes);
  for(let p=0;safe(extra,p,4);){
    const tag=u16(extra,p),length=u16(extra,p+2);p+=4;
    if(!safe(extra,p,length))break;
    if(tag===0x7075&&length>=5&&extraBytes[p]===1&&u32(extra,p+1)===crc32(nameBytes)){
      try{return {name:decodeText(extraBytes.subarray(p+5,p+length),'utf-8'),nameEncoding:'Unicode 路径（CRC 已验证）'};}
      catch{/* ignore invalid UTF-8 and use original name bytes */}
    }
    p+=length;
  }
  if(nameBytes.every(b=>b<128))return {name:ascii(nameBytes),nameEncoding:'ASCII'};
  if(encoding!=='auto'){
    try{return {name:decodeText(nameBytes,encoding),nameEncoding:`按 ${encoding} 显示`};}
    catch{return {name:`[无法按 ${encoding} 解码：${[...nameBytes].map(b=>b.toString(16).padStart(2,'0')).join(' ')}]`,nameEncoding:`${encoding} 解码失败`};}
  }
  for(const candidate of ['shift_jis','gb18030','big5']){
    try{return {name:decodeText(nameBytes,candidate),nameEncoding:`按 ${candidate} 猜测`};}
    catch{/* try next legacy code page */}
  }
  return {name:decoder('windows-1252').decode(nameBytes),nameEncoding:'按 Windows-1252 猜测'};
}
export function setZIPNameEncoding(report,encoding){
  if(!['auto','shift_jis','gb18030','big5'].includes(encoding))throw Error('不支持的 ZIP 文件名编码');
  report.nameEncoding=encoding;
  for(const item of report.items){const decoded=decodeZIPName(item.nameBytes,item.flags,item.extraBytes,encoding);
    item.name=decoded.name;item.nameEncoding=decoded.nameEncoding;item.directory=item.name.endsWith('/');}
}
export async function zipMember(file,item) {
  const max=32*MiB;
  if(item.directory) throw Error('这是目录，没有可读取的内容');
  if(item.flags&1) throw Error('ZIP 成员已加密，无法在网页中读取');
  if(item.flags&0x40) throw Error('暂不支持强加密 ZIP 成员');
  if(item.method!==0 && item.method!==8) throw Error(`暂不支持 ZIP 压缩方法 ${item.method}`);
  if(item.size>max||item.packed>max) throw Error('单个 ZIP 成员的压缩或解压大小超过 32 MiB 上限');
  if(item.packed===0&&item.size!==0) throw Error('ZIP 成员压缩大小无效');
  const header=await bytesAt(file,item.offset,30),v=view(header);
  if(u32(v,0)!==0x04034b50) throw Error('ZIP 本地文件头损坏');
  if((u16(v,6)&1)!==(item.flags&1)||u16(v,8)!==item.method) throw Error('ZIP 本地文件头与目录不一致');
  const start=item.offset+30+u16(v,26)+u16(v,28);
  if(start+item.packed>file.size) throw Error('ZIP 成员数据越界');
  const compressed=await bytesAt(file,start,item.packed);
  let result;
  if(item.method===0) result=compressed;
  else {
    if(typeof DecompressionStream==='undefined') throw Error('当前浏览器不支持 Deflate 解压');
    let stream;
    try{stream=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('deflate-raw'));}
    catch{throw Error('当前浏览器不支持 ZIP 所需的 deflate-raw 解压');}
    const reader=stream.getReader(),parts=[];let length=0;
    try{while(true){const {done,value}=await reader.read();if(done)break;length+=value.length;
        if(length>max||length>item.size){await reader.cancel();throw Error('ZIP 解压结果超过目录声明的大小或 32 MiB 上限');}parts.push(value);}}
    catch(error){throw Error(`ZIP 解压失败：${error.message}`);}
    result=new Uint8Array(length);let cursor=0;for(const part of parts){result.set(part,cursor);cursor+=part.length;}
  }
  if(result.length!==item.size||crc32(result)!==item.crc) throw Error('ZIP 成员大小或 CRC32 校验失败，文件可能损坏');
  return result;
}
export async function inspect(file) {
  const head=await bytesAt(file,0,Math.min(64,file.size));
  const kind=detect(head,file.name);
  if (kind==='afs') return parseAFS(file);
  if (kind==='pe') return parsePE(file);
  if (kind==='zip') return parseZIP(file);
  return {kind, note:({xp3:'XP3：已识别，暂不解包',rpa:'RPA：已识别，暂不解包',unity:'UnityFS：已识别，暂不解包',text:'文本文件：使用「文本」页预览和转换编码'})[kind] || '可尝试扫描可读字符串或手动预览文本。'};
}
export function decodeText(bytes, encoding='utf-8') { return decoder(encoding, true).decode(bytes); }
const textEncodings=['utf-8','shift_jis','gb18030','big5','euc-jp','euc-kr','utf-16le','utf-16be'];
export function rankDecodings(bytes) {
  const bom=bytes[0]===0xef&&bytes[1]===0xbb&&bytes[2]===0xbf?'utf-8':bytes[0]===0xff&&bytes[1]===0xfe?'utf-16le':bytes[0]===0xfe&&bytes[1]===0xff?'utf-16be':null;
  const sample=bytes.subarray(0,Math.min(bytes.length,16384));
  const ranked=[];
  for(const encoding of textEncodings){
    let decoded;
    for(let trim=0;trim<4&&trim<=sample.length;trim++){
      try{decoded=decodeText(sample.subarray(0,sample.length-trim),encoding);break;}catch{/* sample may end inside one character */}
    }
    if(decoded===undefined)continue;
    const n=Math.max(1,decoded.length),count=re=>(decoded.match(re)||[]).length;
    const controls=count(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g);
    const privateChars=count(/[\ue000-\uf8ff]/g);
    const kana=count(/[\u3040-\u30ff]/g),halfwidth=count(/[\uff61-\uff9f]/g);
    const cjk=count(/[\u3400-\u9fff]/g);
    const strange=count(/[\u0370-\u052f\u0590-\u08ff\u2000-\u206f]/g);
    let score=(encoding==='utf-8'?8:0)+Math.min(kana/n,0.5)*55+Math.min(cjk/n,0.7)*4
      -controls/n*250-privateChars/n*90-halfwidth/n*35-strange/n*12;
    if(encoding==='utf-16le'||encoding==='utf-16be'){
      const evenZeros=sample.filter((b,i)=>i%2===0&&b===0).length;
      const oddZeros=sample.filter((b,i)=>i%2===1&&b===0).length;
      score+=(evenZeros+oddZeros)/Math.max(1,sample.length)>0.16?10:0;
    }
    if(bom)score+=encoding===bom?100:-100;
    ranked.push({encoding,score:Math.round(score*10)/10,sample:decoded.slice(0,3000)});
  }
  ranked.sort((a,b)=>b.score-a.score);
  return ranked;
}
export function bestDecode(bytes) {
  const ranked=rankDecodings(bytes);
  if(!ranked.length)throw Error('无法无损自动解码，请手动指定编码');
  try{return {encoding:ranked[0].encoding,text:decodeText(bytes,ranked[0].encoding),alternatives:ranked.slice(0,3),uncertain:ranked[0].score-(ranked[1]?.score??-100)<5};}
  catch{throw Error(`候选 ${ranked[0].encoding} 无法解码整个文件；可能含混合编码或损坏字节，请手动选择并核对`);}
}
export function repairMojibake(text, wrong='windows-1252', actual='utf-8') {
  const extra='€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ';
  const bytes=[];
  for (const c of text) {
    const cp=c.codePointAt(0);
    if (cp<=255 && !(wrong==='windows-1252' && cp>=128 && cp<160)) bytes.push(cp);
    else if (wrong==='windows-1252' && extra.includes(c)) bytes.push(extra.indexOf(c)+128);
    else throw Error('文字不能按误用编码还原为原字节；可能已发生替换或丢失');
  }
  return decodeText(new Uint8Array(bytes),actual);
}
export function isLikelyText(text) {
  // A low entropy PE section can still be executable code, lookup tables or image bytes.
  const letters=(text.match(/[A-Za-z]/g)||[]).length;
  const ordinary=(text.match(/[A-Za-z0-9 \t._/\\:()<>="'?,;!\-]/g)||[]).length;
  return text.length>=8 && /[A-Za-z]{4}/.test(text)
    && letters/text.length>=0.38 && ordinary/text.length>=0.85
    && !/[~{}|^$#@`]/.test(text)
    && !/(.)\1{7,}/.test(text);
}
export function scanBuffer(bytes, base=0, minChars=6, max=200, quality='raw') {
  const results=[];
  const keep=text=>quality==='raw'||isLikelyText(text);
  // Binary data is only a clue. Restrict automatic extraction to ASCII and UTF-16LE ASCII.
  const isAscii=b=>b>=32&&b<=126;
  for (let i=0; i<bytes.length&&results.length<max;) {
    if (!isAscii(bytes[i])) {i++;continue;}
    let j=i; while(j<bytes.length&&isAscii(bytes[j])&&j-i<8192)j++;
    if (j-i>=minChars) {const text=ascii(bytes.subarray(i,Math.min(j,i+500)));if(keep(text))results.push({offset:base+i,encoding:'ASCII',text});}
    i=Math.max(j,i+1);
  }
  for (let i=0;i+minChars*2<=bytes.length&&results.length<max;i++) {
    if (!isAscii(bytes[i])||bytes[i+1]!==0) continue;
    let j=i;
    while(j+1<bytes.length&&isAscii(bytes[j])&&bytes[j+1]===0&&j-i<16384)j+=2;
    if ((j-i)/2>=minChars) {const text=decoder('utf-16le').decode(bytes.subarray(i,Math.min(j,i+1000)));if(keep(text))results.push({offset:base+i,encoding:'UTF-16LE',text});}
    i=j-1;
  }
  return results.sort((a,b)=>a.offset-b.offset).slice(0,max);
}
export async function scanRegion(file,start,length,{minChars=6,max=200,quality='raw',signal,onProgress}={}) {
  const cap=Math.min(length,64*MiB), chunkSize=MiB;
  const found=[], seen=new Set(); let carry=new Uint8Array();
  for(let p=0;p<cap&&found.length<max;p+=chunkSize) {
    if(signal?.aborted) throw Error('扫描已取消');
    const fresh=await bytesAt(file,start+p,Math.min(chunkSize,cap-p));
    const combined=new Uint8Array(carry.length+fresh.length);combined.set(carry);combined.set(fresh,carry.length);
    for(const item of scanBuffer(combined,start+p-carry.length,minChars,max*2,quality)) if(!seen.has(item.offset)) {
      found.push(item);seen.add(item.offset);if(found.length>=max)break;
    }
    carry=combined.slice(-256);
    onProgress?.(Math.min(cap,p+fresh.length),cap);
    await new Promise(resolve=>setTimeout(resolve,0));
  }
  return {found,truncated:length>cap||found.length>=max,scanned:cap};
}
