import {inspect,bytesAt,signatureType,afsMember,zipMember,bestDecode,rankDecodings,decodeText,repairMojibake,scanRegion,setZIPNameEncoding} from './reader.mjs';
import {classifyClue,clueCategories} from './clues.mjs';
import {organizeClues,primaryClueCategories,findReferencedFile,clueProvenance,cluesCSV} from './insight.mjs';
import {makeTextSession,textForExport} from './text-session.mjs';

const $ = id => document.getElementById(id);
const state = {files:[], current:null, selectedMember:null, page:0, filter:'', scanAbort:null, scanClues:[], audioUrl:null, textSession:null, textRequest:0};
const MiB = 1024 * 1024;
const formatSize = n => n >= MiB ? `${(n/MiB).toFixed(1)} MiB` : n >= 1024 ? `${(n/1024).toFixed(1)} KiB` : `${n} B`;
const hex = n => n == null ? '—' : `0x${n.toString(16).toUpperCase()}`;
function node(tag, className='', text='') { const e=document.createElement(tag); if(className)e.className=className; e.textContent=String(text); return e; }
function clear(e) { e.replaceChildren(); return e; }
function button(label, cls, action) { const b=node('button',cls,label); b.type='button'; b.addEventListener('click',action); return b; }
function text(el,value) { $(el).textContent=String(value); }
function block(title,description='') { const wrap=node('div','section-intro'), copy=node('div'); copy.append(node('h3','',title),node('p','',description)); wrap.append(copy); return wrap; }
function statGrid(pairs) { const grid=node('div','stat-grid'); for(const [label,value] of pairs){const card=node('div','stat');card.append(node('label','',label),node('strong','',value));grid.append(card);} return grid; }
function makeTable(headers, rows, onClick) {
  const wrap=node('div','table-wrap'), table=node('table','data-table'), thead=node('thead'), tr=node('tr');
  for(const h of headers)tr.append(node('th','',h)); thead.append(tr);table.append(thead);
  const tbody=node('tbody');for(const [i,values] of rows.entries()){const row=node('tr');for(const value of values)row.append(node('td','',value)); if(onClick)row.addEventListener('click',()=>onClick(i));tbody.append(row);}table.append(tbody);wrap.append(table);return wrap;
}
function setNotice(message,error=false) { const e=$('notice');e.textContent=message;e.style.borderColor=error?'#e9a78e':'#84a9ff'; }
function addFiles(files) {
  for(const file of files){if(!file||state.files.includes(file))continue;state.files.push(file);}
  drawFiles();if(files.length)selectFile(files[0]);
}
function drawFiles(){const box=clear($('files'));if(!state.files.length){box.append(node('div','empty-side','还没有选择文件'));return;}
  for(const file of state.files){const item=button('',`file-item${file===state.current?.file?' selected':''}`,()=>selectFile(file)); const extension=file.name.split('.').at(-1).slice(0,3).toUpperCase(); const label=node('span');label.append(node('strong','',file.name),node('small','',formatSize(file.size)));item.append(node('span','file-symbol',extension),label);box.append(item);}
}
function selectTab(name){for(const b of document.querySelectorAll('.tab'))b.classList.toggle('active',b.dataset.tab===name);
  for(const tab of ['structure','strings','text'])$(tab+'Panel').hidden=tab!==name;
}
function releaseAudio(){if(state.audioUrl){URL.revokeObjectURL(state.audioUrl);state.audioUrl=null;}}
function resetText(){state.textRequest++;state.textSession=null;$('textOutput').value='';clear($('encodingChoices'));text('textStatus','');text('downloadText','导出当前文本');}
async function selectFile(file){state.scanAbort?.abort();state.current={file, report:null};state.selectedMember=null;state.filter='';state.page=0;releaseAudio();
  $('welcome').hidden=true;$('detail').hidden=false;drawFiles();selectTab('structure');clear($('structurePanel')).append(node('p','muted','正在读取文件头和目录…'));
  state.scanClues=[];clear($('scanResults'));clear($('hexOutput'));resetText();text('hexStatus','');$('clueCategory').value='all';text('filename',file.name);text('fileMeta',formatSize(file.size));text('kindBadge','分析中');setNotice('只读取当前浏览器选择的文件，不发送到 GitHub 或其他服务器。');
  try {const report=await inspect(file);if(state.current?.file!==file)return;state.current.report=report;renderReport();}
  catch(error){if(state.current?.file!==file)return;text('kindBadge','无法解析');clear($('structurePanel')).append(node('p','warn',error.message));setNotice('文件头或目录无法解析；可试试「可读字符串」或「文本与乱码」。',true);setRegions();}
}
function setRegions(){const select=clear($('scanRegion')), r=state.current?.report;
  const add=(value,label)=>{const o=node('option','',label);o.value=value;select.append(o);};
  if(r?.kind==='pe'){
    add('default','优先提取文字线索（跳过机器码）');
    for(let i=0;i<r.sections.length;i++)if(r.sections[i].available)add(`section:${i}`,`原始扫描 ${r.sections[i].name} · ${formatSize(r.sections[i].available)} · 熵 ${r.sections[i].entropy}（可能全是噪声）`);
    if(r.overlay)add('overlay',`原始扫描附加数据 · ${formatSize(r.overlay.available)} · 熵 ${r.overlay.entropy}`);
  }else if(r?.kind==='afs'){if(state.selectedMember)add('member','当前选中的 AFS 成员');add('file','文件开头（最多 64 MiB）');}
  else if(r?.kind==='zip'){if(state.selectedMember)add('member','当前选中的 ZIP 成员');else add('file','ZIP 原始字节（不是解压后的文本）');}
  else add('file','文件开头（最多 64 MiB）');
}
function renderReport(){const {file,report:r}=state.current;const labels={afs:'AFS 资源包',pe:'Windows EXE',zip:'ZIP 压缩包',text:'文本文件',ogg:'Ogg 音频',riff:'RIFF 文件',png:'PNG 图像',xp3:'XP3 游戏包',rpa:'Ren’Py 包',unity:'Unity 资源',unknown:'未知格式'};
  text('kindLabel',r.kind.toUpperCase()+' / FILE INSPECTION');text('kindBadge',labels[r.kind]||r.kind);
  text('fileMeta',`${formatSize(file.size)} · ${file.name}`);
  setNotice(r.kind==='afs'?'AFS 只读取成员目录；选择成员时再读取其文件头。扩展名不一定代表实际格式。':r.kind==='pe'?'EXE 的机器码不是剧情文本。请先看版本资源和默认文字线索；如果文字存放在游戏数据包中，还需要导入对应文件。网页不会运行 EXE。':r.note||'文件仅在当前浏览器中读取，不会上传。');
  setRegions();const panel=clear($('structurePanel'));
  if(r.kind==='afs')renderAFS(panel,r);else if(r.kind==='pe')renderPE(panel,r);else if(r.kind==='zip')renderZIP(panel,r);else renderGeneric(panel,r);
}
function renderAFS(panel,r){clear(panel);panel.append(block('资源包目录',r.named?'读取到内置文件名；点击成员查看文件头、预览或另存。':'这个包没有内置名称表，仍可按索引读取成员。'));
  panel.append(statGrid([['成员数量',r.count.toLocaleString()],['内置文件名',r.named?'有':'无'],['目录读取','按需'],['原文件','保持不变']]));
  const tools=node('div','controls'), search=node('input');search.type='search';search.placeholder='按成员名或序号筛选';search.value=state.filter;
  search.addEventListener('input',()=>{state.filter=search.value.trim().toLowerCase();state.page=0;renderAFS(state.current?.report===r?$('structurePanel'):panel,r);const next=$('structurePanel').querySelector('input[type=search]');next?.focus();next?.setSelectionRange(search.selectionStart,search.selectionStart);});
  tools.append(search);panel.append(tools);
  const filtered=r.items.filter(item=>!state.filter||item.name.toLowerCase().includes(state.filter)||String(item.index).includes(state.filter));
  const pageSize=25,pages=Math.max(1,Math.ceil(filtered.length/pageSize));state.page=Math.min(state.page,pages-1);
  const items=filtered.slice(state.page*pageSize,(state.page+1)*pageSize);
  const rows=items.map(x=>[String(x.index),x.name||`成员 ${x.index}`,formatSize(x.size),hex(x.offset)]);
  panel.append(makeTable(['序号','成员名','大小','文件偏移'],rows,i=>selectMember(items[i])));
  const pagination=node('div','pagination');pagination.append(node('span','',`显示 ${filtered.length?state.page*pageSize+1:0}–${Math.min(filtered.length,(state.page+1)*pageSize)} / ${filtered.length.toLocaleString()}`));
  const prev=button('上一页','',()=>{state.page--;renderAFS($('structurePanel'),r);}), next=button('下一页','',()=>{state.page++;renderAFS($('structurePanel'),r);});prev.disabled=state.page===0;next.disabled=state.page>=pages-1;pagination.append(prev,next);panel.append(pagination);
  const slot=node('div');slot.id='memberSlot';panel.append(slot);
  if(state.selectedMember && r.items[state.selectedMember.index]===state.selectedMember)renderMember(slot,state.selectedMember);
}
async function selectMember(item){state.selectedMember=item;resetText();releaseAudio();const slot=$('memberSlot');clear(slot).append(node('p','muted','正在读取成员文件头…'));setRegions();
  const file=state.current.file;
  try {const bytes=await bytesAt(file,item.offset,Math.min(item.size,32));if(state.current.file!==file||state.selectedMember!==item)return;item.realType=signatureType(bytes);renderMember(slot,item);}
  catch(error){clear(slot).append(node('p','warn',error.message));}
}
function renderMember(slot,item){clear(slot);const box=node('div','member-box');box.append(node('h4','',`${item.index} · ${item.name||'未命名成员'}`));box.append(node('p','',`文件偏移 ${hex(item.offset)} · 大小 ${formatSize(item.size)} · 实际头部：${item.realType||'点击后识别'}`));
  const actions=node('div','controls');actions.append(button('另存原始成员','secondary small',()=>downloadMember(item)));
  if(item.realType==='Ogg 音频'||item.realType==='RIFF 音频/视频')actions.append(button('播放音频','secondary small',()=>playMember(item,box)));
  actions.append(button('完整文本页预览','secondary small',()=>{selectTab('text');previewText();}));box.append(actions);
  const preview=node('div','member-preview');preview.append(node('p','subtle','正在检查前 16 KiB 的候选文本…'));box.append(preview);slot.append(box);
  previewMember(item,preview);
}
async function previewMember(item,preview){const file=state.current?.file;if(!file)return;
  try{const bytes=await bytesAt(file,item.offset,Math.min(item.size,16384));
    if(state.current?.file!==file||state.selectedMember!==item||!preview.isConnected)return;
    clear(preview);const head=node('p','subtle',`前 ${formatSize(bytes.length)} 的只读预览 · ${item.realType||'未知格式'}`);preview.append(head);
    if(item.realType==='Ogg 音频'||item.realType==='RIFF 音频/视频'||item.realType==='TIM2 纹理'){
      preview.append(node('p','subtle','这是媒体字节，不能通过文字编码解出剧情。'));return;
    }
    const sample=readableSample(bytes);
    if(sample){preview.append(node('p','subtle',`${sample.encoding} 候选文字（尚未解析为台词；请核对是否可读）`));preview.append(node('pre','member-text',sample.text.slice(0,3000)));}
    else {preview.append(node('p','subtle','没有可靠的连续文本。可能是专有结构、压缩或加密数据，下面仅显示原始字节。'));
      preview.append(node('pre','member-text',[...bytes.subarray(0,96)].map((b,i)=>`${b.toString(16).padStart(2,'0')}${i%16===15?'\n':' '}`).join('')));}
  }catch(error){if(preview.isConnected)preview.replaceChildren(node('p','warn',error.message));}
}
function readableSample(bytes){if(bytes.length<8)return null;
  const evenZero=bytes.filter((b,i)=>i%2===0&&b===0).length,oddZero=bytes.filter((b,i)=>i%2===1&&b===0).length;
  const utf16=(oddZero>bytes.length*.22&&evenZero<bytes.length*.07)||(evenZero>bytes.length*.22&&oddZero<bytes.length*.07);
  if(!utf16&&bytes.filter(b=>b===0).length>bytes.length*.025)return null;
  try{const decoded=rankDecodings(bytes)[0];if(!decoded)return null;
    const value=decoded.sample.slice(0,3000),controls=[...value].filter(c=>c<' '&&!['\n','\r','\t'].includes(c)).length;
    if(controls>value.length*.025||([...(value.matchAll(/\p{L}/gu))].length<4))return null;
    return {encoding:decoded.encoding,text:value};
  }catch{return null;}
}
function downloadBlob(blob,name){const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),60000);}
function downloadMember(item){const file=state.current.file;const suffix=item.realType==='Ogg 音频'?'.ogg':item.realType==='RIFF 音频/视频'?'.wav':'';
  const original=(item.name||`member_${item.index}`).replace(/[\\/:*?"<>|]/g,'_');const filename=suffix?original.replace(/\.[^.]+$/,suffix):original;
  downloadBlob(file.slice(item.offset,item.offset+item.size),filename);
}
function playMember(item,box){releaseAudio();state.audioUrl=URL.createObjectURL(state.current.file.slice(item.offset,item.offset+item.size,item.realType==='Ogg 音频'?'audio/ogg':'audio/wav'));
  box.querySelector('audio')?.remove();const player=document.createElement('audio');player.controls=true;player.src=state.audioUrl;box.append(player);player.play().catch(()=>{});
}
function renderPE(panel,r){panel.append(block('PE 程序结构','区段的熵值是直接提取文字的参考值；高熵本身不能证明压缩或加密。'));
  panel.append(statGrid([['机器类型',`0x${r.machine.toUpperCase()}`],['区段',r.sections.length],['资源条目',r.resources.length],['附加数据',r.overlay?formatSize(r.overlay.available):'无']]));
  const engine=r.resources.flatMap(x=>x.strings||[]).map(x=>x.text).find(x=>/HIMAURI Script Engine/i.test(x));
  if(engine)panel.append(node('p','engine-hint',`引擎线索：${engine}（来自版本资源）。这是识别依据，不代表已解出脚本。`));
  if(r.fileReferences?.length){panel.append(node('h3','',`程序中出现的外部文件名（${r.fileReferences.length}）`));
    panel.append(node('p','subtle','这些是程序引用，内容未必嵌在 EXE 内。导入同名数据文件后，可点击文件名继续查看。'));
    const refs=node('div','reference-list');for(const name of r.fileReferences){const match=findReferencedFile(name,state.files),row=node('div','reference-row');
      row.append(node('code','',name),node('span','',match?'已导入，可打开':'尚未导入'));
      row.append(match?button('查看文件','secondary small',()=>selectFile(match)):button('选择数据文件','secondary small',()=>$('fileInput').click()));refs.append(row);
    }panel.append(refs);
  }
  panel.append(node('h3','', '区段'));panel.append(makeTable(['名称','文件偏移','文件大小','虚拟地址','样本熵'],r.sections.map(s=>[s.name,hex(s.offset),formatSize(s.rawSize),hex(s.rva),String(s.entropy)])));
  if(r.overlay)panel.append(node('p','subtle',`附加数据：${hex(r.overlay.offset)} · ${formatSize(r.overlay.available)} · 样本熵 ${r.overlay.entropy}`));
  if(r.warnings.length)panel.append(node('p','warn',r.warnings.join('；')));
  panel.append(node('h3','',`Win32 资源（${r.resources.length}）`));
  panel.append(makeTable(['类型','名称','语言','大小','文件偏移'],r.resources.map(x=>[x.type,x.name,x.language,formatSize(x.size),hex(x.offset)])));
  const strings=r.resources.flatMap(x=>x.strings||[]);if(strings.length){panel.append(node('h3','',`资源中的文本（${strings.length}）`));for(const s of strings)panel.append(node('p','subtle',`${s.id}: ${s.text}`));}
}
function renderZIP(panel,r){clear(panel);panel.append(block('ZIP 目录',r.note));panel.append(statGrid([['成员数量',r.count.toLocaleString()],['成员读取','按需'],['支持方法','存储 / Deflate'],['原文件','保持不变']]));
  const tools=node('div','controls'),search=node('input');search.type='search';search.placeholder='筛选文件名或序号';search.value=state.filter;
  search.addEventListener('input',()=>{const position=search.selectionStart;state.filter=search.value.trim().toLowerCase();state.page=0;renderZIP($('structurePanel'),r);const next=$('structurePanel').querySelector('input[type=search]');next?.focus();next?.setSelectionRange(position,position);});tools.append(search);
  const label=node('label','', '旧 ZIP 文件名编码 '),encoding=node('select');
  for(const [value,caption] of [['auto','自动猜测'],['shift_jis','CP932 / Shift-JIS'],['gb18030','GB18030'],['big5','Big5']]){
    const option=node('option','',caption);option.value=value;encoding.append(option);
  }
  encoding.value=r.nameEncoding;encoding.addEventListener('change',()=>{setZIPNameEncoding(r,encoding.value);state.filter='';state.page=0;resetText();renderZIP($('structurePanel'),r);});
  label.append(encoding);tools.append(label);panel.append(tools);
  panel.append(node('p','subtle','仅影响旧 ZIP 的目录名称、搜索和另存文件名；UTF-8 标志及校验有效的 Unicode 路径优先使用原记录。成员内容编码在「文本与乱码」页单独选择。'));
  const filtered=r.items.filter(item=>!state.filter||item.name.toLowerCase().includes(state.filter)||String(item.index).includes(state.filter));
  const pageSize=25,pages=Math.max(1,Math.ceil(filtered.length/pageSize));state.page=Math.min(state.page,pages-1);
  const items=filtered.slice(state.page*pageSize,(state.page+1)*pageSize);
  panel.append(makeTable(['序号','文件名','解压大小','压缩方法'],items.map(x=>[x.index,x.name,formatSize(x.size),x.method===0?'存储':x.method===8?'Deflate':`方法 ${x.method}`]),i=>selectZIPMember(items[i])));
  const pagination=node('div','pagination');pagination.append(node('span','',`显示 ${filtered.length?state.page*pageSize+1:0}–${Math.min(filtered.length,(state.page+1)*pageSize)} / ${filtered.length.toLocaleString()}`));
  const prev=button('上一页','',()=>{state.page--;renderZIP($('structurePanel'),r);}),next=button('下一页','',()=>{state.page++;renderZIP($('structurePanel'),r);});prev.disabled=state.page===0;next.disabled=state.page>=pages-1;pagination.append(prev,next);panel.append(pagination);
  const slot=node('div');slot.id='zipMemberSlot';panel.append(slot);
  if(state.selectedMember&&r.items[state.selectedMember.index]===state.selectedMember)showZIPMember(slot,state.selectedMember);
}
function selectZIPMember(item){state.selectedMember=item;resetText();setRegions();showZIPMember($('zipMemberSlot'),item);}
async function showZIPMember(slot,item){const file=state.current?.file;if(!file||!slot)return;clear(slot).append(node('p','muted','正在校验并读取所选成员…'));
  try{const bytes=await zipMember(file,item);if(state.current?.file!==file||state.selectedMember!==item||!slot.isConnected)return;
    const type=signatureType(bytes.subarray(0,32)),box=node('div','member-box');box.append(node('h4','',`${item.index} · ${item.name||'未命名成员'}`));
    box.append(node('p','subtle',`解压大小 ${formatSize(item.size)} · 压缩大小 ${formatSize(item.packed)} · ${item.nameEncoding} · 文件头：${type} · CRC32 已验证`));
    const actions=node('div','controls');actions.append(button('另存成员','secondary small',()=>{const name=(item.name.split('/').filter(Boolean).at(-1)||`member_${item.index}`).replace(/[\\/:*?"<>|]/g,'_');downloadBlob(new Blob([bytes]),name);}));
    actions.append(button('完整文本页预览','secondary small',()=>{selectTab('text');previewText();}));box.append(actions);
    const preview=node('div','member-preview'),sample=readableSample(bytes.subarray(0,Math.min(bytes.length,16384)));
    preview.append(sample?node('p','subtle',`${sample.encoding} 候选文字；请核对编码与内容`):node('p','subtle','未找到可靠的连续文字。这可能是图像、音频、编译脚本或其他二进制数据。'));
    if(sample)preview.append(node('pre','member-text',sample.text.slice(0,3000)));box.append(preview);clear(slot).append(box);
  }catch(error){if(state.current?.file===file&&state.selectedMember===item&&slot.isConnected)clear(slot).append(node('p','warn',error.message));}
}
function renderGeneric(panel,r){panel.append(block('文件识别结果',r.note));panel.append(statGrid([['文件类型',r.kind.toUpperCase()],['大小',formatSize(state.current.file.size)],['文本预览','可尝试'],['原文件','保持不变']]));}
async function previewText(){const f=state.current?.file;if(!f)return;const item=state.selectedMember;
  const request=++state.textRequest;state.textSession=null;$('textOutput').value='';clear($('encodingChoices'));text('downloadText','导出当前文本');text('textStatus','正在读取并解码文本…');
  try {let bytes;
    if(state.current.report?.kind==='afs'&&item)bytes=await afsMember(f,item);
    else if(state.current.report?.kind==='zip'&&item)bytes=await zipMember(f,item);
    else if(state.current.report?.kind==='zip')throw Error('请先在 ZIP 目录中选择一个文件成员。');
    else if(f.size<=32*MiB)bytes=await bytesAt(f,0,f.size);
    else throw Error('完整文本预览上限为 32 MiB；请先选择包内成员。');
    if(state.current?.file!==f||state.selectedMember!==item||state.textRequest!==request)return;
    const candidates=rankDecodings(bytes.subarray(0,Math.min(bytes.length,16384)));
    const choices=clear($('encodingChoices'));
    if(candidates.length){choices.append(node('strong','', '编码候选（点击切换并核对原文）'));
      for(const choice of candidates.slice(0,3)){
        const label=choice.encoding==='shift_jis'?'CP932 / Shift-JIS':choice.encoding.toUpperCase();
        const candidate=button(label,'secondary small',()=>{$('encoding').value=choice.encoding;previewText();});
        candidate.title=choice.sample.replace(/[\x00-\x1f]/g,' ').slice(0,90);
        choices.append(candidate);
      }
    }
    if($('encoding').value==='auto'&&!readableSample(bytes.subarray(0,Math.min(16384,bytes.length)))){
      $('textOutput').value='';text('textStatus','这段字节没有可靠的连续文本；可能是媒体、专有结构、压缩或加密数据。如确定它是明文，可手动指定编码再预览。');selectTab('text');return;
    }
    let decoded;
    if($('encoding').value==='auto')decoded=bestDecode(bytes);
    else decoded={encoding:$('encoding').value,text:decodeText(bytes,$('encoding').value)};
    state.textSession=makeTextSession(f,item,decoded.text);
    $('textOutput').value=state.textSession.preview;
    text('downloadText',decoded.text.length>200000?'导出完整 UTF-8':'导出 UTF-8');
    text('textStatus',`${decoded.encoding} · ${bytes.length.toLocaleString()} 字节${decoded.text.length>200000?' · 页面仅显示前 20 万字符，未编辑时可导出完整文本':''}。${$('encoding').value==='auto'&&decoded.uncertain?'编码判断不确定，请比较候选。':''}这是编码候选预览，尚未证明属于剧情或完成脚本解析。`);
    selectTab('text');
  }catch(error){if(state.current?.file===f&&state.selectedMember===item&&state.textRequest===request)text('textStatus',error.message);}
}
function renderClues(){const panel=clear($('scanResults')),selected=$('clueCategory').value;
  const grouped=organizeClues(state.scanClues),quiet=new Set(['system','errors','metadata','other']);
  const ordered=[...primaryClueCategories,...clueCategories.filter(([key])=>quiet.has(key))];
  for(const [key,label] of ordered){if(selected!=='all'&&selected!==key)continue;const entries=grouped.get(key);if(!entries.length)continue;
    const collapsed=selected==='all'&&quiet.has(key),group=node(collapsed?'details':'section','clue-group');
    group.append(node(collapsed?'summary':'h4','clue-heading',`${label} · ${entries.length}${collapsed?'（技术线索，点击展开）':''}`));
    for(const {clue,info} of entries){const line=node('div','result-line clue-line');
      const offset=button(hex(clue.offset),'clue-offset-link',()=>showHexContext(clue));offset.title='查看该偏移附近的原始字节';
      line.append(offset,node('span','clue-source',`${clue.region} · ${clue.encoding}`),node('strong','clue-original',clue.text),node('span',`clue-translation${info.reliable?'':' uncertain'}`,`中文释义：${info.translation}`));
      line.append(node('small','clue-provenance',clueProvenance(clue,state.current?.report?.kind)));
      group.append(line);
    }
    panel.append(group);
  }
  if(!panel.children.length)panel.append(node('p','subtle','该分类没有找到线索。'));
}
async function showHexContext(clue){const file=state.current?.file;if(!file)return;
  const member=state.current.report?.kind==='zip'&&clue.memberIndex!=null?state.current.report.items[clue.memberIndex]:null;
  const start=Math.max(0,clue.offset-24),length=Math.min(96,(member?.size??file.size)-start);
  try{const source=member?new Blob([await zipMember(file,member)]):file;
    const bytes=await bytesAt(source,start,length);if(state.current?.file!==file)return;
    const lines=[];for(let i=0;i<bytes.length;i+=16){const part=bytes.subarray(i,i+16);
      lines.push(`${hex(start+i).padEnd(11)} ${[...part].map(x=>x.toString(16).padStart(2,'0')).join(' ').padEnd(47)}  ${[...part].map(x=>x>=32&&x<=126?String.fromCharCode(x):'.').join('')}`);
    }text('hexStatus',`${member?'解压成员 '+member.name:'文件 '+file.name} · ${hex(clue.offset)} · ${clueProvenance(clue,state.current.report?.kind)}`);
    text('hexOutput',lines.join('\n'));
  }catch(error){text('hexStatus',error.message);}
}
async function startScan(){const entry=state.current;if(!entry)return;const f=entry.file,r=entry.report,region=$('scanRegion').value;
  const minChars=Number($('minChars').value);if(!Number.isInteger(minChars)||minChars<3||minChars>100){text('scanStatus','最短长度须在 3–100 之间');return;}
  const abort=new AbortController();state.scanAbort=abort;$('scanButton').disabled=true;$('cancelScan').hidden=false;
  state.scanClues=[];clear($('scanResults'));let areas=[];
  if(r?.kind==='pe'&&region==='default'){
    const textualTypes=new Set(['VERSION','STRING','MANIFEST','MENU','DIALOG','MESSAGETABLE']);
    areas=[...r.resources.filter(x=>textualTypes.has(x.type)&&x.offset!=null&&x.size>0).map(x=>({offset:x.offset,available:x.size,label:`资源 ${x.type}`})),
      ...r.sections.filter(x=>x.available&&!['.text','.rsrc'].includes(x.name.toLowerCase())&&x.entropy<=7.85).sort((a,b)=>(a.name==='.data'?0:1)-(b.name==='.data'?0:1)).map(x=>({...x,label:x.name})),
      ...(r.overlay&&r.overlay.entropy<=7.85?[{...r.overlay,label:'[overlay]'}]:[])];
  }
  else if(region.startsWith('section:')){const x=r.sections[Number(region.split(':')[1])];areas=[{...x,label:x.name}];}
  else if(region==='overlay'&&r?.overlay)areas=[{...r.overlay,label:'[overlay]'}];
  else if(region==='member'&&state.selectedMember)areas=[{offset:state.selectedMember.offset,available:state.selectedMember.size,label:state.selectedMember.name||`成员 ${state.selectedMember.index}`}];
  else areas=[{offset:0,available:f.size,label:'文件开头'}];
  if(!areas.length){text('scanStatus','没有可扫描的低熵区段；可手动选择具体区段查看原始线索。');$('scanButton').disabled=false;$('cancelScan').hidden=true;state.scanAbort=null;return;}
  let total=0,found=[];
  try {const member=r?.kind==='zip'&&region==='member'?state.selectedMember:null;
    const source=member?new Blob([await zipMember(f,member)]):f;
    if(member)areas=[{offset:0,available:source.size,label:`ZIP 成员 ${member.name}`}];
    for(const area of areas){if(abort.signal.aborted)break;if(found.length>=200)break;
      const result=await scanRegion(source,area.offset,area.available,{minChars,max:r?.kind==='pe'&&region==='default'?Math.min(80,200-found.length):200-found.length,quality:r?.kind==='pe'&&region==='default'?'meaningful':'raw',signal:abort.signal,onProgress:(n,cap)=>text('scanStatus',`正在扫描 ${area.label}：${formatSize(n)} / ${formatSize(cap)}…`)});
      total+=Math.min(area.available,64*MiB);found.push(...result.found.map(x=>({...x,region:area.label,memberIndex:member?.index})));
    }
    if(state.current!==entry)return;
    state.scanClues=found.map(x=>({...x,fileName:f.name}));$('clueCategory').value='all';clear($('hexOutput'));text('hexStatus','点击线索的偏移可查看原始字节。');
    const counts=new Map(clueCategories.map(([key])=>[key,0]));for(const x of found){const k=classifyClue(x.text,x.region).category;counts.set(k,counts.get(k)+1);}
    for(const option of $('clueCategory').options)if(option.value!=='all')option.textContent=`${clueCategories.find(([k])=>k===option.value)[1]}（${counts.get(option.value)}）`;
    renderClues();
    text('scanStatus',r?.kind==='zip'&&region==='member'
      ?`在解压成员中找到 ${found.length} 个 ASCII/UTF-16LE 字节片段；偏移相对于成员开头。日文和中文台词请使用「文本与乱码」页按编码预览。`
      :r?.kind==='pe'&&region==='default'
      ?`找到 ${found.length} 条候选文字线索；已跳过机器码、图标等二进制资源和高熵区段。${found.length?'这些多为程序自身的说明或函数名，不代表剧情。':'这个 EXE 中没有发现可信的明文句子；剧情可能位于其他数据文件。'}`
      :`原始扫描找到 ${found.length} 个字节片段；这些可能只是机器码或图片数据的偶然字符，不代表可读文本。`);
  }catch(error){if(state.current===entry)text('scanStatus',error.message);}finally{$('scanButton').disabled=false;$('cancelScan').hidden=true;state.scanAbort=null;}
}
function init(){const open=()=>$('fileInput').click();$('chooseButton').addEventListener('click',e=>{e.stopPropagation();open();});$('addButton').addEventListener('click',open);
  $('dropzone').addEventListener('click',open);$('dropzone').addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();open();}});
  $('fileInput').addEventListener('change',e=>{addFiles([...e.target.files]);e.target.value='';});
  for(const event of ['dragenter','dragover'])$('dropzone').addEventListener(event,e=>{e.preventDefault();$('dropzone').classList.add('dragging');});
  for(const event of ['dragleave','drop'])$('dropzone').addEventListener(event,e=>{e.preventDefault();$('dropzone').classList.remove('dragging');});
  $('dropzone').addEventListener('drop',e=>addFiles([...e.dataTransfer.files]));
  document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>selectTab(b.dataset.tab)));
  $('previewButton').addEventListener('click',previewText);$('scanButton').addEventListener('click',startScan);$('cancelScan').addEventListener('click',()=>state.scanAbort?.abort());
  $('clueCategory').addEventListener('change',renderClues);
  $('exportClues').addEventListener('click',()=>{if(!state.scanClues.length)return;
    downloadBlob(new Blob([cluesCSV(state.scanClues,state.current?.report?.kind)],{type:'text/csv;charset=utf-8'}),`${state.current.file.name}.clues.csv`);
  });
  $('textOutput').addEventListener('input',()=>{if(!state.textSession)return;state.textSession.edited=true;text('downloadText','导出已编辑文本');
    if(state.textSession.full.length>200000)text('textStatus','已编辑当前显示的前 20 万字符；导出只包含编辑区的内容，不会附加未显示的后半部分。');});
  $('downloadText').addEventListener('click',()=>{const session=state.textSession;
    const complete=session&&!session.edited&&session.file===state.current?.file&&session.item===state.selectedMember;
    const value=textForExport(complete?session:null,$('textOutput').value);
    if(!value){text('textStatus','没有可导出的文本');return;}
    downloadBlob(new Blob([value],{type:'text/plain;charset=utf-8'}),`${state.current?.file.name||'recovered'}.utf8.txt`);
    text('textStatus',complete?`已导出完整 UTF-8 文本（${value.length.toLocaleString()} 字符）。`:`已导出当前编辑区文本（${value.length.toLocaleString()} 字符）。`);
  });
  $('repairButton').addEventListener('click',()=>{try{$('textOutput').value=repairMojibake($('textOutput').value,$('wrongEncoding').value,$('actualEncoding').value);if(state.textSession)state.textSession.edited=true;text('downloadText','导出已编辑文本');text('textStatus',state.textSession?.full.length>200000?'已逆转显示的片段；导出仅包含当前编辑区，不包含未显示部分。':'已逆转当前文字，请核对后导出 UTF-8。');}catch(error){text('textStatus',error.message);}});
}
init();
