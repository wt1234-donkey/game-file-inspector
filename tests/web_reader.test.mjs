import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect,parseAFS,parsePE,afsMember,zipMember,bestDecode,rankDecodings,decodeText,repairMojibake,scanRegion,isLikelyText,decodeZIPName,setZIPNameEncoding} from '../reader.mjs';
import {deflateRawSync} from 'node:zlib';
import {classifyClue,clueCategories} from '../clues.mjs';
import {organizeClues,findReferencedFile,clueProvenance,cluesCSV} from '../insight.mjs';
import {makeTextSession,textForExport,PREVIEW_CHARS} from '../text-session.mjs';

function sampleAFS() {
  const a=new Uint8Array(256),v=new DataView(a.buffer);
  a.set([65,70,83,0]);v.setUint32(4,1,true);
  v.setUint32(8,64,true);v.setUint32(12,11,true);
  v.setUint32(16,128,true);v.setUint32(20,48,true);
  a.set(new TextEncoder().encode('OggSsample!'),64);
  a.set(new TextEncoder().encode('BGM01.ADX'),128);
  return new File([a],'bgmpc.afs');
}
function samplePE() {
  const a=new Uint8Array(0x440),v=new DataView(a.buffer);
  a.set([77,90]);v.setUint32(0x3c,0x80,true);a.set([80,69,0,0],0x80);
  v.setUint16(0x84,0x14c,true);v.setUint16(0x86,1,true);v.setUint16(0x94,0xe0,true);
  v.setUint16(0x98,0x10b,true);v.setUint32(0x98+92,16,true);
  v.setUint32(0x98+96+16,0x1000,true);v.setUint32(0x98+96+20,0x100,true);
  a.set(new TextEncoder().encode('.rsrc'),0x178);
  for(const [p,x] of [[0x180,0x200],[0x184,0x1000],[0x188,0x200],[0x18c,0x200]])v.setUint32(p,x,true);
  for(const [rel,key,target] of [[0,6,0x80000018],[0x18,9,0x80000030],[0x30,0x411,0x48]]){
    v.setUint16(0x200+rel+14,1,true);v.setUint32(0x200+rel+16,key,true);v.setUint32(0x200+rel+20,target,true);
  }
  const text=new TextEncoder().encode('Dialog');
  v.setUint32(0x248,0x1058,true);v.setUint32(0x24c,2+text.length*2+15*2,true);
  v.setUint16(0x258,text.length,true);
  for(let i=0;i<text.length;i++)a[0x25a+i*2]=text[i];
  a.set(new TextEncoder().encode('OVERLAY-TEST'),0x400);
  return new File([a],'sample.exe');
}
function sampleZIP({method=8,flags=8,corrupt=false,claimedSize=null,name=new TextEncoder().encode('scenario/start.txt'),extra=new Uint8Array()}={}) {
  const source=new TextEncoder().encode('Hello from a compressed scenario.');
  const packed=method===8?new Uint8Array(deflateRawSync(source)):source;
  const local=new Uint8Array(30+name.length+packed.length),lv=new DataView(local.buffer);
  lv.setUint32(0,0x04034b50,true);lv.setUint16(6,flags,true);lv.setUint16(8,method,true);
  lv.setUint16(26,name.length,true);local.set(name,30);local.set(packed,30+name.length);
  let crc=0xffffffff;for(const b of source){crc^=b;for(let j=0;j<8;j++)crc=crc&1?(crc>>>1)^0xedb88320:crc>>>1;}crc=(crc^0xffffffff)>>>0;
  const central=new Uint8Array(46+name.length+extra.length),cv=new DataView(central.buffer);
  cv.setUint32(0,0x02014b50,true);cv.setUint16(8,flags,true);cv.setUint16(10,method,true);
  cv.setUint32(16,corrupt?crc^1:crc,true);cv.setUint32(20,packed.length,true);cv.setUint32(24,claimedSize??source.length,true);
  cv.setUint16(28,name.length,true);cv.setUint16(30,extra.length,true);central.set(name,46);central.set(extra,46+name.length);
  const end=new Uint8Array(22),ev=new DataView(end.buffer);
  ev.setUint32(0,0x06054b50,true);ev.setUint16(8,1,true);ev.setUint16(10,1,true);
  ev.setUint32(12,central.length,true);ev.setUint32(16,local.length,true);
  return new File([local,central,end],'scenario.zip');
}
test('ZIP stored and Deflate entries are decoded and CRC checked, including data descriptor flag',async()=>{
  for(const method of [0,8]){const file=sampleZIP({method}),report=await inspect(file);
    assert.equal(report.kind,'zip');assert.equal(report.items[0].name,'scenario/start.txt');
    assert.equal(new TextDecoder().decode(await zipMember(file,report.items[0])),'Hello from a compressed scenario.');
  }
  const bad=sampleZIP({corrupt:true});await assert.rejects(zipMember(bad,(await inspect(bad)).items[0]),/CRC32/);
});
test('ZIP encrypted and oversized members fail before extraction',async()=>{
  const encrypted=sampleZIP({flags:1}),large=sampleZIP({claimedSize:33*1024*1024});
  await assert.rejects(zipMember(encrypted,(await inspect(encrypted)).items[0]),/已加密/);
  await assert.rejects(zipMember(large,(await inspect(large)).items[0]),/32 MiB/);
});
test('legacy ZIP names can be shown with a chosen Chinese or Japanese encoding',async()=>{
  const chinese=Uint8Array.from(Buffer.from('bee7c7e9bdc5b1be2e747874','hex'));
  const report=await inspect(sampleZIP({name:chinese}));
  setZIPNameEncoding(report,'gb18030');
  assert.equal(report.items[0].name,'剧情脚本.txt');
  assert.equal(report.items[0].nameEncoding,'按 gb18030 显示');
  setZIPNameEncoding(report,'auto');
  assert.equal(report.items[0].nameEncoding,'按 shift_jis 猜测');
  const japanese=Uint8Array.from(Buffer.from('83568369838a83492e747874','hex'));
  assert.equal(decodeZIPName(japanese,0,new Uint8Array(),'shift_jis').name,'シナリオ.txt');
});
test('CRC validated ZIP Unicode path takes precedence over a manual legacy choice',async()=>{
  const raw=Uint8Array.from(Buffer.from('bee7c7e9bdc5b1be2e747874','hex'));
  const utf8=new TextEncoder().encode('scenario/剧情.txt');
  const extra=new Uint8Array(4+1+4+utf8.length),v=new DataView(extra.buffer);
  v.setUint16(0,0x7075,true);v.setUint16(2,5+utf8.length,true);extra[4]=1;
  v.setUint32(5,0xeade837c,true);extra.set(utf8,9);
  const file=sampleZIP({name:raw,extra}),report=await inspect(file);
  assert.equal(report.items[0].name,'scenario/剧情.txt');
  setZIPNameEncoding(report,'shift_jis');
  assert.equal(report.items[0].name,'scenario/剧情.txt');
  assert.match(report.items[0].nameEncoding,/CRC 已验证/);
  assert.equal((await zipMember(file,report.items[0])).length,'Hello from a compressed scenario.'.length);
  v.setUint32(5,0,true);
  assert.equal(decodeZIPName(raw,0,extra,'gb18030').name,'剧情脚本.txt');
});
test('AFS index preserves names and true Ogg signature',async()=>{
  const f=sampleAFS(),r=await inspect(f);
  assert.equal(r.count,1);assert.equal(r.items[0].name,'BGM01.ADX');
  assert.equal(new TextDecoder().decode(await afsMember(f,r.items[0])),'OggSsample!');
  assert.rejects(parseAFS(new File([new Uint8Array([65,70,83,0,255,255,255,255])],'bad.afs')));
});
test('PE resources, overlay and string scanning',async()=>{
  const f=samplePE(),r=await parsePE(f);
  assert.equal(r.sections[0].name,'.rsrc');assert.equal(r.overlay.offset,0x400);
  assert.deepEqual(r.resources[0].strings,[{id:128,text:'Dialog'}]);
  const strings=await scanRegion(f,0x400,12);
  assert.equal(strings.found[0].text,'OVERLAY-TEST');
});
test('strict text recovery',()=>{
  const raw=new TextEncoder().encode('你好，世界');
  assert.equal(bestDecode(raw).text,'你好，世界');
  assert.equal(decodeText(raw,'utf-8'),'你好，世界');
  const broken=new TextDecoder('windows-1252').decode(raw);
  assert.equal(repairMojibake(broken,'windows-1252','utf-8'),'你好，世界');
});
test('CP932 dialogue outranks plausible GB18030 mojibake while Chinese stays GB18030',()=>{
  const japanese=Uint8Array.from(Buffer.from('81758da193fa82cd82a282a293568b4382c582b782cb814294fc8de78141897782c591d282c182c482a282e982e681428176','hex'));
  const chinese=Uint8Array.from(Buffer.from('d5e2cac7d2bbb8f6d3cecfb7bdc5b1bea3acbdc7c9abd5fdd4dacbb5bbb0a1a3c7ebbcecb2e9cec4b1beb1e0c2eba1a3','hex'));
  assert.equal(bestDecode(japanese).encoding,'shift_jis');
  assert.match(bestDecode(japanese).text,/今日はいい天気/);
  assert.equal(bestDecode(chinese).encoding,'gb18030');
  assert.match(bestDecode(chinese).text,/游戏脚本/);
  assert.equal(rankDecodings(japanese.subarray(0,japanese.length-1))[0].encoding,'shift_jis');
});
test('UTF-16 without BOM and UTF-16BE with BOM preserve Japanese',()=>{
  const little=Uint8Array.from(Buffer.from('0c307c5f73596f305a3063306830117b6330663044305f3002300d300a00216b6e30e56501307e305f301a4f48305f300230','hex'));
  const big=new Uint8Array([0xfe,0xff,0x30,0x0c,0x5f,0x7c,0x59,0x73,0x30,0x6f]);
  assert.equal(bestDecode(little).encoding,'utf-16le');
  assert.match(bestDecode(little).text,/彼女はずっと/);
  assert.equal(bestDecode(big).encoding,'utf-16be');
  assert.equal(bestDecode(big).text,'「彼女は');
});
test('long script exports all decoded characters until the visible preview is edited',()=>{
  const full='台詞'.repeat(PREVIEW_CHARS/2+1),file={name:'scenario.ks'},item={name:'start.ks'};
  const session=makeTextSession(file,item,full);
  assert.equal(session.preview.length,PREVIEW_CHARS);
  assert.equal(textForExport(session,session.preview).length,full.length);
  session.edited=true;
  assert.equal(textForExport(session,'修改后的预览'),'修改后的预览');
});
test('meaningful clues reject code and lookup-table fragments',async()=>{
  assert.equal(isLikelyText('D$4UUUPUUUQ'),false);
  assert.equal(isLikelyText('~{ywtsqonmlkkkkklmnoqstwy{~'),false);
  assert.equal(isLikelyText('HIMAURI Script Engine Ver2.0'),true);
  const f=new File([new TextEncoder().encode('D$4UUUPUUUQ\0HIMAURI Script Engine Ver2.0\0')],'sample.bin');
  const found=(await scanRegion(f,0,f.size,{quality:'meaningful'})).found;
  assert.deepEqual(found.map(x=>x.text),['HIMAURI Script Engine Ver2.0']);
});
test('offline clues retain originals and categorize without inventing translation',()=>{
  assert.deepEqual(classifyClue('Matrilineal Family Class'),{category:'game',translation:'《女系家族》程序类名',reliable:true});
  assert.deepEqual(classifyClue('acmStreamOpen'),{category:'media',translation:'打开音频转换流',reliable:true});
  assert.equal(classifyClue('initial.hxp').category,'files');
  assert.equal(classifyClue('GetLastError').translation,'获取上一次系统错误码');
  assert.equal(classifyClue('unknownPrivateSymbol').reliable,false);
  assert.equal(new Set(clueCategories.map(([key])=>key)).size,clueCategories.length);
});
test('referenced EXE data files resolve only to a unique imported name',()=>{
  const file={name:'INITIAL.HXP'},other={name:'voice.afs'};
  assert.equal(findReferencedFile('initial.hxp',[file,other]),file);
  assert.equal(findReferencedFile('script.mfs',[file,other]),null);
  assert.equal(findReferencedFile('initial.hxp',[file,{name:'initial.hxp'}]),null);
});
test('clues keep their source and export original and gloss as valid CSV',()=>{
  const clues=[{fileName:'game.exe',region:'.data',offset:0x25,encoding:'ASCII',text:'initial.hxp'},
    {fileName:'game.exe',region:'.rdata',offset:0x30,encoding:'ASCII',text:'GetLastError'}];
  const grouped=organizeClues(clues);
  assert.equal(grouped.get('files').length,1);
  assert.equal(grouped.get('system').length,1);
  assert.match(clueProvenance(clues[0],'pe'),/未经过剧本解析/);
  const csv=cluesCSV(clues,'pe');
  assert.match(csv,/"initial\.hxp","HXP 游戏数据文件：initial/);
  assert.match(csv,/"GetLastError","获取上一次系统错误码"/);
  assert.match(csv,/"0x25"/);
  assert.equal(csv.split('\r\n').length,3);
});
test('PE recognizes referenced script and font filenames without treating them as text',async()=>{
  const a=new Uint8Array(0x400),v=new DataView(a.buffer);
  a.set([77,90]);v.setUint32(0x3c,0x80,true);a.set([80,69,0,0],0x80);
  v.setUint16(0x84,0x14c,true);v.setUint16(0x86,1,true);v.setUint16(0x94,0xe0,true);
  v.setUint16(0x98,0x10b,true);v.setUint32(0x98+92,16,true);
  a.set(new TextEncoder().encode('.data'),0x178);
  for(const [p,x] of [[0x180,0x100],[0x184,0x1000],[0x188,0x100],[0x18c,0x200]])v.setUint32(p,x,true);
  a.set(new TextEncoder().encode('script.mfs\0rrecord.mfd\0mgothic.nff\0'),0x200);
  const report=await parsePE(new File([a],'sample.exe'));
  assert.deepEqual(report.fileReferences,['script.mfs','rrecord.mfd','mgothic.nff']);
});
