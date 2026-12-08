import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect,parseAFS,parsePE,afsMember,bestDecode,decodeText,repairMojibake,scanRegion,isLikelyText} from '../reader.mjs';
import {classifyClue,clueCategories} from '../clues.mjs';
import {organizeClues,findReferencedFile,clueProvenance,cluesCSV} from '../insight.mjs';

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
