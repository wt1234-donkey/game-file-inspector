import {classifyClue, clueCategories} from './clues.mjs';

const quiet = new Set(['system','errors','metadata','other']);
export const primaryClueCategories = clueCategories.filter(([key])=>!quiet.has(key));

export function organizeClues(clues) {
  const groups=new Map(clueCategories.map(([key])=>[key,[]]));
  for (const clue of clues) {
    const info=classifyClue(clue.text,clue.region);
    groups.get(info.category).push({clue,info});
  }
  return groups;
}

export function findReferencedFile(name,files) {
  const wanted=name.replaceAll('\\','/').split('/').at(-1).toLocaleLowerCase();
  const matches=files.filter(file=>file.name.toLocaleLowerCase()===wanted);
  return matches.length===1?matches[0]:null;
}

export function clueProvenance(clue, fileKind='unknown') {
  if (fileKind==='pe' && clue.region?.startsWith('资源 ')) return 'PE 资源中的字符串；未经过剧本解析';
  if (fileKind==='pe') return 'EXE 数据区候选字符串；未经过剧本解析';
  if (fileKind==='afs') return 'AFS 成员原始字节扫描；未经过剧本解析';
  if (fileKind==='zip' && clue.memberIndex!=null) return 'ZIP 解压成员内偏移；未经过剧本解析';
  if (fileKind==='zip') return 'ZIP 文件原始字节偏移；未经过剧本解析';
  return '原始字节扫描；未经过格式解析';
}

export function csvCell(value) {return `"${String(value??'').replaceAll('"','""')}"`;}
export function cluesCSV(clues,kind='unknown') {
  const header=['分类','文件','成员或区域','偏移','编码','原文','中文释义','释义可靠','来源'];
  const rows=clues.map(clue=>{
    const info=classifyClue(clue.text,clue.region);
    return [clueCategories.find(([key])=>key===info.category)?.[1]||'其他',clue.fileName||'',clue.region||'',
      `0x${clue.offset.toString(16).toUpperCase()}`,clue.encoding,clue.text,info.translation,
      info.reliable?'术语表':'未确认',clueProvenance(clue,kind)];
  });
  return '\uFEFF'+[header,...rows].map(row=>row.map(csvCell).join(',')).join('\r\n');
}
