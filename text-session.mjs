export const PREVIEW_CHARS=200000;
export function makeTextSession(file,item,full){return {file,item,full,preview:full.slice(0,PREVIEW_CHARS),edited:false};}
export function textForExport(session,visible){return session&&!session.edited?session.full:visible;}
