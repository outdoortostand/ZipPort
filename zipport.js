'use strict';

const maxUint16 = 0xffff;
const maxUint32 = 0xffffffff;
const maxSafeInteger = BigInt(Number.MAX_SAFE_INTEGER);
const big5CandidateLabel = 'Big5（浏览器）';

function nonZipFormat(header) {
  const startsWith = (...bytes) => bytes.length <= header.byteLength &&
    bytes.every((value,index) => header.getUint8(index) === value);
  if (startsWith(0x37,0x7a,0xbc,0xaf,0x27,0x1c)) return '7z';
  if (startsWith(0x52,0x61,0x72,0x21,0x1a,0x07,0x00) ||
      startsWith(0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00)) return 'RAR';
  if (startsWith(0x1f,0x8b,0x08)) return 'gzip';
}

function splitZip() {
  return Error('当前版本暂不支持分卷 ZIP。请收齐全部分卷放在同一目录，再用支持该分卷格式的工具打开。');
}

async function readZip64DirectoryRange(read, tail, locator, tailStart) {
  const invalid = () => Error('无法核对 ZIP64 的中央目录结束记录或定位信息。请用支持 ZIP64 的工具测试压缩包，或请发送方重新打包。');
  if (locator < 0 || tail.getUint32(locator, true) !== 0x07064b50) throw invalid();
  if (tail.getUint32(locator + 4, true) !== 0 || tail.getUint32(locator + 16, true) !== 1)
    throw splitZip();
  const recordStart = tail.getBigUint64(locator + 8, true);
  const locatorPosition = BigInt(tailStart + locator);
  if (recordStart + 56n > locatorPosition) throw invalid();
  const record = await read(Number(recordStart), Number(recordStart + 56n));
  if (record.getUint32(0, true) !== 0x06064b50) throw invalid();
  const recordLength = record.getBigUint64(4, true);
  if (recordLength < 44n || recordStart + 12n + recordLength !== locatorPosition) throw invalid();
  const count = record.getBigUint64(32, true);
  if (record.getUint32(16, true) !== 0 || record.getUint32(20, true) !== 0 ||
      record.getBigUint64(24, true) !== count)
    throw splitZip();
  const size = record.getBigUint64(40, true);
  const start = record.getBigUint64(48, true);
  if (start + size !== recordStart) throw invalid();
  return {count,size,start};
}

function readZip64EntryFields(dir, start, end, fields) {
  const invalid = () => Error('ZIP64 条目的扩展字段缺失或长度与目录声明不符。请用支持 ZIP64 的工具测试压缩包，或请发送方重新打包。');
  const keys = ['uncompressedSize','compressedSize','localOffset','disk'];
  const required = keys.filter(key => fields[key] === (key === 'disk' ? maxUint16 : maxUint32));
  if (!required.length) return;
  const length = required.reduce((total,key) => total + (key === 'disk' ? 4 : 8), 0);
  if (start === undefined || end - start !== length) throw invalid();
  for (const key of required) {
    if (key === 'disk') fields.disk = dir.getUint32(start, true);
    else {
      fields[key] = dir.getBigUint64(start, true);
      start += 8;
    }
  }
}

// Read ZIP directory metadata only. Never inflate file contents.
async function readDirectory(file) {
  if (!Number.isSafeInteger(file.size) || file.size < 0)
    throw Error('压缩包大小超出浏览器可精确定位的范围。请用支持 ZIP64 的工具查看目录。');
  const read = async (start, end) => new DataView(await file.slice(start, end).arrayBuffer());
  const tailStart = Math.max(0, file.size - 65557 - 20);
  const tail = await read(tailStart, file.size);
  let end = tail.byteLength - 22;
  while (end >= 0) {
    if (tail.getUint32(end, true) === 0x06054b50 &&
        end + 22 + tail.getUint16(end + 20, true) === tail.byteLength) break;
    end--;
  }
  if (end < 0) {
    const format = nonZipFormat(tailStart ? await read(0,8) : tail);
    if (format)
      throw Error('文件头识别为 ' + format + '。ZipPort 读取 ZIP 中央目录，请用支持 ' + format + ' 的工具打开，或请发送方提供 ZIP。');
    if (/\.(?:z\d{2,3}|zip\.\d{3,})$/i.test(file.name ?? ''))
      throw Error('找不到 ZIP 中央目录，文件名形似分卷。请向发送方确认所有分卷，在同一目录用支持该格式的工具打开。');
    throw Error('找不到完整的 ZIP 目录。请确认压缩格式和下载是否完成。若发送方提供了多卷，请收齐后用支持该格式的工具打开。');
  }
  const invalid = () => Error('ZIP 目录结构异常或含暂不支持的扩展。请先用打包工具测试完整性，若报损坏则重新获取文件。');
  const classicCount = tail.getUint16(end + 10, true);
  const classicSize = tail.getUint32(end + 12, true);
  const classicStart = tail.getUint32(end + 16, true);
  const disk = tail.getUint16(end + 4, true);
  const directoryDisk = tail.getUint16(end + 6, true);
  const diskCount = tail.getUint16(end + 8, true);
  const classicEnd = classicStart + classicSize === tailStart + end;
  const locator = end - 20;
  // 65,535 is also a valid classic count when the directory ends at the classic record.
  const usesZip64 = classicSize === maxUint32 || classicStart === maxUint32 ||
    disk === maxUint16 || directoryDisk === maxUint16 ||
    (!classicEnd && (classicCount === maxUint16 || diskCount === maxUint16 ||
      (locator >= 0 && tail.getUint32(locator, true) === 0x07064b50)));
  if ([disk,directoryDisk].some(value => value !== 0 && value !== maxUint16)) throw splitZip();
  let range;
  if (usesZip64) {
    range = await readZip64DirectoryRange(read,tail,locator,tailStart);
    if ((classicCount !== maxUint16 && BigInt(classicCount) !== range.count) ||
        (diskCount !== maxUint16 && BigInt(diskCount) !== range.count) ||
        (classicSize !== maxUint32 && BigInt(classicSize) !== range.size) ||
        (classicStart !== maxUint32 && BigInt(classicStart) !== range.start))
      throw Error('ZIP64 和经典结束记录中的目录信息不一致。请用支持 ZIP64 的工具测试压缩包，或请发送方重新打包。');
  } else {
    if (diskCount !== classicCount) throw splitZip();
    if (!classicEnd) throw invalid();
    range = {count:BigInt(classicCount),size:BigInt(classicSize),start:BigInt(classicStart)};
  }
  if (range.size > 16n * 1024n * 1024n || range.count > 25000n)
    throw Error('目录超过本版限制（16 MiB 或 25,000 个条目）。请用本地解压工具查看目录，或请发送方分成多个独立 ZIP。');
  // The range ends within the Blob and the directory limits were checked before slicing.
  const count = Number(range.count);
  const size = Number(range.size);
  const start = Number(range.start);
  const dir = await read(start, start + size);
  const entries = [];
  const utf8 = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true});
  const strictLegacy = new TextDecoder('gb18030', {fatal:true, ignoreBOM:true});
  const shiftJis = new TextDecoder('shift_jis', {fatal:true, ignoreBOM:true});
  const big5 = new TextDecoder('big5', {fatal:true, ignoreBOM:true});
  let p = 0;
  for (let i = 0; i < count; i++) {
    if (p + 46 > size || dir.getUint32(p, true) !== 0x02014b50) throw invalid();
    const flags = dir.getUint16(p + 8, true);
    const method = dir.getUint16(p + 10, true);
    const len = dir.getUint16(p + 28, true);
    const extraStart = p + 46 + len;
    const extraEnd = extraStart + dir.getUint16(p + 30, true);
    const next = extraEnd + dir.getUint16(p + 32, true);
    if (!len || next > size) throw invalid();
    if (len > 4096) throw Error('条目路径超过本版的 4,096 字节限制。');
    const fields = {
      uncompressedSize:dir.getUint32(p + 24, true),
      compressedSize:dir.getUint32(p + 20, true),
      localOffset:dir.getUint32(p + 42, true),
      disk:dir.getUint16(p + 34, true),
    };
    if (flags & 0x2000) throw Error('当前版本暂不支持加密目录。请向发送方确认密码和打包工具，用支持该加密方式的工具先查看目录。');
    let crc32 = dir.getUint32(p + 16, true);
    let aesMethod;
    let zip64Start, zip64End;
    const bytes = new Uint8Array(dir.buffer, p + 46, len);
    let unicodePath, disagreeingUnicodePaths = false;
    for (let field = extraStart; field < extraEnd;) {
      if (field + 4 > extraEnd) throw invalid();
      const id = dir.getUint16(field, true);
      const length = dir.getUint16(field + 2, true);
      const data = field + 4;
      field = data + length;
      if (field > extraEnd) throw invalid();
      if (id === 1) {
        if (zip64Start !== undefined) throw invalid();
        zip64Start = data;
        zip64End = field;
      }
      if (method === 99 && id === 0x9901 && length === 7 &&
          dir.getUint16(data + 2, true) === 0x4541) {
        const version = dir.getUint16(data, true);
        if (version === 1 || version === 2) aesMethod = dir.getUint16(data + 5, true);
        // WinZip AE-2 stores a zero placeholder instead of a file CRC.
        if (version === 2) crc32 = null;
      }
      if (!(flags & 2048) && id === 0x7075 && length > 5 && dir.getUint8(data) === 1 &&
          dir.getUint32(data + 1,true) === nameCrc(bytes)) {
        const pathBytes = new Uint8Array(dir.buffer,data + 5,length - 5);
        const candidate = tryDecode(utf8,pathBytes);
        if (candidate !== undefined) {
          if (pathBytes.length > 4096) throw Error('条目路径超过本版的 4,096 字节限制。');
          if (unicodePath !== undefined && unicodePath !== candidate) disagreeingUnicodePaths = true;
          unicodePath = candidate;
        }
      }
    }
    readZip64EntryFields(dir,zip64Start,zip64End,fields);
    if (fields.disk !== 0) throw splitZip();
    // Bound the declared compressed data and minimum local header without reading either.
    if (BigInt(fields.localOffset) + 30n + BigInt(fields.compressedSize) > range.start)
      throw Error('条目声明的数据范围超出 ZIP 文件区。请用打包工具测试完整性，必要时重新取得压缩包。');
    const entrySize = fields.uncompressedSize <= maxSafeInteger ? Number(fields.uncompressedSize) : fields.uncompressedSize;
    const nonAscii = bytes.some(b => b >= 128);
    if (disagreeingUnicodePaths) unicodePath = undefined;
    const utf8Name = tryDecode(utf8,bytes);
    if ((flags & 2048) && utf8Name === undefined) throw invalid();
    const needsGuess = !(flags & 2048) && nonAscii && unicodePath === undefined;
    const uncertain = needsGuess || disagreeingUnicodePaths;
    let name = unicodePath ?? utf8Name;
    let nameEncoding = unicodePath === undefined ? 'UTF-8' : 'Unicode Path';
    let alternateName, legacyNames, headerName;
    if (needsGuess) {
      const gbName = tryDecode(strictLegacy,bytes);
      const dosName = decodeCp437(bytes);
      if (utf8Name === undefined) {
        name = gbName ?? dosName;
        nameEncoding = gbName === undefined ? 'CP437' : 'GB18030';
      } else if (gbName !== name) alternateName = gbName;
      const japaneseName = tryDecode(shiftJis,bytes);
      legacyNames = [
        {encoding:'CP437',name:dosName},
        {encoding:'Shift_JIS（浏览器）',name:japaneseName},
        {encoding:big5CandidateLabel,name:tryDecode(big5,bytes)},
      ].filter(candidate => candidate.name !== undefined && candidate.name !== name);
    } else if (unicodePath !== undefined) {
      headerName = utf8Name ?? tryDecode(strictLegacy,bytes) ?? decodeCp437(bytes);
      if (headerName === name) headerName = undefined;
    }
    if (name.split('/').length > 128) throw Error('目录嵌套超过本版的 127 层限制。');
    const host = dir.getUint8(p + 5);
    const unix = host === 3;
    const mode = unix ? dir.getUint16(p+40,true) : 0;
    const attributes = dir.getUint32(p + 38, true);
    entries.push({name, ordinal:i + 1, uncertain, nameEncoding, mode, method, aesMethod, crc32, size:entrySize, encrypted:Boolean(flags & 1),
      flags, nameBytes:bytes, localOffset:Number(fields.localOffset), compressedSize:Number(fields.compressedSize), dataLimit:start,
      alternateName, legacyNames, headerName, disagreeingUnicodePaths,
      flaggedUtf8Name:Boolean(flags & 2048) && nonAscii,
      dosUtf8Name:host === 0 && Boolean(flags & 2048) && nonAscii,
      hidden:(host === 0 || host === 10) && Boolean(attributes & 2),
      directory:name.endsWith('/') || (mode & 0xf000) === 0x4000 || Boolean(attributes & 16)});
    p = next;
  }
  if (p !== size) throw invalid();
  return entries;
}

const windowsDevice = /^(con|prn|aux|nul|(?:com|lpt)[1-9¹²³]) *(?:\.|$)/i;
const windowsInvalid = /[<>:"|?*\x00-\x1f]/;
const compressionNames = new Map([
  [0,'Store'], [8,'Deflate'], [9,'Deflate64'], [12,'BZIP2'], [14,'LZMA'], [20,'Zstandard（旧编号）'],
  [93,'Zstandard'], [95,'XZ'], [98,'PPMd']
]);
function compressionLabel(method) {
  const name = compressionNames.get(method);
  return name ? name + '（ZIP 方法 ' + method + '）' : 'ZIP 方法 ' + method;
}

function encryptionLabel(entry) {
  if (entry.aesMethod !== undefined) return 'WinZip AES';
  if (entry.flags & 64) return 'ZIP 强加密';
  return 'ZIP 加密';
}

const crcTable = Uint32Array.from({length:256}, (_, index) => {
  for (let bit = 0; bit < 8; bit++) index = (index >>> 1) ^ ((index & 1) ? 0xedb88320 : 0);
  return index;
});
function nameCrc(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 255];
  return (crc ^ 0xffffffff) >>> 0;
}

function tryDecode(decoder,bytes) {
  try { return decoder.decode(bytes); }
  catch { return undefined; }
}

const cp437High = 'ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0';
function decodeCp437(bytes) {
  let name = '';
  for (const byte of bytes) name += byte < 128 ? String.fromCharCode(byte) : cp437High[byte - 128];
  return name;
}

async function measureCrc(stream, expected, signal, onBytes) {
  signal?.throwIfAborted();
  const reader = stream.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal?.addEventListener('abort',cancel,{once:true});
  let size = 0n;
  let crc = 0xffffffff;
  let lastYield = performance.now();
  try {
    while (true) {
      const {done,value} = await reader.read();
      signal?.throwIfAborted();
      if (done) break;
      size += BigInt(value.byteLength);
      if (size > expected) throw Error('读到的字节数超过预期大小。');
      for (let i = 0; i < value.length; i++) crc = (crc >>> 8) ^ crcTable[(crc ^ value[i]) & 255];
      onBytes(size);
      if (performance.now() - lastYield >= 80) {
        // Let the browser paint progress and handle cancel while buffered data is available.
        await new Promise(resolve => setTimeout(resolve,0));
        signal?.throwIfAborted();
        lastYield = performance.now();
      }
    }
  } finally {
    signal?.removeEventListener('abort',cancel);
    cancel();
    reader.releaseLock();
  }
  if (size !== expected) throw Error('读到的字节数与预期大小不同。');
  return (crc ^ 0xffffffff) >>> 0;
}

async function verifyEntry(file, entry, signal, onBytes) {
  const start = entry.localOffset;
  const header = new DataView(await file.slice(start,start + 30).arrayBuffer());
  if (header.byteLength !== 30 || header.getUint32(0,true) !== 0x04034b50)
    throw Error('找不到与中央目录对应的本地文件头。');
  const nameSize = header.getUint16(26,true);
  const dataStart = start + 30 + nameSize + header.getUint16(28,true);
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > entry.dataLimit) throw Error('本地文件头和目录声明的数据范围不一致。');
  const localFlags = header.getUint16(6,true);
  if (header.getUint16(8,true) !== entry.method || ((localFlags ^ entry.flags) & 0x849))
    throw Error('本地文件头的压缩方式或条目标记与中央目录不一致。');
  if (!(localFlags & 8)) {
    const compressed = header.getUint32(18,true);
    const uncompressed = header.getUint32(22,true);
    if (header.getUint32(14,true) !== entry.crc32 ||
        (compressed !== maxUint32 && compressed !== entry.compressedSize) ||
        (uncompressed !== maxUint32 && BigInt(uncompressed) !== BigInt(entry.size)))
      throw Error('本地文件头的大小或 CRC-32 与中央目录不一致。');
  }
  if (nameSize !== entry.nameBytes.length) throw Error('本地文件头与中央目录记录的文件名不同。');
  const name = new Uint8Array(await file.slice(start + 30,start + 30 + nameSize).arrayBuffer());
  if (name.length !== nameSize || name.some((byte,i) => byte !== entry.nameBytes[i]))
    throw Error('本地文件头与中央目录记录的文件名不同。');
  signal?.throwIfAborted();
  let stream = file.slice(dataStart,dataEnd).stream();
  if (entry.method === 8 && entry.compressedSize) stream = stream.pipeThrough(new DecompressionStream('deflate-raw'));
  if (await measureCrc(stream,BigInt(entry.size),signal,onBytes) !== entry.crc32)
    throw Error('读出的内容与 ZIP 声明的 CRC-32 不符。');
}

async function testArchive(file, entries, {signal,onProgress = () => {}} = {}) {
  let deflate = false;
  try { new DecompressionStream('deflate-raw'); deflate = true; }
  catch { /* Store can still be tested without this browser API. */ }
  const result = {passed:0, directories:0, failed:[], skipped:[]};
  for (const [i,entry] of entries.entries()) {
    signal?.throwIfAborted();
    onProgress(i,entry);
    if (entry.directory) {
      result.directories++;
      continue;
    }
    let reason;
    if (entry.encrypted) reason = '标记为 ' + encryptionLabel(entry) + '。请向发送方确认密码，再用支持这一方式的工具测试。';
    else if (entry.method !== 0 && entry.method !== 8)
      reason = compressionLabel(entry.method) + ' 需要用支持该方式的解压工具测试。';
    else if (entry.method === 8 && entry.compressedSize && !deflate)
      reason = '当前浏览器无法测试 ZIP 中的 Deflate 数据。';
    if (reason) {
      result.skipped.push({entry,reason});
      continue;
    }
    try {
      await verifyEntry(file,entry,signal,size => onProgress(i,entry,size));
      result.passed++;
    } catch (error) {
      signal?.throwIfAborted();
      if (['NotReadableError','NotFoundError','SecurityError'].includes(error.name))
        result.skipped.push({entry,reason:'浏览器无法读取文件数据。请重新选择 ZIP，再运行测试。'});
      else result.failed.push({entry,reason:error instanceof TypeError ? '无法完整解码该数据流。' : error.message});
    }
  }
  return result;
}

// Estimate the ordinary Windows 7-Zip name substitutions for relative paths.
function sevenZipPart(part) {
  let output = part.replace(/[<>:"|?*\x00-\x1f]/g, '_')
    .replace(/[. ]+$/, end => '_'.repeat(end.length));
  if (/^(con|prn|aux|nul|(?:com|lpt)[0-9]) *(?:\.|$)/i.test(output)) output = '_' + output;
  return output;
}

function hasUnflaggedUtf8Name(entry) {
  return entry.uncertain && entry.nameEncoding === 'UTF-8';
}

// Some JavaScript case mappings join names that the tested NTFS volume keeps
// distinct. This set covers those exceptions among BMP characters with a
// lowercase mapping. Other volumes can have different comparison tables.
const ntfsKeepsCase = /[\u0130\u01c5\u01c8\u01cb\u01f2\u037f\u03f4\u0524-\u052e\u10c7\u10cd\u13a0-\u13f5\u1c89\u1c90-\u1cbf\u1e9e\u2126\u212a\u212b\u2c2f\u2c70\u2c7e-\u2c7f\u2ceb-\u2cf2\ua660\ua698-\ua69a\ua78d-\ua7f5]/;
function windowsCaseKey(path) {
  return path.replace(/[A-Z\u0080-\uffff]/g, character =>
    ntfsKeepsCase.test(character)
      ? character : character.toLowerCase());
}

// Track implicit directories as well as files under each target naming rule.
function checkPath(tree, parts, entry, keyFor, report) {
  let siblings = tree.root;
  let merged = false, typeConflict = false;
  for (let i=0; i<parts.length; i++) {
    const part = parts[i], key = keyFor(part);
    let seen = siblings.get(key);
    if (!seen) {
      if (++tree.size > 120000) throw Error('路径节点过多，超出本版检查上限。');
      seen = {};
      siblings.set(key,seen);
    }
    const folder = i < parts.length-1 || entry.directory;
    const otherType = folder ? seen.fileName : seen.dirName;
    if (otherType !== undefined && !typeConflict) {
      typeConflict = report('type',otherType,i) !== false;
    }
    if (!folder) {
      if (seen.fileName !== undefined) report('file',seen.fileName,i);
      else seen.fileName = entry.name;
      return;
    }
    if (!seen.children) {
      seen.dirPart = part;
      seen.dirName = entry.name;
      seen.children = new Map();
    } else if (seen.dirPart !== part && !merged) {
      merged = report('merge',seen.dirName,i) !== false;
    }
    siblings = seen.children;
  }
}

function nameReadingConflicts(entries, keyFor) {
  const hasLegacy = entries.some(entry => entry.uncertain && !entry.disagreeingUnicodePaths && entry.nameBytes);
  const hasExtension = entries.some(entry => entry.nameEncoding === 'Unicode Path');
  if (!hasLegacy && !hasExtension) return [];
  const pathParts = name => {
    const parts = name.replace(/\/$/, '').split('/');
    if (/[\\\0]/.test(name) || /^[A-Za-z]:/.test(name) ||
        parts.length > 128 || parts.some(part => !part || part === '.' || part === '..')) return undefined;
    return parts;
  };
  const regularPaths = [];
  for (const [index,entry] of entries.entries()) {
    if ((!entry.directory && !isOrdinaryFile(entry)) || entry.disagreeingUnicodePaths) continue;
    const parts = pathParts(entry.name);
    if (parts) regularPaths.push({entry,index,primaryKeys:parts.map(keyFor)});
  }
  const codePages = [
    ['UTF-8','utf-8'], ['GB18030','gb18030'], ['CP932（按浏览器 Shift_JIS 近似）','shift_jis'],
    ['CP437',null], ['CP950（按浏览器 Big5 近似）','big5'],
  ];
  const collisions = new Map();
  let incompleteName;
  for (const ignoreExtension of [false,true]) {
    if (ignoreExtension ? !hasExtension : !hasLegacy) continue;
    for (const [label,encoding] of codePages) {
      const decoder = encoding && new TextDecoder(encoding,{fatal:true,ignoreBOM:true});
      const source = (ignoreExtension ? '忽略 Unicode Path 扩展，并使用 ' : '') + label;
      const tree = {root:new Map(),size:0};
      for (const record of regularPaths) {
        const {entry,index,primaryKeys} = record;
        const readHeader = entry.nameEncoding === 'Unicode Path' ? ignoreExtension : entry.uncertain;
        if (readHeader && !entry.nameBytes) continue;
        const path = readHeader
          ? (decoder ? tryDecode(decoder,entry.nameBytes) : decodeCp437(entry.nameBytes))
          : entry.name;
        const parts = path !== undefined && pathParts(path);
        if (!parts) continue;
        if (tree.size + parts.length > 120000) {
          incompleteName ??= entry.name;
          break;
        }
        const keys = path === entry.name ? primaryKeys : parts.map(keyFor);
        checkPath(tree,keys,{name:record,directory:entry.directory},part => part,(kind,other,depth) => {
          if (kind === 'merge') return false;
          const prefix = keys.slice(0,depth + 1);
          if (prefix.every((part,i) => part === primaryKeys[i] && part === other.primaryKeys[i])) return false;
          const destination = parts.slice(0,depth + 1).join('/');
          const pair = JSON.stringify([other.index,index,kind,destination]);
          if (!collisions.has(pair)) collisions.set(pair,{
            name:entry.name, other:other.entry.name, kind, destination, sources:[]
          });
          collisions.get(pair).sources.push(source);
          return true;
        });
      }
    }
  }
  const findings = [...collisions.values()].map(({name,other,kind,destination,sources}) => ({
    level:'risk', title:kind === 'file' ? '另一种名称读法可能重名' : '另一种名称读法可能造成文件与目录冲突',
    name, other, checkTool:true,
    detail:'同一设置采用以下任一读法时可能争用路径 ' + JSON.stringify(destination) + '。读法为 ' +
      sources.join('、') + '。' +
      (kind === 'file' ? '其中一个文件可能被覆盖或跳过。' : '普通文件可能挡住整个子目录，或被目录挡住。') +
      '请在要使用的工具中核对两项原路径。'
  }));
  if (incompleteName !== undefined)
    findings.push({level:'warn',title:'名称候选检查未覆盖整包',name:incompleteName,checkTool:true,
      detail:'部分读法的路径节点超过检查上限。请用实际提取工具核对完整列表。'});
  return findings;
}

function inspect(entries, target, {destination = ''} = {}) {
  const windows = target === 'Windows';
  const mac = target === 'macOS';
  const tree = {root:new Map(), size:0};
  const rewriteTree = windows && entries.some(e => e.name.split('/').some(p => sevenZipPart(p) !== p))
    ? {root:new Map(), size:0} : null;
  const rewriteKey = part => windowsCaseKey(sevenZipPart(part));
  const normalKey = part => {
    if (windows) return windowsCaseKey(part).replace(/^ +|[. ]+$/g, '');
    return mac ? part.toLowerCase().normalize('NFD') : part;
  };
  const tarUnicode = entry => entry.flaggedUtf8Name || entry.nameEncoding === 'Unicode Path';
  const tarTree = windows && entries.some(entry => tarUnicode(entry) && entry.name !== entry.name.normalize('NFC'))
    ? {root:new Map(), size:0} : null;
  const tarKey = part => normalKey(part.normalize('NFC'));
  const linuxNames = target === 'Linux' && entries.some(e => /[\x01-\x1f\x7f]/.test(e.name)) ? new Map() : null;
  const utf8 = new TextEncoder();
  // Include the separator before the entry. A drive root is the shortest local destination.
  const prefixLength = destination ? destination.replace(/[\\/]+$/, '').length + 1 : 3;
  const findings = [];
  const uncertainNames = new Set(entries.filter(entry => entry.uncertain).map(entry => entry.name));
  const legacyByteNames = new Map();
  for (const entry of entries) {
    const {name, mode} = entry;
    const add = (level, title, detail, other, checkTool = false, remedy) => findings.push({level,title,detail,name,other,checkTool,remedy});
    if (entry.uncertain && entry.nameBytes && !entry.disagreeingUnicodePaths && isOrdinaryFile(entry)) {
      const key = String.fromCharCode(...entry.nameBytes);
      const first = legacyByteNames.get(key);
      if (first === undefined) legacyByteNames.set(key,entry.ordinal);
      else add('risk','原名称字节相同，按名字无法分别选中','条目 #' + first + ' 和 #' + entry.ordinal +
        ' 都未标记编码，并使用完全一样的原名称字节。统一换代码页会一起改变两项的读法。分别按名字提取到两个目录也可能取到同一份内容。请发送方从原文件分别命名后重新打包，或按条目序号分别导出并与发送方逐项核验 SHA-256。',undefined,false,'repack');
    }
    const relative = name.replace(/\/$/, '');
    const parts = relative.split('/');
    const unusualSegments = parts.some(s => !s || s === '.' || s === '..') || name.includes('\\');
    const ambiguousPath = unusualSegments || /^[A-Za-z]:\//.test(name) || (windows && /^[A-Za-z]:/.test(name));
    if (ambiguousPath)
      add('risk','路径解释可能不同','包含绝对路径、空段、点路径或反斜杠。请让发送方改成包内相对路径。',undefined,false,'repack');
    if (name.includes('\0'))
      add('risk','名称含有空字符','文件名中含有 U+0000，解压工具可能拒绝创建条目或截短名称。',undefined,false,'repack');
    if (!windows && /[\x01-\x1f\x7f]/.test(name))
      add('risk','请确认解压工具保留控制字符','文件名含 ASCII 控制字符。Ubuntu 的 Info-ZIP unzip 6.00 默认会去掉这些字符，可能改名或覆盖其他条目。请让发送方改为可见且唯一的名称。',undefined,true);
    if (linuxNames && !entry.directory) {
      const rewritten = relative.replace(/[\x01-\x1f\x7f]/g, '');
      const previous = linuxNames.get(rewritten);
      if (previous === undefined) linuxNames.set(rewritten,name);
      else if (previous !== name)
        add('risk','去掉控制字符后可能重名','在 Ubuntu 上用默认 unzip 解压时，这两项可能都写到 ' +
          JSON.stringify(rewritten) + '。请让发送方分别改名后再解压。',previous,true);
    }
    if (target === 'Linux' && entry.dosUtf8Name)
      add('warn','请核对 unzip 的 UTF-8 文件名','ZIP 标记为 DOS 创建端并使用 UTF-8 名称。Ubuntu 的 unzip 6.00 可能仍写出乱码。请先用支持 -O 的版本核对清单。',undefined,false,'utf8');
    if (windows) {
      const invalid = parts.find(s => windowsDevice.test(s) || windowsInvalid.test(s) || /^ |[. ]$/.test(s));
      if (invalid) {
        let reason;
        if (windowsDevice.test(invalid)) reason = '使用了 Windows 保留设备名，即使加上扩展名也可能无法创建';
        else if (windowsInvalid.test(invalid)) reason = '含有 Windows 普通文件名不接受的字符';
        else if (invalid.startsWith(' ')) reason = '以普通空格开头，常见 Windows 创建路径时可能去掉前导空格';
        else reason = '以句点或空格结尾，解压工具可能删去或替换末尾字符';
        add('risk','Windows 文件名受限', JSON.stringify(invalid) + ' ' + reason + '。解压工具可能改名或跳过该项；若此处是目录，内部文件也会受影响。',undefined,false,'rename');
      }
      if (parts.some(s => s.length > 255))
        add('risk','单个名称过长','有路径段超过常见 Windows 卷的 255 个 UTF-16 单元上限。请缩短这个文件名或目录名。');
      if (!ambiguousPath && relative.length + prefixLength >= 260) {
        const where = destination ? '按填写的解压目录计算' : '即使解压到盘符根目录';
        add('risk','传统 Windows 路径可能过长', where + '，完整路径长 ' + (relative.length + prefixLength) +
          ' 个 UTF-16 单元。仍使用传统 260 单元限制（含结束符）的工具可能跳过条目。可缩短目标路径或使用支持长路径的工具。',undefined,true);
      }
      if (entry.hidden)
        add('info','条目标记为隐藏','如果解压工具保留隐藏属性，资源管理器可能不显示这个文件或目录。可打开“隐藏的项目”并按原路径查找。');
    }
    if (target === 'Linux' && parts.some(s => s.length > 85 && utf8.encode(s).length > 255))
      add('risk','单个名称过长','按 UTF-8 编码，有路径段超过 ext4 的 255 字节上限。请缩短文件名或目录名。');
    if (mac && parts.some(s => s.length > 85 && utf8.encode(s).length > 255))
      add('warn','请确认目标卷的名称长度限制','路径中有较长的名称。请确认目标卷和解压工具支持该长度，或让发送方缩短名称。');
    const compression = entry.aesMethod ?? entry.method;
    if (compression !== undefined && compression !== 0 && compression !== 8) {
      add('warn','请确认工具支持压缩方式','目录记录的方式为 ' + compressionLabel(compression) +
        '。请用支持该方法的工具测试压缩包，或请发送方以 Deflate 重新打包。');
    }
    if (entry.disagreeingUnicodePaths) {
      add('warn','Unicode 路径声明不一致','目录包含不同的 Unicode Path 声明。请向发送方确认原路径，或请发送方重新打包。');
    } else if (windows && hasUnflaggedUtf8Name(entry)) {
      add('risk','解码不同可能导致乱码或跳过','目录中的名称字节可按 UTF-8 解读，但未设置 UTF-8 标记。使用其他代码页的解压工具可能写出乱码名称，或跳过无法解读的路径。请先按 UTF-8 预览并向发送方核对原名。',undefined,true);
    } else if (entry.uncertain)
      add('warn','文件名编码待确认','目录未设置 UTF-8 标记。此处按 ' + (entry.nameEncoding || '候选编码') +
        ' 暂读。可在「查找包内条目」查看候选。请依据发送方确认的完整原路径选择解压设置。',undefined,false,hasUnflaggedUtf8Name(entry)?'utf8':undefined);
    if (entry.nameEncoding === 'Unicode Path') {
      const needsPreview = windows && (entry.headerName !== undefined || entry.nameBytes?.some(byte => byte >= 128));
      add(needsPreview ? 'warn' : 'info','名称来自 ZIP 的 Unicode Path 扩展','扩展里的文件名 CRC 与目录原名称字节相符。忽略该扩展的解压工具可能写出不同路径或乱码。' +
        (entry.headerName === undefined ? '' : ' 不采用此扩展时的一种读法为 ' + JSON.stringify(entry.headerName) + '。') +
        (needsPreview ? ' 请选支持 Unicode Path 扩展的解压工具，先预览并逐项对照发送方的原路径清单。' : ''));
    }
    if (entry.alternateName)
      add('info','同一名称有两种可读写法','UTF-8 候选为 ' + JSON.stringify(name) +
        '，GB18030 候选为 ' + JSON.stringify(entry.alternateName) + '。请对照发送方的原路径清单确认。');
    if (entry.encrypted)
      add('warn','文件内容标记为加密',windows
        ? '目录中可见这个名称。Windows 11 24H2 自带解压功能不支持加密压缩文件。请确认密码或密钥，并使用支持相应加密方式的工具。'
        : '目录中可见这个名称。解压时可能需要密码或密钥，请向发送方确认。');
    if ((mode & 0xf000) === 0xa000)
      add('warn','Unix 符号链接','目录把这个条目标为符号链接。解压工具可能跳过链接，或无法还原它；请向发送方确认是否需要链接指向的原文件。');
    else if (windows && !entry.directory && (mode & 0o111))
      add('info','Unix 可执行权限','Windows 不按 Unix 执行位启动文件，往返传输后该权限可能改变。');
    if (parts.includes('__MACOSX') || parts.some(p => p.startsWith('._')) || parts.at(-1) === '.DS_Store')
      add('info','macOS 附带条目','可能包含 Finder 设置、资源叉或扩展属性，请按用途判断是否保留。');
    if (['thumbs.db','desktop.ini'].includes(parts.at(-1).toLowerCase()))
      add('info','Windows 附带条目','通常用于缩略图缓存或文件夹显示设置。');
    const conflict = (kind, other) => {
      const note = uncertainNames.has(name) || uncertainNames.has(other)
        ? ' 其中至少一个名称是编码候选，请先核对原名。' : '';
      if (kind === 'merge') add('risk','目录可能合并','这两条路径的父目录在目标卷上可能合并。不同名的子文件可能都保留；若子文件也重名，则可能跳过或覆盖。' + note,other);
      else {
        const detail = kind === 'type' ? '同一目标路径同时用作文件和目录，一个可能无法创建。' : '两个文件可能写入同一目标路径，其中一项可能被覆盖或跳过。';
        add('risk','路径发生冲突',detail + note,other,false,target === 'Linux' && !note ? 'repack' : undefined);
      }
    };
    checkPath(tree,parts,entry,normalKey,conflict);
    if (tarTree && !ambiguousPath && !name.includes('\0') &&
        (tarUnicode(entry) || /^[\x20-\x7e]+$/.test(name))) {
      if (name !== name.normalize('NFC'))
        add('warn','Windows tar 可能改变 Unicode 写法','本机 Windows tar.exe（bsdtar 3.8.4）提取带 UTF-8 标记或 Unicode Path 扩展的路径时，可能将分解字符写成组合形式。若需保留逐字符一致的原名，可用 7-Zip 提取到空目录，再对照发送方清单。',undefined,true);
      checkPath(tarTree,parts,entry,tarKey,(kind,other,depth) => {
        const otherParts = other.split('/').slice(0,depth + 1);
        if (parts.slice(0,depth + 1).every((part,index) => normalKey(part) === normalKey(otherParts[index]))) return false;
        const detail = kind === 'merge' ? '两处目录可能合并。子文件名不同也会改变原目录结构。' :
          kind === 'type' ? '一个文件和一个目录可能争用同一路径，目录中的文件也可能漏掉。' :
          '两个文件可能写到同一路径，后提取的内容可能覆盖先提取的内容。';
        add('risk','Windows tar 转换 Unicode 写法后可能冲突','使用 Windows tar.exe（bsdtar 3.8.4）时，' + detail +
          ' 若要保留两条原路径，请换用能区分它们的工具，再按路径和 SHA-256 核对。',other,true);
        if (kind === 'merge')
          add('risk','Windows 压缩文件夹可能合并这两个目录','本机 Windows Shell 压缩文件夹接口提取时，这两种 Unicode 写法的父目录可能合并。若子文件同名，可能只留下其中一份。用 7-Zip 先预览两条完整路径，再提取到新空目录核对。',other,true);
      });
    }
    if (rewriteTree && !ambiguousPath && !name.includes('\0')) {
      checkPath(rewriteTree,parts,entry,rewriteKey,(kind,other,depth) => {
        const original = parts.slice(0,depth+1).join('/');
        if (windowsCaseKey(original) === windowsCaseKey(other.split('/').slice(0,depth+1).join('/'))) return false;
        const predicted = JSON.stringify(parts.slice(0,depth+1).map(sevenZipPart).join('/'));
        const messages = {
          merge:['解压工具改名后目录可能合并','两个原目录可能合并到 ' + predicted + '。子文件名不同也会改变目录结构。'],
          type:['解压工具改名后文件与目录冲突','文件和目录可能都需要使用 ' + predicted + '，目录下的子文件可能一起被跳过。'],
          file:['解压工具改名后可能重名','两个文件可能都写到 ' + predicted + '，导致覆盖、跳过或自动改名。']
        };
        const [title,detail] = messages[kind];
        add('risk',title,'按 Windows 版 7-Zip 的常见替换规则，' + detail,other);
      });
    }
  }
  return findings.concat(nameReadingConflicts(entries,normalKey));
}
function linuxUtf8Recovery(findings) {
  if (!findings.some(r => r.remedy === 'utf8') ||
      findings.some(r => r.level !== 'info' && r.remedy !== 'utf8')) return [];
  return [
    '在 Ubuntu 上，用支持 -O 的 unzip 运行 unzip -O UTF-8 -l "原包.zip"。请用实际 ZIP 路径替换示例，逐项确认中文名和大小写。若任何一项不符，请发送方确认编码并重新打包。',
    '原名全部正确后，在区分大小写的 ext4 卷上新建空目录，用 unzip -O UTF-8 -n "原包.zip" -d "新空目录" 提取。WSL 中可以从 /mnt/c 读取 ZIP，但输出目录请选择 Linux 主目录中的 ext4 路径。',
    '核对每条相对路径、大小和提取日志。若发送方有逐文件 SHA-256 清单，可据此核对内容。文件总数和退出码都可能正常，即使名称已经变了。'
  ];
}
function hasBig5Candidate(entry) {
  return entry.legacyNames?.some(candidate => candidate.encoding === big5CandidateLabel);
}
function needsEncodingComparison(entries,target) {
  if (target === 'Windows' && entries.some(e => e.uncertain && (e.nameEncoding !== 'UTF-8' || hasBig5Candidate(e)))) return true;
  const legacy = entries.some(e => e.uncertain && e.nameEncoding === 'GB18030');
  return (legacy && entries.some(e => e.flaggedUtf8Name || hasUnflaggedUtf8Name(e))) ||
    entries.some(e => e.alternateName);
}
function mixedNameSteps(entries,target,pathRisks) {
  const tagged = entries.filter(e => e.flaggedUtf8Name).length;
  const utf8 = entries.filter(hasUnflaggedUtf8Name).length;
  const legacy = entries.filter(e => e.uncertain && e.nameEncoding === 'GB18030').length;
  const steps = target === 'Windows' ? [
    '名称的暂读结果无法确定实际代码页。请先向发送方索取完整相对路径，最好同时索取逐项 SHA-256。'
  ] : [
    '非 ASCII 路径中，' + tagged + ' 项带 UTF-8 标记；未标记项中 ' + utf8 + ' 项可按 UTF-8 暂读，另有 ' +
      legacy + ' 项按 GB18030 暂读。GBK 是可能来源。请先取得发送方的完整相对路径清单，最好附逐项大小和 SHA-256。'
  ];
  if (target === 'Windows') {
    steps.push('日文 CP932 和中文 GBK 可分别用 7z l -mcp=932 "原包.zip" 与 7z l -mcp=936 "原包.zip" 预览。');
    if (entries.some(hasBig5Candidate))
      steps.push('繁体中文 Big5 或 Windows CP950 可用 7z l -mcp=950 "原包.zip" 预览。浏览器的 Big5 读法是候选，请用发送方清单和工具预览逐项确认。');
    if (utf8 || tagged) steps.push('遇到 UTF-8 路径，可加试 7z l -mcp=65001 "原包.zip"，逐项核对名称。');
    if (entries.some(e => e.uncertain && e.nameEncoding === 'CP437'))
      steps.push('若发送方确认原包使用 CP437，可用 7z l -mcp=437 "原包.zip" 预览。');
  }
  if (target === 'Linux') steps.push('在支持 -O 的 Ubuntu unzip 中分别用 unzip -O UTF-8 -l "原包.zip" 和 unzip -O CP936 -l "原包.zip" 预览。工具对 UTF-8 标记的处理可能不同，要核对全部路径。');
  if (pathRisks.length) {
    steps.push('上方的路径检查也发现风险。请先按清单确认原名并解决目标路径冲突；修改编码本身不能为同名文件保留两份。');
  } else {
    steps.push('若一种设置能对上每条原名，且目标卷可分别创建这些路径，可用相同设置提取到新空目录。若各种设置都只对上一部分，只有当每项在对应预览中都能唯一选中、所有最终路径也互不冲突时，才可按确认的编码分组提取。每组使用单独的空目录，保留包内路径，再按页尾的 SHA-256 清单核验步骤比对。');
    if (target === 'Windows') {
      steps.push('分组时仅提取已确认的条目。例如 7z x -spd -aos -mcp=932 -o"日文空目录" -- "原包.zip" "已核对的完整包内路径"。GBK 组改用 -mcp=936 和另一个空目录。');
      if (entries.some(hasBig5Candidate)) steps.push('繁体中文 CP950 组改用 -mcp=950 和独立空目录。');
      if (utf8 || tagged) steps.push('若需要另建 UTF-8 组，使用 -mcp=65001 和独立空目录。');
    }
  }
  steps.push('没有清单或其他可靠原路径可核对时，请只做预览，并请发送方确认原名。若无法确认原名或无法唯一选中条目，请发送方从原文件用带 UTF-8 标记、互不冲突的名称重新打包。');
  return steps;
}
function windowsAdvice(entries, results) {
  const steps = [];
  const pathRisks = results.filter(r => r.level === 'risk' && !r.checkTool);
  const conditions = results.filter(r => r.level === 'warn' || r.checkTool);
  let title;
  if (pathRisks.length) {
    // The case-sensitive tree distinguishes literal ZIP conflicts from Windows-only aliases.
    const linux = inspect(entries,'Linux');
    const intrinsic = linux.find(r => r.remedy === 'repack');
    if (intrinsic) {
      title = '先修正原包并重新打包';
      steps.push(intrinsic.detail + ' 涉及路径：' +
        [intrinsic.other,intrinsic.name].filter(n => n !== undefined).map(n => JSON.stringify(n)).join('、') + '。');
      steps.push('要一次完整保留各项，请发送方为每项使用唯一、有效的相对路径，区分文件和目录后再打包。换系统、换解压软件或选择覆盖，都无法同时保留互相冲突的原路径。');
    } else {
      const linuxRisk = linux.some(r => r.level === 'risk' && !r.checkTool);
      title = linuxRisk ? '先改名或缩短路径，再打包给 Windows 用户' : '要保留原路径，可换到区分大小写的 Linux 卷';
      for (const risk of new Map(pathRisks.map(r => [r.title,r])).values()) steps.push(risk.detail);
      if (pathRisks.every(r => r.remedy === 'rename'))
        steps.push('若只需取回内容且可接受改名，可以用 7-Zip 提取到空目录，再按 ZIP 清单逐项核对。若必须保留原名，请按下面的目标卷建议处理。');
      if (!linuxRisk) {
        const recovery = linuxUtf8Recovery(linux);
        const pending = [...new Set(linux.filter(r => r.level === 'warn' || r.checkTool).map(r => r.title))];
        steps.push('本包通过了 Linux 的路径结构检查。请提取到区分大小写的 ext4 空目录；在 WSL 中可选 Linux 主目录。' +
          (!recovery.length && pending.length ? '切换到 Linux 报告后，还需确认：' + pending.join('、') + '。' : ''));
        steps.push(...recovery);
      } else steps.push('Linux 的路径规则也检出了风险，请切换到 Linux 查看对应条目。');
      steps.push('要让收件人直接在普通 Windows 目录得到完整、可预期的路径，请发送方把受限或冲突的名称改为 Windows 可用且互不重名的名称，再打包。');
    }
  } else {
    title = conditions.length ? '先确认解压工具和设置，再在 Windows 试解' : '可在 Windows 的新空目录试解';
  }

  const utf8 = entries.some(hasUnflaggedUtf8Name);
  for (const condition of new Map(conditions.map(r => [r.title,r])).values())
    steps.push(condition.detail);
  if (needsEncodingComparison(entries,'Windows')) {
    if (!pathRisks.length) title = '先核对每项原名，再决定整包或分组提取';
    steps.push(...mixedNameSteps(entries,'Windows',pathRisks));
  } else if (utf8 && pathRisks.length) {
    steps.push('Windows 上用 7z l -mcp=65001 "原包.zip" 可以核对名称；即使清单完全正确，提取时重名仍可能覆盖或跳过。');
  } else if (utf8) {
    steps.push('先用 7z l -mcp=65001 "原包.zip" 预览并核对原名。预览正确并确认上述工具条件后，用 7z x -mcp=65001 -aos "原包.zip" -o"新的空目录" 提取。若仍乱码，请发送方确认编码并用 UTF-8 标记重新打包。');
  }
  steps.push('目录声明了 ' + entries.filter(e => !e.directory).length + ' 个非目录条目。处理上述条件后，用空目录提取，查看跳过或覆盖提示，并逐项核对相对路径和大小；文件总数相同也可能已经改名。');
  return {title,steps};
}
function extractionAdvice(entries, target, results, destination) {
  if (!entries.length) return {title:'空 ZIP，没有可提取的条目', steps:[]};
  if (entries.every(entry => entry.directory) && results.every(finding => finding.level === 'info'))
    return {title:'ZIP 只有目录条目', steps:[
      '中央目录记录了 ' + entries.length + ' 个目录。可在「查找包内条目」核对路径，提取后在文件管理器确认目录是否保留。'
    ]};
  if (target === 'Windows') return windowsAdvice(entries,results);
  const conditions = results.filter(r => r.level === 'warn' || r.checkTool);
  const risks = results.filter(r => r.level === 'risk' && !r.checkTool);
  const steps = [];
  let title;
  if (risks.length) {
    title = target + ' 上可能无法按原路径完整解压';
    steps.push(risks[0].detail);
    const volumes = {Linux:'Linux（区分大小写的 ext4 卷）', macOS:'macOS（默认 APFS 卷）', Windows:'Windows（默认 NTFS 卷）'};
    const alternatives = [];
    for (const system of Object.keys(volumes)) {
      if (system === target) continue;
      const issues = inspect(entries, system, {destination});
      if (issues.some(r => r.level === 'risk' && !r.checkTool)) continue;
      const pending = [...new Set(issues.filter(r => r.level === 'warn' || r.checkTool).map(r => r.title))];
      alternatives.push(volumes[system] + (pending.length ? '，需先确认：' + pending.join('、') : ''));
    }
    steps.push(alternatives.length
      ? '若要保留原路径，可在以下目标的新空目录试解：' + alternatives.join('、') + '。'
      : '其余目标也检测到路径风险。请让发送方按下方条目修正原包，再重新检查。');
  } else {
    title = conditions.length ? '先确认下列条件，再在 ' + target + ' 试解' : '可在 ' + target + ' 的新空目录试解';
  }
  for (const condition of new Map(conditions.map(r => [r.title,r])).values()) steps.push(condition.detail);
  if (target === 'Linux') steps.push(...linuxUtf8Recovery(results));
  if (needsEncodingComparison(entries,target)) steps.push(...mixedNameSteps(entries,target,risks));
  steps.push('兼容性报告依据 ZIP 目录。解压前可测试 ZIP 数据，解压后可对照实际文件的路径和大小。');
  return {title,steps};
}
function isOrdinaryFile(entry) {
  const kind = entry.mode & 0xf000;
  return !entry.directory && (kind === 0 || kind === 0x8000);
}

function storageSummary(entries) {
  let bytes = 0n;
  let hasUnknownSize = false;
  const fat32Findings = [];
  for (const entry of entries) {
    if (!isOrdinaryFile(entry)) continue;
    if (entry.size === undefined) {
      hasUnknownSize = true;
      continue;
    }
    const size = BigInt(entry.size);
    bytes += size;
    if (size > BigInt(maxUint32)) {
      fat32Findings.push({
        name:entry.name,
        level:'risk',
        title:'FAT32 无法完整写入这个文件',
        detail:'声明大小为 ' + size.toLocaleString('zh-CN') +
          ' 字节，超过 FAT32 单文件上限 4,294,967,295 字节。若目标是 FAT32，请换到支持大文件的卷，例如 exFAT、NTFS 或 ext4。',
      });
    }
  }
  return {bytes:hasUnknownSize ? null : bytes,fat32Findings};
}

function compareExtracted(entries, filesByPath) {
  const expectedByPath = new Map();
  for (const entry of entries) {
    if (entry.directory) continue;
    if (!expectedByPath.has(entry.name)) expectedByPath.set(entry.name, []);
    expectedByPath.get(entry.name).push(entry);
  }

  const result = {matched:0, matches:[], skipped:0, missing:[], mismatches:[], extra:[], ambiguous:[]};
  for (const [name, group] of expectedByPath) {
    const ordinary = group.filter(isOrdinaryFile);
    result.skipped += group.length - ordinary.length;
    if (!ordinary.length) continue;
    if (!filesByPath.has(name)) {
      result.missing.push(...ordinary);
      continue;
    }

    const actualSize = filesByPath.get(name);
    if (group.length > 1) {
      result.ambiguous.push({name, count:group.length, actualSize, entries:ordinary});
      continue;
    }
    const [entry] = ordinary;
    if (BigInt(entry.size) === BigInt(actualSize)) {
      result.matches.push(entry);
      result.matched++;
    }
    else result.mismatches.push({entry, actualSize});
  }
  for (const [name, size] of filesByPath) {
    if (!expectedByPath.has(name)) result.extra.push({name, size});
  }
  if (result.extra.length && result.extra.length === filesByPath.size && result.missing.length) {
    const slash = result.extra[0].name.indexOf('/');
    if (slash > 0) {
      const prefix = result.extra[0].name.slice(0,slash + 1);
      const wrapped = result.extra.every(file => file.name.startsWith(prefix) &&
        expectedByPath.get(file.name.slice(prefix.length))?.some(entry =>
          isOrdinaryFile(entry) && BigInt(entry.size) === BigInt(file.size)));
      if (wrapped) result.folderHint = prefix.slice(0,-1);
    }
  }
  return result;
}

function appendByKey(groups, key, item) {
  if (!groups.has(key)) groups.set(key,[]);
  groups.get(key).push(item);
}

async function checkExtractedContents(comparison, filesByPath, {signal,onProgress = () => {}} = {}) {
  const result = {passed:0, mismatches:[], unverified:[], renames:[], encodingMatches:[], ambiguous:[], blockedSizes:0, conflictingGroups:0, extraRead:0};
  const missingSizes = new Set();
  const blocked = new Set();
  const missingByCrc = new Map();
  const otherSignatures = new Set();
  function rememberExpected(entry) {
    const size = BigInt(entry.size);
    if (Number.isInteger(entry.crc32)) otherSignatures.add(size + ':' + entry.crc32);
    else blocked.add(size);
  }
  if (!comparison.folderHint) {
    for (const entry of comparison.missing) {
      const size = BigInt(entry.size);
      if (size === 0n) continue;
      missingSizes.add(size);
      if (!Number.isInteger(entry.crc32)) blocked.add(size);
      else appendByKey(missingByCrc,size + ':' + entry.crc32,entry);
    }
  }
  // A file at another expected path can also account for a missing or extra copy.
  for (const {entry,actualSize} of comparison.mismatches) {
    rememberExpected(entry);
    blocked.add(BigInt(actualSize));
  }
  for (const group of comparison.ambiguous) {
    group.entries.forEach(rememberExpected);
    blocked.add(BigInt(group.actualSize));
  }
  const candidateExtras = comparison.extra.filter(item => missingSizes.has(BigInt(item.size)));
  const readableExtras = candidateExtras.filter(item => !blocked.has(BigInt(item.size)));
  let completed = 0;
  const total = comparison.matches.length + readableExtras.length;
  async function read(name, size) {
    signal?.throwIfAborted();
    onProgress(completed,total,name);
    try {
      const file = filesByPath.get(name);
      return await measureCrc(file.stream(),BigInt(size),signal,bytes => onProgress(completed,total,name,bytes));
    } catch {
      signal?.throwIfAborted();
      result.unverified.push({name,reason:'无法读取完整文件。请重选目录后再核对。'});
      return undefined;
    } finally {
      completed++;
    }
  }
  for (const entry of comparison.matches) {
    signal?.throwIfAborted();
    if (!Number.isInteger(entry.crc32)) {
      blocked.add(BigInt(entry.size));
      result.unverified.push({name:entry.name,reason:'ZIP 未记录可用于对照的 CRC-32。'});
      completed++;
      continue;
    }
    const actualCrc = await read(entry.name,entry.size);
    if (actualCrc === undefined) {
      blocked.add(BigInt(entry.size));
      continue;
    }
    if (actualCrc === entry.crc32) result.passed++;
    else {
      result.mismatches.push({entry,actualCrc});
      rememberExpected(entry);
      otherSignatures.add(BigInt(entry.size) + ':' + actualCrc);
    }
  }
  const extrasByCrc = new Map();
  for (const file of readableExtras) {
    const size = BigInt(file.size);
    const crc = await read(file.name,size);
    if (crc === undefined) {
      blocked.add(size);
      continue;
    }
    result.extraRead++;
    appendByKey(extrasByCrc,size + ':' + crc,file.name);
  }
  for (const [key, actual] of extrasByCrc) {
    const expected = missingByCrc.get(key);
    if (!expected || blocked.has(BigInt(expected[0].size))) continue;
    if (otherSignatures.has(key)) {
      result.conflictingGroups++;
      continue;
    }
    if (expected.length === 1 && actual.length === 1) {
      const [entry] = expected;
      const [name] = actual;
      const alternate = name === entry.alternateName || name === entry.headerName ||
        entry.legacyNames?.some(candidate => candidate.name === name);
      const matches = alternate ? result.encodingMatches : result.renames;
      matches.push({entry,name});
    } else result.ambiguous.push({expected,actual});
  }
  result.blockedSizes = new Set(candidateExtras.map(item => BigInt(item.size)).filter(size => blocked.has(size))).size;
  return result;
}

function compareSourceList(entries, text, {hashList = false} = {}) {
  const expected = new Map();
  for (const [i, line] of text.split(/\r\n|[\r\n]/).entries()) {
    if (!line) continue;
    let name = line;
    if (hashList) {
      const regular = /^[0-9a-fA-F]{64} [ *](.+)$/su.exec(line);
      const tagged = regular ? null : /^SHA256 \((.+)\) = [0-9a-fA-F]{64}$/su.exec(line);
      if (!regular && !tagged)
        throw Error('SHA-256 清单第 ' + (i + 1) + ' 行格式不符。请使用「哈希、两个空格、相对路径」、二进制 * 标记或 SHA256 (路径) = 哈希。带转义的路径可用随包 Python 核验器核对。');
      name = (regular ?? tagged)[1];
    }
    const path = name.startsWith('./') ? name.slice(2) : name;
    if (/[\\\x00-\x1f]/.test(path) || /^[A-Za-z]:\//.test(path) ||
        path.split('/').some(part => !part || part === '.' || part === '..'))
      throw Error('第 ' + (i + 1) + ' 行需要使用普通文件的相对路径，目录用 / 分隔。');
    if (expected.has(path))
      throw Error('第 ' + (i + 1) + ' 行和第 ' + expected.get(path) + ' 行的路径相同。' +
        (hashList ? '请向发送方核对这两行的路径和哈希。' : '请确认后只保留一行。'));
    expected.set(path,i + 1);
    if (expected.size > 25000) throw Error('原路径清单最多可列 25,000 个文件。');
  }
  if (!expected.size) throw Error('清单里没有文件路径。每行请写一个包内相对路径。');
  const archivePaths = new Map();
  const confirmedPaths = new Set();
  const possiblePaths = new Set();
  const candidates = [];
  const extraPaths = new Set();
  for (const entry of entries) {
    if (!isOrdinaryFile(entry)) continue;
    archivePaths.set(entry.name,(archivePaths.get(entry.name) || 0) + 1);
    if (!entry.uncertain) {
      confirmedPaths.add(entry.name);
      if (entry.headerName && expected.has(entry.headerName)) {
        possiblePaths.add(entry.headerName);
        const paths = expected.has(entry.name) ? [entry.name,entry.headerName] : [entry.headerName];
        candidates.push({entry,paths});
      } else if (!expected.has(entry.name)) extraPaths.add(entry.name);
      continue;
    }
    const readings = new Set([entry.name,entry.alternateName,...(entry.legacyNames ?? []).map(item => item.name)]);
    const paths = [...readings].filter(name => expected.has(name));
    if (paths.length) {
      for (const name of paths) possiblePaths.add(name);
      candidates.push({entry,paths});
    } else extraPaths.add(entry.name);
  }
  const missing = [...expected.keys()].filter(path => !confirmedPaths.has(path) && !possiblePaths.has(path));
  const duplicates = [];
  for (const [name,count] of archivePaths) {
    if (count > 1) duplicates.push({name,count});
  }
  const confirmed = [...expected.keys()].filter(path => confirmedPaths.has(path)).length;
  return {listed:expected.size, confirmed, candidates, missing, extra:[...extraPaths], duplicates};
}

if (typeof module !== 'undefined') module.exports = {readDirectory, inspect, extractionAdvice, storageSummary,
  compareExtracted, checkExtractedContents, testArchive, compareSourceList};
