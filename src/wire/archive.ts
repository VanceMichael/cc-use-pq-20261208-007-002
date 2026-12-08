import { createHash } from 'node:crypto';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { assertManifest, Entry, Footprint, ISSUERS, KINDS, Kind, LIMITS, Manifest, WireError } from '../model';
import { crc32, Cursor, Writer } from './cursor';
import { decodePayload, encodePayload } from './payload';
import { normalizeSendList, parseSendList, SendList, SendListFrame } from './sendlist';

export const MAGIC = Buffer.from('ICED');
const VERSION = 1;
const FRAME_HEADER_BYTES = 18;
const COMPRESSED = 1;

export interface Issue {
  offset: number;
  frame: number;
  key?: number;
  code: string;
  message: string;
  terminal: boolean;
}

export interface LocatedEntry {
  item: Entry;
  frame: number;
  offset: number;
  wireBytes: number;
}

export interface Scan {
  manifest: Manifest;
  digest: string;
  entries: LocatedEntry[];
  issues: Issue[];
  footprint: Footprint;
}

export function archiveDigest(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function writeManifest(writer: Writer, manifest: Manifest, count: number): void {
  assertManifest(manifest);
  writer.add(MAGIC);
  writer.u8(VERSION);
  writer.u8(ISSUERS.indexOf(manifest.issuer));
  writer.u32(manifest.cycle);
  writer.text(manifest.district);
  writer.u16(count);
}

export function readManifest(input: Cursor): [Manifest, number] {
  if (!input.take(MAGIC.length).equals(MAGIC)) {
    throw new WireError('magic', '包头标记无效');
  }
  if (input.u8() !== VERSION) {
    throw new WireError('version', '归档版本不受支持');
  }
  const issuer = ISSUERS[input.u8()];
  const cycle = input.u32();
  const labelBytes = input.u16();
  if (!issuer || labelBytes > 24) {
    throw new WireError('manifest', '来源类型或区段长度无效');
  }
  const manifest = { district: input.utf8(labelBytes), issuer, cycle };
  assertManifest(manifest);
  const count = input.u16();
  if (count > LIMITS.frames) {
    throw new WireError('frame-count', '归档记录数超出上限');
  }
  return [manifest, count];
}

export function encodeArchive(manifest: Manifest, entries: Entry[], compress = true): Buffer {
  if (entries.length > LIMITS.frames) {
    throw new WireError('frame-count', '归档记录数超出上限');
  }
  const writer = new Writer();
  writeManifest(writer, manifest, entries.length);
  let totalSize = writer.finish().length;
  let expanded = 0;
  for (const entry of entries) {
    const raw = encodePayload(entry);
    expanded += raw.length;
    if (raw.length > LIMITS.expandedFrameBytes || expanded > LIMITS.expansionPerArchive) {
      throw new WireError('expanded-size', '展开体积超出上限');
    }
    const candidate = compress ? deflateRawSync(raw, { level: 6 }) : raw;
    const compressed = candidate.length < raw.length;
    const payload = compressed ? candidate : raw;
    totalSize += FRAME_HEADER_BYTES + payload.length;
    if (payload.length > LIMITS.storedFrameBytes || totalSize > LIMITS.archiveBytes) {
      throw new WireError('stored-size', '存储体积超出上限');
    }
    writer.u8(KINDS.indexOf(entry.value.kind));
    writer.u8(compressed ? COMPRESSED : 0);
    writer.u32(entry.key);
    writer.u32(payload.length);
    writer.u32(raw.length);
    writer.u32(crc32(payload));
    writer.add(payload);
  }
  return writer.finish();
}

function rawPayload(payload: Buffer, flags: number, expected: number): Buffer {
  if (expected < 2 || expected > LIMITS.expandedFrameBytes) {
    throw new WireError('expanded-size', '记录声明的展开体积超出上限');
  }
  if (flags !== 0 && flags !== COMPRESSED) {
    throw new WireError('compression', '记录压缩标记无效');
  }
  if (flags === 0) {
    if (payload.length !== expected) {
      throw new WireError('expanded-length', '原始体积与声明不一致');
    }
    return payload;
  }
  try {
    const decoded = inflateRawSync(payload, { maxOutputLength: expected, info: true }) as unknown as {
      buffer: Buffer;
      engine: { bytesWritten: number };
    };
    if (decoded.buffer.length !== expected || decoded.engine.bytesWritten !== payload.length) {
      throw new WireError('expanded-length', '压缩记录体积与声明不一致');
    }
    return decoded.buffer;
  } catch (error) {
    if (error instanceof WireError) throw error;
    throw new WireError('inflate', '压缩记录无法在声明体积内解码');
  }
}

export function scanArchive(bytes: Buffer, listInput?: SendList | Buffer | Uint8Array): Scan {
  if (listInput !== undefined) {
    // 带原发送清单时直接进入清单驱动打捞；SalvageScan 是 Scan 的超集。
    return salvageArchive(bytes, listInput);
  }
  if (bytes.length > LIMITS.archiveBytes) {
    throw new WireError('archive-size', '归档体积超出上限');
  }
  const input = new Cursor(bytes);
  const [manifest, count] = readManifest(input);
  const result: Scan = {
    manifest,
    digest: archiveDigest(bytes),
    entries: [],
    issues: [],
    footprint: { bytes: bytes.length, expandedBytes: 0, acceptedBytes: 0, frames: 0 },
  };
  for (let index = 0; index < count; index += 1) {
    const offset = input.consumed;
    if (input.remaining < FRAME_HEADER_BYTES) {
      result.issues.push({ frame: index, offset, code: 'frame-header', message: '记录头未完整到达', terminal: true });
      break;
    }
    const kind = KINDS[input.u8()];
    const flags = input.u8();
    const key = input.u32();
    const stored = input.u32();
    const expanded = input.u32();
    const checksum = input.u32();
    if (stored > input.remaining) {
      result.issues.push({ frame: index, offset, key, code: 'frame-truncated', message: '记录体未完整到达', terminal: true });
      break;
    }
    const payload = input.take(stored);
    result.footprint.frames += 1;
    try {
      if (!kind || stored > LIMITS.storedFrameBytes) {
        throw new WireError('frame-format', '记录类型或记录体积不受支持');
      }
      if (crc32(payload) !== checksum) {
        throw new WireError('checksum', '记录校验失败');
      }
      if (expanded > LIMITS.expandedFrameBytes || result.footprint.expandedBytes + expanded > LIMITS.expansionPerArchive) {
        throw new WireError('expansion-budget', '归档展开体积余量不足');
      }
      result.footprint.expandedBytes += expanded;
      const item = decodePayload(kind, key, rawPayload(payload, flags, expanded));
      const wireBytes = FRAME_HEADER_BYTES + stored;
      result.entries.push({ item, frame: index, offset, wireBytes });
      result.footprint.acceptedBytes += wireBytes;
    } catch (error) {
      if (!(error instanceof Error)) throw error;
      result.issues.push({
        frame: index, offset, key,
        code: error instanceof WireError ? error.code : 'value',
        message: error.message,
        terminal: false,
      });
    }
  }
  if (!result.issues.some(issue => issue.terminal) && input.remaining > 0) {
    result.issues.push({
      frame: count, offset: input.consumed, code: 'archive-tail', message: '归档尾部存在额外字节', terminal: true,
    });
  }
  return result;
}

// ── 原发送清单驱动的打捞 ──────────────────────────────────────────────
// 正常扫描依赖帧头里的长度字段逐帧行走；一旦该索引在搬运中损坏（例如存储
// 长度被改大），扫描会把损坏处当成包结束。发送清单给出每帧的独立绝对位置
// 与存储校验和，打捞只按清单定位、核对，绝不靠搜索记录内容里的相似字节
// 重新切帧，因此记录体中碰巧出现的帧样子节不会变成新的冰情。

export interface IgnoredRange {
  start: number;
  end: number;
  reason: 'archive-manifest' | 'unindexed-bytes';
}

export interface EmbeddedLookalike {
  offset: number;
  key?: number;
  kind?: Kind;
  code: 'embedded-frame' | 'embedded-magic';
  message: string;
}

export interface FrameDisposition {
  frame: number;
  offset: number;
  key?: number;
  kind?: Kind;
  status: 'recovered' | 'skipped';
  code: string;
  message: string;
  checksumOk: boolean;
  repaired: string[];
  wireBytes: number;
}

export interface SalvageScan extends Scan {
  list: SendList;
  dispositions: FrameDisposition[];
  skipped: Issue[];
  ignored: IgnoredRange[];
  lookalikes: EmbeddedLookalike[];
  repairedFrames: number[];
}

const FRAME_LIKE_LIMIT = 32;
const MAGIC_SCAN_LIMIT = 16;

/** 从一份结构完好的原始归档生成原发送清单（位置与校验资料均取自实际字节）。 */
export function sendListFromArchive(bytes: Buffer): SendList {
  if (bytes.length > LIMITS.archiveBytes) {
    throw new WireError('archive-size', '归档体积超出上限');
  }
  const input = new Cursor(bytes);
  const [manifest, count] = readManifest(input);
  const frames: SendListFrame[] = [];
  for (let index = 0; index < count; index += 1) {
    const offset = input.consumed;
    if (input.remaining < FRAME_HEADER_BYTES) {
      throw new WireError('frame-header', '记录头未完整到达，无法生成发送清单');
    }
    const kindByte = input.u8();
    const flags = input.u8();
    const key = input.u32();
    const stored = input.u32();
    const expanded = input.u32();
    const checksum = input.u32();
    if (stored > input.remaining) {
      throw new WireError('frame-truncated', '记录体未完整到达，无法生成发送清单');
    }
    input.take(stored);
    frames.push({
      frame: index,
      offset,
      kind: KINDS[kindByte],
      flags,
      key,
      stored,
      expanded,
      crc: checksum,
      wireBytes: FRAME_HEADER_BYTES + stored,
    });
  }
  return { version: 1, manifest, archiveLength: bytes.length, archiveDigest: archiveDigest(bytes), frames };
}

interface ResolvedFrame {
  listFrame: SendListFrame;
  offset: number;
  header: { kindByte: number; flags: number; key: number; stored: number; expanded: number; crc: number } | null;
  stored: number;
  payload: Buffer;
  wireEnd: number;
  kind: Kind | undefined;
  flags: number;
  key: number;
  expanded: number;
  expectedCrc: number | undefined;
  repaired: string[];
  fatalCode?: string;
  fatalMessage?: string;
}

function u32At(bytes: Buffer, offset: number): number {
  return bytes.readUInt32BE(offset);
}

function resolveListFrame(bytes: Buffer, listFrame: SendListFrame, successorOffset?: number): ResolvedFrame {
  const offset = listFrame.offset;
  const base: ResolvedFrame = {
    listFrame, offset, header: null, stored: 0,
    payload: Buffer.alloc(0), wireEnd: offset,
    kind: listFrame.kind, flags: listFrame.flags ?? 0, key: listFrame.key ?? 0,
    expanded: listFrame.expanded ?? 0, expectedCrc: listFrame.crc, repaired: [],
  };
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > bytes.length) {
    base.fatalCode = 'list-position';
    base.fatalMessage = '清单帧位置不在归档字节范围内';
    return base;
  }
  const headerAvailable = offset + FRAME_HEADER_BYTES <= bytes.length;
  let header: ResolvedFrame['header'] = null;
  if (headerAvailable) {
    header = {
      kindByte: bytes[offset],
      flags: bytes[offset + 1],
      key: u32At(bytes, offset + 2),
      stored: u32At(bytes, offset + 6),
      expanded: u32At(bytes, offset + 10),
      crc: u32At(bytes, offset + 14),
    };
    base.header = header;
  }
  // 长度可信级联：清单显式长度 → 清单整帧长度 → 清单结束偏移 → 相邻清单位置
  // 反推边界 → 帧头声明长度（最后手段，可能正是被破坏的索引）。
  const candidates: Array<{ value: number; source: string }> = [];
  if (listFrame.stored !== undefined) candidates.push({ value: listFrame.stored, source: 'list-stored' });
  if (listFrame.wireBytes !== undefined) candidates.push({ value: listFrame.wireBytes - FRAME_HEADER_BYTES, source: 'list-wire' });
  if (listFrame.end !== undefined) candidates.push({ value: listFrame.end - offset - FRAME_HEADER_BYTES, source: 'list-end' });
  if (successorOffset !== undefined && successorOffset > offset) {
    candidates.push({ value: successorOffset - offset - FRAME_HEADER_BYTES, source: 'list-boundary' });
  }
  if (header) candidates.push({ value: header.stored, source: 'header' });
  let stored: number | undefined;
  let chosenSource = 'none';
  for (const candidate of candidates) {
    if (Number.isSafeInteger(candidate.value) && candidate.value >= 0
        && offset + FRAME_HEADER_BYTES + candidate.value <= bytes.length) {
      stored = candidate.value;
      chosenSource = candidate.source;
      break;
    }
  }
  if (stored === undefined) {
    base.fatalCode = 'frame-truncated';
    base.fatalMessage = '清单帧声明的记录体未完整到达';
    return base;
  }
  base.stored = stored;
  base.payload = bytes.subarray(offset + FRAME_HEADER_BYTES, offset + FRAME_HEADER_BYTES + stored);
  base.wireEnd = offset + FRAME_HEADER_BYTES + stored;
  if (header) {
    base.flags = listFrame.flags ?? header.flags;
    base.key = listFrame.key ?? header.key;
    base.expanded = listFrame.expanded ?? header.expanded;
    base.expectedCrc = listFrame.crc ?? header.crc;
    if (listFrame.key !== undefined && listFrame.key !== header.key) base.repaired.push('编号');
    if (listFrame.kind !== undefined && KINDS[header.kindByte] !== listFrame.kind) base.repaired.push('类型');
    if (listFrame.flags !== undefined && listFrame.flags !== header.flags) base.repaired.push('压缩标记');
    if (listFrame.stored !== undefined && listFrame.stored !== header.stored) base.repaired.push('存储长度');
    if (listFrame.expanded !== undefined && listFrame.expanded !== header.expanded) base.repaired.push('展开长度');
    if (listFrame.crc !== undefined && listFrame.crc !== header.crc) base.repaired.push('校验和');
    // 精简清单不带长度字段时，用相邻清单位置反推出的真实边界若与帧头索引
    // 不一致，同样说明该帧索引被破坏，需要在回执中解释。
    if (chosenSource !== 'header' && header.stored !== stored
        && !base.repaired.includes('存储长度')) {
      base.repaired.push('存储长度');
    }
  }
  if (!base.kind && header) base.kind = KINDS[header.kindByte];
  return base;
}

function scanEmbeddedLookalikes(bytes: Buffer, ranges: IgnoredRange[]): EmbeddedLookalike[] {
  const found: EmbeddedLookalike[] = [];
  for (const range of ranges) {
    if (range.reason !== 'unindexed-bytes') continue;
    const { start, end } = range;
    // 独立的 ICED 标记只可能出现在归档头；未索引区域里再次出现即为片段模仿。
    let magicAt = start;
    while (found.filter(item => item.code === 'embedded-magic').length < MAGIC_SCAN_LIMIT) {
      const at = bytes.indexOf(MAGIC, magicAt);
      if (at < 0 || at >= end) break;
      found.push({ offset: at, code: 'embedded-magic', message: '未索引字节中出现 ICED 标记，不作为新归档或新观测' });
      magicAt = at + 1;
    }
    for (let at = start; at + FRAME_HEADER_BYTES <= end && found.length < FRAME_LIKE_LIMIT; at += 1) {
      const kindByte = bytes[at];
      const flags = bytes[at + 1];
      if (kindByte > KINDS.length - 1 || (flags !== 0 && flags !== COMPRESSED)) continue;
      const stored = u32At(bytes, at + 6);
      const expanded = u32At(bytes, at + 10);
      const headerCrc = u32At(bytes, at + 14);
      if (stored < 2 || stored > LIMITS.storedFrameBytes) continue;
      if (at + FRAME_HEADER_BYTES + stored > end) continue;
      if (expanded < 2 || expanded > LIMITS.expandedFrameBytes) continue;
      const payload = bytes.subarray(at + FRAME_HEADER_BYTES, at + FRAME_HEADER_BYTES + stored);
      if (crc32(payload) !== headerCrc) continue;
      found.push({
        offset: at,
        key: u32At(bytes, at + 2),
        kind: KINDS[kindByte],
        code: 'embedded-frame',
        message: '记录内容或尾部字节中存在自洽的疑似帧，但不在原发送清单位置，已忽略',
      });
    }
  }
  return found;
}

/**
 * 按原发送清单打捞损坏归档：每一帧都必须落在清单给出的独立位置、通过清单
 * 校验和并完整解码；损坏的帧被跳过并给出原因，其后的帧仍按各自清单位置
 * 恢复。任何不在清单覆盖范围内的字节（包括内容里碰巧相似的帧字节）都不会
 * 被解码成观测。
 */
export function salvageArchive(bytes: Buffer, listInput: SendList | Buffer | Uint8Array): SalvageScan {
  if (bytes.length > LIMITS.archiveBytes) {
    throw new WireError('archive-size', '归档体积超出上限');
  }
  const list = Buffer.isBuffer(listInput) || listInput instanceof Uint8Array
    ? parseSendList(listInput as Buffer)
    : normalizeSendList(listInput);

  let manifest: Manifest;
  let headerEnd = 0;
  try {
    const headerCursor = new Cursor(bytes);
    [manifest] = readManifest(headerCursor);
    headerEnd = headerCursor.consumed;
  } catch (error) {
    if (!(error instanceof WireError)) throw error;
    manifest = list.manifest;
  }
  if (manifest.district !== list.manifest.district
      || manifest.cycle !== list.manifest.cycle
      || manifest.issuer !== list.manifest.issuer) {
    throw new WireError('send-list-binding', '发送清单与归档头的区段、周期或来源不一致');
  }

  const ordered = [...list.frames].sort((a, b) => a.frame - b.frame || a.offset - b.offset);
  const byOffset = [...list.frames].sort((a, b) => a.offset - b.offset);
  const successorOf = (offset: number): number | undefined => {
    const next = byOffset.find(frame => frame.offset > offset);
    return next?.offset;
  };

  const dispositions: FrameDisposition[] = [];
  const entries: LocatedEntry[] = [];
  const issues: Issue[] = [];
  const covered: Array<[number, number]> = [];
  const repairedFrames: number[] = [];
  let expandedBytes = 0;
  let acceptedBytes = 0;

  for (const listFrame of ordered) {
    const resolved = resolveListFrame(bytes, listFrame, successorOf(listFrame.offset));
    const offset = resolved.offset;
    const keyHint = resolved.key || listFrame.key || resolved.header?.key;
    if (resolved.fatalCode) {
      dispositions.push({
        frame: listFrame.frame, offset, key: keyHint,
        kind: resolved.kind, status: 'skipped', code: resolved.fatalCode,
        message: resolved.fatalMessage ?? '帧无法定位', checksumOk: false,
        repaired: resolved.repaired, wireBytes: 0,
      });
      issues.push({
        frame: listFrame.frame, offset, key: keyHint,
        code: resolved.fatalCode, message: resolved.fatalMessage ?? '帧无法定位', terminal: false,
      });
      continue;
    }
    covered.push([offset, resolved.wireEnd]);
    const checksumOk = resolved.expectedCrc !== undefined && crc32(resolved.payload) === resolved.expectedCrc;
    if (resolved.expectedCrc !== undefined && !checksumOk) {
      const message = '独立帧校验资料与记录体不符，跳过该帧';
      dispositions.push({
        frame: listFrame.frame, offset, key: resolved.key || undefined, kind: resolved.kind,
        status: 'skipped', code: 'checksum', message, checksumOk: false,
        repaired: resolved.repaired, wireBytes: resolved.wireEnd - offset,
      });
      issues.push({ frame: listFrame.frame, offset, key: resolved.key || undefined, code: 'checksum', message, terminal: false });
      continue;
    }
    if (!resolved.kind) {
      const message = '记录类型不受支持，跳过该帧';
      dispositions.push({
        frame: listFrame.frame, offset, key: resolved.key || undefined,
        status: 'skipped', code: 'frame-format', message, checksumOk,
        repaired: resolved.repaired, wireBytes: resolved.wireEnd - offset,
      });
      issues.push({ frame: listFrame.frame, offset, key: resolved.key || undefined, code: 'frame-format', message, terminal: false });
      continue;
    }
    if (resolved.stored > LIMITS.storedFrameBytes
        || resolved.expanded > LIMITS.expandedFrameBytes
        || expandedBytes + resolved.expanded > LIMITS.expansionPerArchive) {
      const message = '记录体积或归档展开预算超限，跳过该帧';
      dispositions.push({
        frame: listFrame.frame, offset, key: resolved.key || undefined, kind: resolved.kind,
        status: 'skipped', code: 'expansion-budget', message, checksumOk,
        repaired: resolved.repaired, wireBytes: resolved.wireEnd - offset,
      });
      issues.push({ frame: listFrame.frame, offset, key: resolved.key || undefined, code: 'expansion-budget', message, terminal: false });
      continue;
    }
    try {
      const raw = rawPayload(resolved.payload, resolved.flags, resolved.expanded);
      const item = decodePayload(resolved.kind, resolved.key, raw);
      expandedBytes += resolved.expanded;
      const wireBytes = resolved.wireEnd - offset;
      acceptedBytes += wireBytes;
      entries.push({ item, frame: listFrame.frame, offset, wireBytes });
      if (resolved.repaired.length > 0) repairedFrames.push(listFrame.frame);
      const code = resolved.repaired.length > 0 ? 'index-repaired' : 'list-matched';
      const message = resolved.repaired.length > 0
        ? '帧索引字段（' + resolved.repaired.join('、') + '）与原发送清单不一致，已按清单位置与校验恢复，后续帧不受影响'
        : '位置、独立校验和与原发送清单逐条对上，完整观测已保留';
      dispositions.push({
        frame: listFrame.frame, offset, key: item.key, kind: item.value.kind,
        status: 'recovered', code, message, checksumOk,
        repaired: resolved.repaired, wireBytes,
      });
    } catch (error) {
      if (!(error instanceof Error)) throw error;
      const code = error instanceof WireError ? error.code : 'value';
      dispositions.push({
        frame: listFrame.frame, offset, key: resolved.key || undefined, kind: resolved.kind,
        status: 'skipped', code, message: error.message, checksumOk,
        repaired: resolved.repaired, wireBytes: resolved.wireEnd - offset,
      });
      issues.push({ frame: listFrame.frame, offset, key: resolved.key || undefined, code, message: error.message, terminal: false });
    }
  }

  entries.sort((a, b) => a.frame - b.frame);

  const merged: Array<[number, number]> = [];
  for (const span of covered.sort((a, b) => a[0] - b[0])) {
    const last = merged[merged.length - 1];
    if (!last || span[0] > last[1]) merged.push([span[0], span[1]]);
    else last[1] = Math.max(last[1], span[1]);
  }
  const ignored: IgnoredRange[] = [];
  const pushGap = (start: number, end: number): void => {
    if (end <= start) return;
    if (headerEnd > start && headerEnd < end) {
      if (start < headerEnd) ignored.push({ start, end: headerEnd, reason: 'archive-manifest' });
      ignored.push({ start: headerEnd, end, reason: 'unindexed-bytes' });
    } else {
      ignored.push({ start, end, reason: start < headerEnd ? 'archive-manifest' : 'unindexed-bytes' });
    }
  };
  let gapCursor = 0;
  for (const [start, end] of merged) {
    pushGap(gapCursor, start);
    gapCursor = Math.max(gapCursor, end);
  }
  pushGap(gapCursor, bytes.length);

  const lookalikes = scanEmbeddedLookalikes(bytes, ignored);
  const skipped = issues;

  return {
    manifest,
    digest: archiveDigest(bytes),
    entries,
    issues,
    footprint: {
      bytes: bytes.length,
      expandedBytes,
      acceptedBytes,
      frames: list.frames.length,
    },
    list,
    dispositions,
    skipped,
    ignored,
    lookalikes,
    repairedFrames,
  };
}

export {
  encodeSendList,
  encodeSendListJson,
  parseSendList,
  parseSendListJson,
  normalizeSendList,
  sendListDigest,
  SEND_LIST_MAGIC,
  SEND_LIST_VERSION,
  encodeFrameList,
  encodeFrameListJson,
  parseFrameList,
  parseFrameListJson,
  normalizeFrameList,
} from './sendlist';
export type { SendList, SendListFrame } from './sendlist';

// 措辞别名：同一套清单驱动打捞能力的其他常见入口名。
export const recoverArchive = salvageArchive;
export const scanWithSendList = salvageArchive;
export const scanWithFrameList = salvageArchive;
export const buildSendList = sendListFromArchive;
export const buildFrameIndex = sendListFromArchive;

