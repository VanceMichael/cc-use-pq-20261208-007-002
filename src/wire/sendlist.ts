import { createHash } from 'node:crypto';
import { InputError, KINDS, Kind, LIMITS, Manifest, assertManifest } from '../model';
import { crc32, Cursor, Writer } from './cursor';

// 原发送清单（帧索引）由投递方在打包时独立生成：它只记录每一帧在归档中的
// 绝对位置、边界与存储字节校验和，不依赖可能在搬运中被破坏的帧头索引字段。
// 接收台只用它定位与核对帧，绝不按内容里碰巧出现的字节搜索帧边界。

export const SEND_LIST_MAGIC = Buffer.from('ICSL');
export const SEND_LIST_VERSION = 1;
export const SEND_LIST_JSON_MARK = 'ice-send-list';
const DIGEST_BYTES = 32;

export interface SendListFrame {
  /** 原发送顺序中的帧序号（从 0 开始） */
  frame: number;
  /** 帧头在收到的归档字节中的绝对偏移 */
  offset: number;
  /** 记录类型；清单齐全时用于逐条核对 */
  kind?: Kind;
  /** 压缩标记（0 或 1） */
  flags?: number;
  /** 记录编号（观测索引） */
  key?: number;
  /** 记录体在链路上的存储长度 */
  stored?: number;
  /** 记录体展开长度 */
  expanded?: number;
  /** 存储记录体的 CRC32（独立校验资料） */
  crc?: number;
  /** 整帧长度（18 字节帧头 + 存储体） */
  wireBytes?: number;
  /** 整帧结束偏移（与 offset + wireBytes 等价） */
  end?: number;
}

export interface SendList {
  version: 1;
  manifest: Manifest;
  /** 投递方原始（未损坏）归档的字节长度，0 表示未提供 */
  archiveLength?: number;
  /** 投递方原始归档的 sha256（十六进制） */
  archiveDigest?: string;
  frames: SendListFrame[];
}

export function sendListDigest(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function u32Field(value: unknown, name: string, maximum = 0xffffffff): number | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > maximum) {
    throw new InputError('发送清单字段 ' + name + ' 无效');
  }
  return value;
}

function normalizeFrame(value: unknown, index: number): SendListFrame {
  const raw = (value ?? {}) as Partial<SendListFrame> & Record<string, unknown>;
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new InputError('发送清单第 ' + index + ' 帧无效');
  }
  const frame = u32Field(raw.frame, 'frame', LIMITS.frames) ?? index;
  const offset = u32Field(raw.offset, 'offset', LIMITS.archiveBytes);
  if (offset === undefined) throw new InputError('发送清单第 ' + frame + ' 帧缺少位置');
  const result: SendListFrame = { frame, offset };
  if (raw.kind !== undefined) {
    if (typeof raw.kind !== 'string' || !KINDS.includes(raw.kind as Kind)) {
      throw new InputError('发送清单第 ' + frame + ' 帧记录类型无效');
    }
    result.kind = raw.kind as Kind;
  }
  const flags = u32Field(raw.flags, 'flags', 1);
  if (flags !== undefined) {
    if (flags !== 0 && flags !== 1) throw new InputError('发送清单第 ' + frame + ' 帧压缩标记无效');
    result.flags = flags;
  }
  const key = u32Field(raw.key, 'key');
  if (key !== undefined) result.key = key;
  const stored = u32Field(raw.stored, 'stored', LIMITS.storedFrameBytes);
  if (stored !== undefined) result.stored = stored;
  const expanded = u32Field(raw.expanded, 'expanded', LIMITS.expandedFrameBytes);
  if (expanded !== undefined) result.expanded = expanded;
  const crc = u32Field(raw.crc, 'crc');
  if (crc !== undefined) result.crc = crc;
  const wireBytes = u32Field(raw.wireBytes, 'wireBytes', LIMITS.storedFrameBytes + 18);
  if (wireBytes !== undefined) result.wireBytes = wireBytes;
  const end = u32Field(raw.end, 'end', LIMITS.archiveBytes);
  if (end !== undefined) result.end = end;
  return result;
}

/** 接受二进制/JSON/普通对象形式的发送清单，产出经过校验的规范结构。 */
export function normalizeSendList(value: unknown): SendList {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return parseSendList(Buffer.from(value as Uint8Array));
  }
  const raw = value as Partial<SendList> & Record<string, unknown> | null;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new InputError('发送清单结构无效');
  }
  const manifestValue = raw.manifest as Manifest | undefined;
  if (!manifestValue) throw new InputError('发送清单缺少归档头信息');
  const manifest: Manifest = {
    district: String(manifestValue.district ?? ''),
    issuer: manifestValue.issuer as Manifest['issuer'],
    cycle: Number(manifestValue.cycle),
  };
  assertManifest(manifest);
  if (!Array.isArray(raw.frames) || raw.frames.length > LIMITS.frames) {
    throw new InputError('发送清单帧数量无效');
  }
  const frames = raw.frames.map((frame, index) => normalizeFrame(frame, index));
  const list: SendList = { version: SEND_LIST_VERSION, manifest, frames };
  const length = u32Field(raw.archiveLength, 'archiveLength', LIMITS.archiveBytes);
  if (length !== undefined) list.archiveLength = length;
  if (raw.archiveDigest !== undefined) {
    if (typeof raw.archiveDigest !== 'string' || !/^[a-f0-9]{64}$/u.test(raw.archiveDigest)) {
      throw new InputError('发送清单归档指纹无效');
    }
    list.archiveDigest = raw.archiveDigest;
  }
  return list;
}

function writeBinaryList(list: SendList): Buffer {
  const writer = new Writer();
  writer.add(SEND_LIST_MAGIC);
  writer.u8(SEND_LIST_VERSION);
  writer.u8(Math.max(0, ['station', 'survey', 'dispatch'].indexOf(list.manifest.issuer)));
  writer.u32(list.manifest.cycle);
  writer.text(list.manifest.district);
  writer.u32(list.archiveLength ?? 0);
  if (list.archiveDigest) {
    writer.u8(1);
    writer.add(Buffer.from(list.archiveDigest, 'hex'));
  } else {
    writer.u8(0);
  }
  writer.u16(list.frames.length);
  for (const frame of list.frames) {
    writer.u16(frame.frame);
    writer.u32(frame.offset);
    writer.u8(frame.kind ? KINDS.indexOf(frame.kind) : 0xff);
    writer.u8(frame.flags ?? 0);
    writer.u32(frame.key ?? 0);
    writer.u32(frame.stored ?? 0);
    writer.u32(frame.expanded ?? 0);
    writer.u32(frame.crc ?? 0);
    writer.u32(frame.wireBytes ?? 0);
  }
  return writer.finish();
}

export function encodeSendList(list: SendList): Buffer {
  const normalized = normalizeSendList(list);
  return writeBinaryList(normalized);
}

export function encodeSendListJson(list: SendList): Buffer {
  const normalized = normalizeSendList(list);
  return Buffer.from(JSON.stringify({ format: SEND_LIST_JSON_MARK, ...normalized }, null, 2) + '\n', 'utf8');
}

function parseBinaryList(bytes: Buffer): SendList {
  const input = new Cursor(bytes);
  if (!input.take(SEND_LIST_MAGIC.length).equals(SEND_LIST_MAGIC)) {
    throw new InputError('发送清单标记无效');
  }
  if (input.u8() !== SEND_LIST_VERSION) throw new InputError('发送清单版本不受支持');
  const issuerIndex = input.u8();
  const issuer = ['station', 'survey', 'dispatch'][issuerIndex] as Manifest['issuer'] | undefined;
  const cycle = input.u32();
  const labelBytes = input.u16();
  if (!issuer || labelBytes > 24) throw new InputError('发送清单来源或区段长度无效');
  const manifest: Manifest = { district: input.utf8(labelBytes), issuer, cycle };
  assertManifest(manifest);
  const archiveLength = input.u32();
  const digestFlag = input.u8();
  let archiveDigest: string | undefined;
  if (digestFlag === 1) {
    archiveDigest = input.take(DIGEST_BYTES).toString('hex');
  } else if (digestFlag !== 0) {
    throw new InputError('发送清单指纹标记无效');
  }
  const count = input.u16();
  if (count > LIMITS.frames) throw new InputError('发送清单帧数量超出上限');
  const frames: SendListFrame[] = [];
  for (let index = 0; index < count; index += 1) {
    const frame = input.u16();
    const offset = input.u32();
    const kindByte = input.u8();
    const flags = input.u8();
    const key = input.u32();
    const stored = input.u32();
    const expanded = input.u32();
    const checksum = input.u32();
    const wireBytes = input.u32();
    if (offset > LIMITS.archiveBytes) throw new InputError('发送清单帧位置超出预算');
    frames.push({
      frame,
      offset,
      kind: kindByte === 0xff ? undefined : KINDS[kindByte],
      flags,
      key,
      stored,
      expanded,
      crc: checksum,
      wireBytes,
    });
  }
  input.finish();
  const list: SendList = { version: SEND_LIST_VERSION, manifest, frames };
  if (archiveLength) list.archiveLength = archiveLength;
  if (archiveDigest) list.archiveDigest = archiveDigest;
  return list;
}

export function parseSendListJson(bytes: Buffer): SendList {
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new InputError('发送清单 JSON 无法解析');
  }
  return normalizeSendList(value);
}

/** 自动识别二进制 ICSL 清单与 JSON 清单。 */
export function parseSendList(bytes: Buffer | Uint8Array): SendList {
  const buffer = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  if (buffer.length === 0) throw new InputError('发送清单为空');
  const head = buffer.subarray(0, Math.min(buffer.length, 64)).toString('utf8').trimStart();
  if (head.startsWith('{')) return parseSendListJson(buffer);
  return parseBinaryList(buffer);
}

/** 计算清单中某帧存储体的校验和，供打捞核对使用。 */
export function framePayloadCrc(payload: Buffer): number {
  return crc32(payload);
}

// 措辞别名：帧清单 / 发送清单指同一份独立帧位置与校验资料。
export const encodeFrameList = encodeSendList;
export const encodeFrameListJson = encodeSendListJson;
export const parseFrameList = parseSendList;
export const parseFrameListJson = parseSendListJson;
export const normalizeFrameList = normalizeSendList;
