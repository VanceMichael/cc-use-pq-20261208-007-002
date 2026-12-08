import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { Footprint, InputError, Issuer, Kind, LIMITS, WireError, sameEntry } from '../model';
import {
  EmbeddedLookalike,
  IgnoredRange,
  Issue,
  SalvageScan,
  archiveDigest,
  salvageArchive,
} from '../wire/archive';
import { encodeSendList, normalizeSendList, parseSendList, sendListDigest, SendList } from '../wire/sendlist';
import { admit, Cycle, Decision, emptyCycle, entryID, inspectAdvisory, SourcedEntry } from './admission';
import { addReceipt, getCycle, Journal, Receipt, storeCycle } from './journal';

// 打捞批次先停在待核实区：在值班员逐条核实之前，周期台账与已签发通告的
// 依据数据保持不变。涉及现行有效通告依赖的网格/航迹时，核实还必须显式
// 确认这一处变化，批次才能并入周期。原始回执始终保留，不被打捞流程改写。

export const SALVAGE_BATCHES = 128;
export const SEND_LIST_DIRECTORY = 'send-lists';
const SEND_LIST_BYTES = 256 * 1024;

export interface SalvageCandidate extends SourcedEntry {
  frame: number;
  offset: number;
  wireBytes: number;
}

export interface ProtectedChange {
  id: string;
  kind: Kind;
  key: number;
  beforeRevision?: number;
  afterRevision?: number;
  removed: boolean;
  /** 依赖该数据的现行有效通告编号 */
  advisories: number[];
}

export interface SalvageVerification {
  at: string;
  decision: 'approved' | 'rejected';
  confirmed: string[];
  note?: string;
  sequence: number;
}

export interface SalvageBatch {
  id: string;
  archiveDigest: string;
  listDigest: string;
  district: string;
  cycle: number;
  issuer: Issuer;
  receivedAt: string;
  status: 'pending' | 'verified' | 'rejected';
  candidates: SalvageCandidate[];
  dispositions: SalvageScan['dispositions'];
  issues: Issue[];
  skipped: Issue[];
  ignored: IgnoredRange[];
  lookalikes: EmbeddedLookalike[];
  footprint: Footprint;
  protectedChanges: ProtectedChange[];
  /** 同一归档字节此前留下的原始回执（如 blocked 回执），打捞不覆盖它 */
  receiptDigest?: string;
  verification?: SalvageVerification;
}

export type SalvageReceiveResult =
  | { state: 'invalid'; digest: string; code: string; message: string }
  | { state: 'duplicate'; batch: SalvageBatch; receipt?: Receipt }
  | { state: 'salvaged'; batch: SalvageBatch; receipt: Receipt };

export type VerifyResult =
  | { outcome: 'verified'; batch: SalvageBatch; decisions: Decision[] }
  | { outcome: 'rejected'; batch: SalvageBatch }
  | { outcome: 'confirmation-required'; batchId: string; protectedChanges: ProtectedChange[] };

export interface VerifyOptions {
  /** 缺省视为批准；显式 false 表示值班员驳回该打捞批次 */
  approve?: boolean;
  /** 值班员已核实的变化编号（entryID，如 tile/11、track/22） */
  confirm?: string[];
  note?: string;
  at?: Date;
}

/** 找出当前周期中被“现行有效通告”依赖的网格/航迹编号，以及引用它们的通告。 */
export function advisoryBacking(cycle: Cycle): Map<string, number[]> {
  const records = new Map(cycle.entries.map(record => [entryID(record.entry), record]));
  const backing = new Map<string, number[]>();
  const add = (id: string, advisoryKey: number): void => {
    const list = backing.get(id) ?? [];
    if (!list.includes(advisoryKey)) list.push(advisoryKey);
    backing.set(id, list);
  };
  for (const record of cycle.entries) {
    if (record.entry.value.kind !== 'advisory') continue;
    const advisory = record.entry.value;
    const advisoryKey = record.entry.key;
    const tileRecord = records.get('tile/' + advisory.tileKey);
    const trackRecord = records.get('track/' + advisory.trackKey);
    const tile = tileRecord?.entry.value;
    const track = trackRecord?.entry.value;
    if (!tile || tile.kind !== 'tile' || !track || track.kind !== 'track') continue;
    // 与 admit 的 reconcile 同一判定：不合规或已到期的通告不算已签发有效通告。
    if (inspectAdvisory(advisory, cycle.cycle, track, tile) !== undefined) continue;
    add('tile/' + advisory.tileKey, advisoryKey);
    add('track/' + advisory.trackKey, advisoryKey);
    add('tile/' + track.tileKey, advisoryKey);
  }
  return backing;
}

export function computeProtectedChanges(before: Cycle, after: Cycle, backing: ReadonlyMap<string, number[]>): ProtectedChange[] {
  const beforeMap = new Map(before.entries.map(record => [entryID(record.entry), record]));
  const afterMap = new Map(after.entries.map(record => [entryID(record.entry), record]));
  const changes: ProtectedChange[] = [];
  for (const [id, advisories] of backing) {
    const beforeRecord = beforeMap.get(id);
    const afterRecord = afterMap.get(id);
    if (beforeRecord && afterRecord && sameEntry(beforeRecord.entry, afterRecord.entry)) continue;
    const [kindText, keyText] = id.split('/');
    changes.push({
      id,
      kind: kindText as Kind,
      key: Number(keyText),
      beforeRevision: beforeRecord?.entry.value.revision,
      afterRevision: afterRecord?.entry.value.revision,
      removed: !afterRecord,
      advisories: [...advisories].sort((a, b) => a - b),
    });
  }
  return changes.sort((a, b) => a.id.localeCompare(b.id));
}

/** 用常规准入规则预演打捞批次并入周期后的效果，并标出受通告保护的变化。 */
export function planSalvage(report: SalvageScan, current: Cycle): {
  admission: ReturnType<typeof admit>;
  protectedChanges: ProtectedChange[];
} {
  const admission = admit(report, current);
  const backing = advisoryBacking(current);
  return { admission, protectedChanges: computeProtectedChanges(current, admission.next, backing) };
}

function decisionsFromReport(report: SalvageScan): Decision[] {
  return report.dispositions.map(disposition => ({
    frame: disposition.frame,
    key: disposition.key ?? 0,
    kind: disposition.kind ?? 'unknown',
    action: disposition.status === 'recovered' ? 'retained' : 'withheld',
    reason: disposition.message,
  }));
}

function invalidResult(error: unknown, bytes: Buffer): SalvageReceiveResult {
  if (error instanceof WireError || error instanceof InputError) {
    return {
      state: 'invalid',
      digest: archiveDigest(bytes),
      code: error instanceof WireError ? error.code : 'send-list',
      message: error.message,
    };
  }
  throw error;
}

/** 接收损坏归档与原发送清单，完成清单核对并把打捞结果存入待核实批次。 */
export function receiveSalvage(
  journal: Journal,
  bytes: Buffer,
  listInput: Buffer | SendList,
  at = new Date(),
): SalvageReceiveResult {
  if (bytes.length > LIMITS.archiveBytes) throw new InputError('收件归档超过四兆字节');
  let listBytes: Buffer;
  let list: SendList;
  try {
    if (Buffer.isBuffer(listInput)) {
      listBytes = listInput;
      list = parseSendList(listInput);
    } else {
      list = normalizeSendList(listInput);
      listBytes = encodeSendList(list);
    }
  } catch (error) {
    return invalidResult(error, bytes);
  }
  let report: SalvageScan;
  try {
    report = salvageArchive(bytes, list);
  } catch (error) {
    return invalidResult(error, bytes);
  }
  const archiveDigestValue = report.digest;
  const listDigestValue = sendListDigest(listBytes);
  const receivedAt = at.toISOString();

  return journal.edit<SalvageReceiveResult>(ledger => {
    const existing = ledger.salvages?.find(
      batch => batch.archiveDigest === archiveDigestValue && batch.listDigest === listDigestValue,
    );
    if (existing) {
      const receipt = ledger.receipts.find(item => item.digest === archiveDigestValue);
      return { changed: false, result: { state: 'duplicate', batch: existing, receipt } };
    }
    const manifest = report.manifest;
    const current = getCycle(ledger, manifest.district, manifest.cycle) ?? emptyCycle(manifest);
    const { protectedChanges } = planSalvage(report, current);

    const originalReceipt = ledger.receipts.find(item => item.digest === archiveDigestValue);
    let receipt: Receipt;
    if (originalReceipt) {
      // 先前（例如无清单时）留下的 blocked 回执原样保留，打捞只新增批次。
      receipt = originalReceipt;
    } else {
      receipt = {
        digest: archiveDigestValue,
        district: manifest.district,
        cycle: manifest.cycle,
        state: 'salvaged',
        decisions: decisionsFromReport(report),
        issues: report.issues,
        footprint: report.footprint,
        receivedAt,
      };
      addReceipt(ledger, receipt);
    }

    const batch: SalvageBatch = {
      id: randomUUID(),
      archiveDigest: archiveDigestValue,
      listDigest: listDigestValue,
      district: manifest.district,
      cycle: manifest.cycle,
      issuer: manifest.issuer,
      receivedAt,
      status: 'pending',
      candidates: report.entries.map(located => ({
        entry: located.item,
        issuer: manifest.issuer,
        digest: archiveDigestValue,
        cycle: manifest.cycle,
        frame: located.frame,
        offset: located.offset,
        wireBytes: located.wireBytes,
      })),
      dispositions: report.dispositions,
      issues: report.issues,
      skipped: report.skipped,
      ignored: report.ignored,
      lookalikes: report.lookalikes,
      footprint: report.footprint,
      protectedChanges,
      receiptDigest: originalReceipt?.digest,
    };
    if (!Array.isArray(ledger.salvages)) ledger.salvages = [];
    if (ledger.salvages.length >= SALVAGE_BATCHES) {
      throw new Error('台账已达到打捞批次存储上限');
    }
    ledger.salvages.push(batch);
    return { changed: true, result: { state: 'salvaged', batch, receipt } };
  });
}

function scanFromBatch(batch: SalvageBatch): SalvageScan {
  return {
    manifest: { district: batch.district, issuer: batch.issuer, cycle: batch.cycle },
    digest: batch.archiveDigest,
    entries: batch.candidates.map(candidate => ({
      item: candidate.entry,
      frame: candidate.frame,
      offset: candidate.offset,
      wireBytes: candidate.wireBytes,
    })),
    issues: batch.issues,
    footprint: batch.footprint,
    list: {
      version: 1,
      manifest: { district: batch.district, issuer: batch.issuer, cycle: batch.cycle },
      frames: batch.dispositions.map(disposition => ({
        frame: disposition.frame,
        offset: disposition.offset,
        kind: disposition.kind,
        key: disposition.key,
        crc: undefined,
      })),
    },
    dispositions: batch.dispositions,
    skipped: batch.skipped,
    ignored: batch.ignored,
    lookalikes: batch.lookalikes,
    repairedFrames: batch.dispositions.filter(item => item.code === 'index-repaired').map(item => item.frame),
  };
}

/** 值班员核实打捞批次：批准并入周期；涉及通告依据的变化需在 confirm 中逐条确认。 */
export function verifySalvage(journal: Journal, batchId: string, options: VerifyOptions = {}): VerifyResult {
  const approve = options.approve !== false;
  const confirmed = new Set((options.confirm ?? []).map(id => id.trim()).filter(id => id.length > 0));
  const now = (options.at ?? new Date()).toISOString();
  return journal.edit<VerifyResult>(ledger => {
    const batch = ledger.salvages?.find(item => item.id === batchId);
    if (!batch) throw new InputError('找不到指定的打捞批次');
    if (batch.status === 'verified') {
      return { changed: false, result: { outcome: 'verified', batch, decisions: [] } };
    }
    if (batch.status === 'rejected') {
      return { changed: false, result: { outcome: 'rejected', batch } };
    }
    if (!approve) {
      batch.status = 'rejected';
      batch.verification = {
        at: now, decision: 'rejected', confirmed: [], note: options.note, sequence: ledger.sequence + 1,
      };
      return { changed: true, result: { outcome: 'rejected', batch } };
    }
    const current = getCycle(ledger, batch.district, batch.cycle)
      ?? emptyCycle({ district: batch.district, issuer: batch.issuer, cycle: batch.cycle });
    const admission = admit(scanFromBatch(batch), current);
    const backing = advisoryBacking(current);
    const protectedNow = computeProtectedChanges(current, admission.next, backing);
    const missing = protectedNow.filter(change => !confirmed.has(change.id));
    if (missing.length > 0) {
      return { changed: false, result: { outcome: 'confirmation-required', batchId: batch.id, protectedChanges: protectedNow } };
    }
    storeCycle(ledger, admission.next);
    batch.status = 'verified';
    batch.protectedChanges = protectedNow;
    batch.verification = {
      at: now,
      decision: 'approved',
      confirmed: [...confirmed].sort(),
      note: options.note,
      sequence: ledger.sequence + 1,
    };
    return { changed: true, result: { outcome: 'verified', batch, decisions: admission.decisions } };
  });
}

export function approveSalvage(journal: Journal, batchId: string, confirm: string[] = [], note?: string): VerifyResult {
  return verifySalvage(journal, batchId, { approve: true, confirm, note });
}

export function rejectSalvage(journal: Journal, batchId: string, note?: string): VerifyResult {
  return verifySalvage(journal, batchId, { approve: false, note });
}

/** 措辞别名：值班员核实并放行批次，confirm 为已逐条核实的变化编号。 */
export const confirmSalvage = approveSalvage;
export const promoteSalvage = verifySalvage;

export interface SalvageFilter {
  district?: string;
  status?: SalvageBatch['status'];
}

export function listSalvageBatches(journal: Journal, filter: SalvageFilter = {}): SalvageBatch[] {
  const ledger = journal.view();
  return (ledger.salvages ?? [])
    .filter(batch => (!filter.district || batch.district === filter.district)
      && (!filter.status || batch.status === filter.status))
    .slice()
    .reverse();
}

export function getSalvageBatch(journal: Journal, batchId: string): SalvageBatch | undefined {
  return journal.view().salvages?.find(batch => batch.id === batchId);
}

/** 登记投递方随包提供的发送清单字节（内容寻址），供 /salvage 引用。 */
export function saveSendListFile(directory: string, bytes: Buffer): { digest: string; frames: number } {
  if (bytes.length === 0 || bytes.length > SEND_LIST_BYTES) {
    throw new InputError('发送清单体积超出预算');
  }
  const list = parseSendList(bytes);
  const digest = sendListDigest(bytes);
  const dir = join(resolve(directory), SEND_LIST_DIRECTORY);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, digest + '.icsl');
  if (!existsSync(file)) writeFileSync(file, bytes, { mode: 0o600, flag: 'wx' });
  return { digest, frames: list.frames.length };
}

export function loadSendListFile(directory: string, digest: string): Buffer {
  if (!/^[a-f0-9]{64}$/u.test(digest)) throw new InputError('发送清单指纹无效');
  const file = join(resolve(directory), SEND_LIST_DIRECTORY, digest + '.icsl');
  let bytes: Buffer;
  try {
    bytes = readFileSync(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new InputError('找不到该发送清单，请先上传或随打捞命令提供');
    }
    throw error;
  }
  parseSendList(bytes);
  return bytes;
}
