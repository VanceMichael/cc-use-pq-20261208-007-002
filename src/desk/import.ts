import { InputError, LIMITS, Manifest, WireError } from '../model';
import { archiveDigest, Scan, scanArchive } from '../wire/archive';
import { SendList } from '../wire/sendlist';
import { admit, emptyCycle } from './admission';
import { addReceipt, getCycle, Journal, Receipt, storeCycle } from './journal';
import { receiveSalvage, SalvageReceiveResult } from './salvage';

// 打捞与值班核实能力同时从收件入口转出，便于调用方统一从 desk/import 引用。
export * from './salvage';

export type ReceiveResult =
  | { state: 'invalid'; digest: string; code: string; message: string }
  | { state: 'duplicate' | 'committed' | 'blocked'; receipt: Receipt };

function receiptFor(scan: Scan, now: Date, output: ReturnType<typeof admit>): Receipt {
  return {
    digest: scan.digest,
    district: scan.manifest.district,
    cycle: scan.manifest.cycle,
    state: output.blocked.some(issue => issue.terminal) ? 'blocked' : 'committed',
    decisions: output.decisions,
    issues: output.blocked,
    footprint: scan.footprint,
    receivedAt: now.toISOString(),
  };
}

export function receive(journal: Journal, bytes: Buffer, at?: Date): ReceiveResult;
export function receive(journal: Journal, bytes: Buffer, list: Buffer | SendList): SalvageReceiveResult;
export function receive(
  journal: Journal,
  bytes: Buffer,
  at: Date | undefined,
  list: Buffer | SendList,
): SalvageReceiveResult;
export function receive(
  journal: Journal,
  bytes: Buffer,
  atOrList: Date | Buffer | SendList | undefined = new Date(),
  maybeList?: Buffer | SendList,
): ReceiveResult | SalvageReceiveResult {
  let at: Date;
  let list: Buffer | SendList | undefined;
  if (atOrList instanceof Date) {
    at = atOrList;
    list = maybeList;
  } else {
    at = new Date();
    list = atOrList ?? maybeList;
  }
  if (bytes.length > LIMITS.archiveBytes) {
    throw new InputError('收件归档超过四兆字节');
  }
  if (list !== undefined) {
    return receiveSalvage(journal, bytes, list, at);
  }
  let scan: Scan;
  try {
    scan = scanArchive(bytes);
  } catch (error) {
    if (error instanceof WireError || error instanceof InputError) {
      return {
        state: 'invalid',
        digest: archiveDigest(bytes),
        code: error instanceof WireError ? error.code : 'manifest',
        message: error.message,
      };
    }
    throw error;
  }
  return journal.edit<ReceiveResult>(ledger => {
    const saved = ledger.receipts.find(item => item.digest === scan.digest);
    if (saved) return { changed: false, result: { state: 'duplicate', receipt: saved } };
    const manifest: Manifest = scan.manifest;
    const current = getCycle(ledger, manifest.district, manifest.cycle) ?? emptyCycle(manifest);
    const result = admit(scan, current);
    const receipt = receiptFor(scan, at, result);
    if (receipt.state === 'committed' && receipt.decisions.some(i => i.action === 'retained')) {
      storeCycle(ledger, result.next);
    }
    addReceipt(ledger, receipt);
    const state: 'committed' | 'blocked' = receipt.state === 'blocked' ? 'blocked' : 'committed';
    return { changed: true, result: { state, receipt } };
  });
}

