import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DISTRICT, handover, manifest, tile } from './fixtures';
import { receive } from './desk/import';
import { Journal } from './desk/journal';
import { briefing, exportCycle } from './desk/release';
import { receiveSalvage, verifySalvage } from './desk/salvage';
import { encodeArchive, scanArchive, sendListFromArchive } from './wire/archive';
import { encodeSendList } from './wire/sendlist';

const work = mkdtempSync(join(tmpdir(), 'ice-desk-'));
try {
  const desk = new Journal(work);
  const files = handover();
  for (const file of files) {
    const received = receive(desk, file.bytes);
    assert.equal(received.state, 'committed');
    console.log(file.name, received.state);
  }
  assert.equal(receive(desk, files[0].bytes).state, 'duplicate');
  const before = briefing(desk, DISTRICT);
  assert.equal(before?.routes[0]?.gate, 'watch');
  const patch = encodeArchive(manifest('station'), [tile({ revision: 2 }, 32), tile({ revision: 2 }, 45)], false);
  const first = scanArchive(patch).entries[0];
  patch[first.offset + 18] ^= 1;
  const received = receive(desk, patch);
  assert.equal(received.state, 'committed');
  assert.equal(scanArchive(patch).issues[0]?.code, 'checksum');
  assert.deepEqual(briefing(desk, DISTRICT)?.counts, { tile: 2, track: 1, advisory: 1 });
  assert.equal(scanArchive(exportCycle(desk, DISTRICT, 'station')).entries.length, 2);
  console.log('交接台完成来源核对、损坏记录隔离和离线再导出');

  // 观测索引（帧头存储长度）在搬运中被破坏：普通扫描把损坏处当成包结束，
  // 后续网格全部丢失。投递方另行提供独立发送清单（绝对帧位置 + 校验和）。
  const salvageEntries = [
    tile({ revision: 2, confidence: 80, cells: [5, 20, 60, 72, 10, 70, 45, 55, 20, 44, 63, 79] }, 11),
    tile({}, 301),
    tile({}, 302),
  ];
  const salvageGood = encodeArchive(manifest('station'), salvageEntries, false);
  const sendList = sendListFromArchive(salvageGood);
  const listBytes = encodeSendList(sendList);
  const damaged = Buffer.from(salvageGood);
  damaged.writeUInt32BE(0x00ffffff, sendList.frames[0].offset + 6);

  // 无清单收件只留下 blocked 原始回执，周期不变。
  const blocked = receive(desk, damaged);
  assert.equal(blocked.state, 'blocked');
  assert.equal(blocked.receipt.issues[0]?.code, 'frame-truncated');
  assert.equal(briefing(desk, DISTRICT)?.routes[0]?.peak, 25);

  // 凭清单打捞：损坏帧按清单修复解释，后续两帧完整保留；批次先待核实。
  const salvaged = receiveSalvage(desk, damaged, listBytes);
  assert.equal(salvaged.state, 'salvaged');
  assert.equal(salvaged.batch.status, 'pending');
  assert.deepEqual(salvaged.batch.candidates.map(item => item.entry.key), [11, 301, 302]);
  assert.deepEqual(salvaged.batch.protectedChanges.map(change => change.id), ['tile/11']);
  assert.equal(briefing(desk, DISTRICT)?.routes[0]?.peak, 25);

  // 值班员未逐条核实通告依据变化前，批次不得并入周期。
  const needConfirm = verifySalvage(desk, salvaged.batch.id, { approve: true });
  assert.equal(needConfirm.outcome, 'confirmation-required');
  assert.equal(briefing(desk, DISTRICT)?.routes[0]?.peak, 25);

  // 核实 tile/11 这一处变化后批准，通告与航迹的冰量依据随之更新；原始回执保留。
  const verified = verifySalvage(desk, salvaged.batch.id, { approve: true, confirm: ['tile/11'] });
  assert.equal(verified.outcome, 'verified');
  const after = briefing(desk, DISTRICT);
  assert.equal(after?.routes[0]?.peak, 70);
  assert.deepEqual(after?.counts, { tile: 4, track: 1, advisory: 1 });
  assert.ok(desk.view().receipts.some(receipt => receipt.state === 'blocked'
    && receipt.issues[0]?.code === 'frame-truncated'));
  console.log('发送清单打捞、跳过帧解释与值班核实闭环完成，原始回执保留');
} finally {
  rmSync(work, { recursive: true, force: true });
}

