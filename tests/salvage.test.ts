import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import test from 'node:test';
import { createDeskServer } from '../src/http';
import { run } from '../src/cli';
import { CYCLE, DISTRICT, handover, manifest, tile } from '../src/fixtures';
import { Journal } from '../src/desk/journal';
import { receive } from '../src/desk/import';
import {
  approveSalvage,
  getSalvageBatch,
  receiveSalvage,
  rejectSalvage,
  verifySalvage,
} from '../src/desk/salvage';
import type { SalvageBatch } from '../src/desk/salvage';
import { briefing } from '../src/desk/release';
import {
  encodeArchive,
  salvageArchive,
  scanArchive,
  sendListFromArchive,
} from '../src/wire/archive';
import { crc32 } from '../src/wire/cursor';
import { encodeSendList, encodeSendListJson, parseSendList } from '../src/wire/sendlist';

function withDesk<T>(operation: (desk: Journal, directory: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), 'ice-salvage-test-'));
  try {
    return operation(new Journal(root), root);
  } finally {
    // 保留目录由系统临时目录清理；测试内不强制删除以便排查。
  }
}

function completeHandover(desk: Journal): void {
  for (const file of handover()) {
    const result = receive(desk, file.bytes);
    assert.equal(result.state, 'committed');
  }
}

function salvageBatch(desk: Journal, bytes: Buffer, listBytes: Buffer): SalvageBatch {
  const result = receiveSalvage(desk, bytes, listBytes);
  assert.equal(result.state, 'salvaged');
  if (result.state !== 'salvaged') throw new Error('打捞应成功登记批次');
  return result.batch;
}

/** 三帧站点网格补丁：首帧更新已被通告依赖的 tile/11，另两帧是新网格。 */
function patchBundle() {
  const entries = [
    tile({ revision: 2, confidence: 80, cells: [5, 20, 60, 72, 10, 70, 45, 55, 20, 44, 63, 79] }, 11),
    tile({}, 201),
    tile({}, 202),
  ];
  const good = encodeArchive(manifest('station', CYCLE), entries, false);
  const list = sendListFromArchive(good);
  const listBytes = encodeSendList(list);
  return { entries, good, list, listBytes };
}

/** 把第 frame 帧帧头的存储长度改成越界值，模拟观测索引在搬运中被破坏。 */
function corruptFrameLength(bytes: Buffer, list: ReturnType<typeof sendListFromArchive>, frame = 0): Buffer {
  const corrupted = Buffer.from(bytes);
  corrupted.writeUInt32BE(0x00ffffff, list.frames[frame].offset + 6);
  return corrupted;
}

function selfConsistentFakeFrame(key: number): Buffer {
  const payload = Buffer.from([40, 3, 76, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const header = Buffer.alloc(18);
  header.writeUInt8(0, 0); // tile
  header.writeUInt8(0, 1); // 未压缩
  header.writeUInt32BE(key, 2);
  header.writeUInt32BE(payload.length, 6);
  header.writeUInt32BE(payload.length, 10);
  header.writeUInt32BE(crc32(payload), 14);
  return Buffer.concat([header, payload]);
}

test('发送清单二进制与 JSON 往返保留帧位置和校验资料', () => {
  const { good, list } = patchBundle();
  const binary = encodeSendList(list);
  const parsed = parseSendList(binary);
  assert.deepEqual(parsed.manifest, manifest('station', CYCLE));
  assert.equal(parsed.archiveDigest, scanArchive(good).digest);
  assert.deepEqual(parsed.frames.map(f => [f.frame, f.offset, f.key, f.stored, f.crc]),
    list.frames.map(f => [f.frame, f.offset, f.key, f.stored, f.crc]));
  const json = encodeSendListJson(list);
  const fromJson = parseSendList(json);
  assert.deepEqual(fromJson.frames, list.frames);
  assert.equal(parseSendList(Buffer.from(JSON.stringify({
    format: 'ice-send-list',
    manifest: { district: DISTRICT, issuer: 'station', cycle: CYCLE },
    frames: [{ frame: 0, offset: 22, crc: 123 }],
  }))).frames[0].crc, 123);
});

test('索引长度被破坏时普通扫描在损坏处终止，清单打捞恢复其后全部网格', () => {
  const { good, list, listBytes } = patchBundle();
  const corrupted = corruptFrameLength(good, list);
  const ordinary = scanArchive(corrupted);
  assert.equal(ordinary.entries.length, 0);
  assert.equal(ordinary.issues[0]?.code, 'frame-truncated');
  assert.equal(ordinary.issues[0]?.terminal, true);

  const report = salvageArchive(corrupted, parseSendList(listBytes));
  assert.deepEqual(report.entries.map(e => [e.frame, e.item.key]), [[0, 11], [1, 201], [2, 202]]);
  assert.deepEqual(report.entries.map(e => e.item.value.revision), [2, 1, 1]);
  assert.equal(report.dispositions[0].status, 'recovered');
  assert.equal(report.dispositions[0].code, 'index-repaired');
  assert.ok(report.dispositions[0].repaired.includes('存储长度'));
  assert.match(report.dispositions[0].message, /原发送清单/);
  assert.equal(report.dispositions[1].code, 'list-matched');
  assert.deepEqual(report.issues, []);
  assert.deepEqual(report.repairedFrames, [0]);
  assert.equal(report.footprint.frames, 3);
  assert.equal(report.footprint.acceptedBytes, report.entries.reduce((n, e) => n + e.wireBytes, 0));
});

test('只提供位置与校验和的精简清单配合相邻帧边界也能打捞', () => {
  const { good, list } = patchBundle();
  const corrupted = corruptFrameLength(good, list);
  const minimal = {
    version: 1 as const,
    manifest: manifest('station', CYCLE),
    frames: list.frames.map(f => ({ frame: f.frame, offset: f.offset, crc: f.crc })),
  };
  const report = salvageArchive(corrupted, minimal);
  assert.deepEqual(report.entries.map(e => e.item.key), [11, 201, 202]);
  assert.equal(report.dispositions[0].code, 'index-repaired');
});

test('某帧记录体校验失败只跳过该帧，后续帧按各自位置保留并说明原因', () => {
  const { good, list } = patchBundle();
  const corrupted = Buffer.from(good);
  const target = list.frames[1];
  corrupted[target.offset + 18] ^= 0xff;
  const report = salvageArchive(corrupted, list);
  assert.deepEqual(report.entries.map(e => e.item.key), [11, 202]);
  assert.equal(report.skipped.length, 1);
  assert.equal(report.skipped[0].frame, 1);
  assert.equal(report.skipped[0].code, 'checksum');
  assert.equal(report.skipped[0].terminal, false);
  assert.equal(report.dispositions[1].status, 'skipped');
  assert.equal(report.dispositions[1].checksumOk, false);
  assert.match(report.dispositions[1].message, /校验/);
});

test('记录内容或尾部碰巧出现自洽帧字节时不会被当成新冰情', () => {
  const { good, list } = patchBundle();
  const fake = selfConsistentFakeFrame(999);
  const withFragment = Buffer.concat([good, fake]);
  const report = salvageArchive(withFragment, list);
  assert.deepEqual(report.entries.map(e => e.item.key), [11, 201, 202]);
  assert.ok(!report.entries.some(e => e.item.key === 999));
  const tailRange = report.ignored.find(range => range.reason === 'unindexed-bytes');
  assert.ok(tailRange && tailRange.end === withFragment.length);
  const lookalike = report.lookalikes.find(item => item.code === 'embedded-frame');
  assert.ok(lookalike);
  assert.equal(lookalike?.key, 999);
  assert.match(lookalike?.message ?? '', /不在原发送清单/);
});

test('清单校验资料被篡改时对应帧跳过，其余帧照常恢复', () => {
  const { good, list } = patchBundle();
  const tampered = {
    ...list,
    frames: list.frames.map((frame, index) => index === 2
      ? { ...frame, crc: ((frame.crc ?? 0) ^ 0x01) >>> 0 }
      : frame),
  };
  const report = salvageArchive(good, tampered);
  assert.deepEqual(report.entries.map(e => e.item.key), [11, 201]);
  assert.equal(report.skipped[0]?.frame, 2);
  assert.equal(report.skipped[0]?.code, 'checksum');
});

test('清单与归档头的区段周期来源不一致时拒绝打捞', () => {
  const { good, list } = patchBundle();
  const foreign = { ...list, manifest: manifest('station', CYCLE + 1) };
  assert.throws(() => salvageArchive(good, foreign), /不一致/);
});

test('无清单的坏包保留 blocked 原始回执，随后清单打捞只新增待核实批次', () => withDesk((desk) => {
  completeHandover(desk);
  const bundle = patchBundle();
  const damaged = corruptFrameLength(bundle.good, bundle.list);

  const blocked = receive(desk, damaged);
  assert.equal(blocked.state, 'blocked');
  if (blocked.state !== 'blocked') throw new Error('应为 blocked');
  assert.equal(blocked.receipt.issues[0]?.code, 'frame-truncated');
  assert.deepEqual(briefing(desk, DISTRICT)?.counts, { tile: 1, track: 1, advisory: 1 });

  const salvaged = receiveSalvage(desk, damaged, bundle.listBytes);
  assert.equal(salvaged.state, 'salvaged');
  if (salvaged.state !== 'salvaged') throw new Error('应为 salvaged');
  const batch = salvaged.batch;
  assert.equal(batch.status, 'pending');
  assert.deepEqual(batch.candidates.map(c => c.entry.key), [11, 201, 202]);
  assert.equal(batch.receiptDigest, blocked.receipt.digest);
  assert.equal(salvaged.receipt.digest, blocked.receipt.digest);

  const ledger = desk.view();
  const blockedReceipts = ledger.receipts.filter(r => r.state === 'blocked');
  assert.equal(blockedReceipts.length, 1);
  assert.equal(blockedReceipts[0]?.issues[0]?.code, 'frame-truncated');
  assert.equal(ledger.salvages.length, 1);

  // 打捞停在待核实区：已签发通告的依据数据与简报不变。
  assert.equal(briefing(desk, DISTRICT)?.routes[0]?.peak, 25);
  assert.deepEqual(briefing(desk, DISTRICT)?.counts, { tile: 1, track: 1, advisory: 1 });
  const storedTile = desk.view().cycles[0].entries.find(i => i.entry.value.kind === 'tile' && i.entry.key === 11);
  assert.equal(storedTile?.entry.value.kind === 'tile' ? storedTile.entry.value.revision : undefined, 1);
}));

test('通告依据变化必须逐条核实后才并入周期，核实后简报与冰量更新', () => withDesk((desk) => {
  completeHandover(desk);
  const bundle = patchBundle();
  const damaged = corruptFrameLength(bundle.good, bundle.list);
  const batch = salvageBatch(desk, damaged, bundle.listBytes);

  assert.deepEqual(batch.protectedChanges.map(c => c.id), ['tile/11']);
  assert.deepEqual(batch.protectedChanges[0]?.advisories, [33]);

  const needConfirm = verifySalvage(desk, batch.id, { approve: true });
  assert.equal(needConfirm.outcome, 'confirmation-required');
  if (needConfirm.outcome !== 'confirmation-required') throw new Error('应要求确认');
  assert.deepEqual(needConfirm.protectedChanges.map(c => c.id), ['tile/11']);
  assert.equal(briefing(desk, DISTRICT)?.routes[0]?.peak, 25);
  assert.equal(getSalvageBatch(desk, batch.id)?.status, 'pending');

  // 只确认无关编号仍然不放行。
  const wrongConfirm = verifySalvage(desk, batch.id, { approve: true, confirm: ['track/22'] });
  assert.equal(wrongConfirm.outcome, 'confirmation-required');
  assert.equal(briefing(desk, DISTRICT)?.routes[0]?.peak, 25);

  const verified = verifySalvage(desk, batch.id, { approve: true, confirm: ['tile/11'] });
  assert.equal(verified.outcome, 'verified');
  const brief = briefing(desk, DISTRICT);
  assert.equal(brief?.routes[0]?.peak, 70);
  assert.equal(brief?.routes[0]?.gate, 'watch');
  assert.deepEqual(brief?.counts, { tile: 3, track: 1, advisory: 1 });
  const updated = desk.view().cycles.find(c => c.district === DISTRICT && c.cycle === CYCLE)!
    .entries.find(i => i.entry.key === 11);
  assert.equal(updated?.entry.value.kind === 'tile' ? updated.entry.value.revision : null, 2);
  assert.equal(getSalvageBatch(desk, batch.id)?.verification?.decision, 'approved');

  // 重复核实幂等，不重复改账。
  const again = verifySalvage(desk, batch.id, { approve: true });
  assert.equal(again.outcome, 'verified');
  assert.equal(desk.view().sequence, 5);
}));

test('无通告依赖的新网格批次批准后直接并入，驳回则永不入周期', () => withDesk((desk) => {
  const entries = [tile({}, 501), tile({ width: 2, height: 1, cells: [9, 19] }, 502)];
  const good = encodeArchive(manifest('station', CYCLE), entries, false);
  const listBytes = encodeSendList(sendListFromArchive(good));
  const batch = salvageBatch(desk, good, listBytes);
  assert.deepEqual(batch.protectedChanges, []);
  const verified = approveSalvage(desk, batch.id);
  assert.equal(verified.outcome, 'verified');
  assert.deepEqual(briefing(desk, DISTRICT)?.counts, { tile: 2, track: 0, advisory: 0 });

  const rejectedBundle = (() => {
    const bytes = encodeArchive(manifest('station', CYCLE), [tile({}, 601)], false);
    return { bytes, list: encodeSendList(sendListFromArchive(bytes)) };
  })();
  const rejectedBatch = salvageBatch(desk, rejectedBundle.bytes, rejectedBundle.list);
  const result = rejectSalvage(desk, rejectedBatch.id, '片段来源存疑');
  assert.equal(result.outcome, 'rejected');
  assert.equal(getSalvageBatch(desk, rejectedBatch.id)?.status, 'rejected');
  assert.ok(!desk.view().cycles.some(c => c.entries.some(e => e.entry.key === 601)));
}));

test('同一归档与清单重复打捞返回原批次，不新增回执或批次', () => withDesk((desk) => {
  const bundle = patchBundle();
  const damaged = corruptFrameLength(bundle.good, bundle.list);
  const first = receiveSalvage(desk, damaged, bundle.listBytes);
  assert.equal(first.state, 'salvaged');
  if (first.state !== 'salvaged') throw new Error('应为 salvaged');
  const second = receiveSalvage(desk, damaged, bundle.listBytes);
  assert.equal(second.state, 'duplicate');
  if (second.state !== 'duplicate') throw new Error('应为 duplicate');
  assert.equal(second.batch.id, first.batch.id);
  assert.equal(desk.view().salvages.length, 1);
}));

test('CLI 能生成清单、打捞并在核实后更新台账', () => {
  const root = mkdtempSync(join(tmpdir(), 'ice-salvage-cli-'));
  const deskDir = join(root, 'desk');
  const fixtureDir = join(root, 'fixtures');
  const archivePath = join(root, 'damaged.iced');
  const listPath = join(root, 'send.icsl');
  const goodPath = join(root, 'good.iced');
  assert.equal(run(['fixture', fixtureDir]), 0);
  for (const name of ['station.iced', 'survey.iced', 'dispatch.iced']) {
    assert.equal(run(['receive', deskDir, join(fixtureDir, name)]), 0);
  }
  const bundle = patchBundle();
  writeFileSync(goodPath, bundle.good);
  assert.equal(run(['sendlist', goodPath, listPath]), 0);
  const damaged = corruptFrameLength(bundle.good, bundle.list);
  writeFileSync(archivePath, damaged);
  assert.equal(run(['salvage', deskDir, archivePath, listPath]), 0);
  const batch = new Journal(deskDir).view().salvages[0];
  assert.ok(batch);
  const need = run(['verify', deskDir, batch.id, '--approve']);
  assert.equal(need, 3); // 存在未确认的通告依据变化 tile/11
  const done = run(['verify', deskDir, batch.id, '--approve', '--confirm=tile/11', '--note=值班员已核对']);
  assert.equal(done, 0);
  const brief = briefing(new Journal(deskDir), DISTRICT);
  assert.equal(brief?.routes[0]?.peak, 70);
  assert.equal(run(['salvages', deskDir, DISTRICT]), 0);
});

async function deskServer<T>(runServer: (url: URL, directory: string) => Promise<T>): Promise<T> {
  const directory = mkdtempSync(join(tmpdir(), 'ice-salvage-http-'));
  const server: Server = createDeskServer({ directory });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  try {
    return await runServer(new URL('http://127.0.0.1:' + address.port), directory);
  } finally {
    const shutdown = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await shutdown;
  }
}

async function postBuffer(url: URL, buffer: Buffer, path: string, contentType = 'application/octet-stream'): Promise<Response> {
  return fetch(new URL(path, url), {
    method: 'POST',
    headers: { 'Content-Type': contentType },
    body: new Uint8Array(buffer),
  });
}

test('HTTP 清单登记、打捞、核实闸门与回执查询形成完整闭环', () => deskServer(async (url) => {
  // 先送达完整交接，使 tile/11 成为通告依据。
  for (const file of handover()) {
    const response = await postBuffer(url, file.bytes, '/archive');
    assert.equal(response.status, 201);
  }
  const bundle = patchBundle();
  const damaged = corruptFrameLength(bundle.good, bundle.list);

  const badList = await postBuffer(url, Buffer.from('not-a-list'), '/send-list');
  assert.equal(badList.status, 422);

  const listed = await postBuffer(url, bundle.listBytes, '/send-list');
  assert.equal(listed.status, 201);
  const listedBody = await listed.json() as { digest: string; frames: number };
  assert.equal(listedBody.frames, 3);

  const salvageResponse = await postBuffer(url, damaged, '/salvage?list=' + listedBody.digest);
  assert.equal(salvageResponse.status, 201);
  const salvageBody = await salvageResponse.json() as {
    state: string; batch: { id: string; status: string; protectedChanges: Array<{ id: string }> };
  };
  assert.equal(salvageBody.state, 'salvaged');
  assert.equal(salvageBody.batch.status, 'pending');
  assert.deepEqual(salvageBody.batch.protectedChanges.map(c => c.id), ['tile/11']);

  const listing = await (await fetch(new URL('/salvages', url))).json() as { total: number; items: Array<{ id: string }> };
  assert.equal(listing.total, 1);
  assert.equal(listing.items[0].id, salvageBody.batch.id);
  const detail = await (await fetch(new URL('/salvages/' + salvageBody.batch.id, url))).json();
  assert.equal(detail.id, salvageBody.batch.id);

  const blockedVerify = await fetch(new URL('/salvages/' + salvageBody.batch.id + '/verify', url), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ approve: true }),
  });
  assert.equal(blockedVerify.status, 409);
  const blockedBody = await blockedVerify.json() as { outcome: string; protectedChanges: Array<{ id: string }> };
  assert.equal(blockedBody.outcome, 'confirmation-required');

  const confirmed = await fetch(new URL('/salvages/' + salvageBody.batch.id + '/verify', url), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ approve: true, confirm: ['tile/11'] }),
  });
  assert.equal(confirmed.status, 200);
  assert.equal((await confirmed.json()).outcome, 'verified');

  const briefResponse = await fetch(new URL('/districts/' + DISTRICT + '/brief?cycle=' + CYCLE, url));
  const briefBody = await briefResponse.json() as { routes: Array<{ peak: number }>; counts: Record<string, number> };
  assert.equal(briefBody.routes[0].peak, 70);
  assert.deepEqual(briefBody.counts, { tile: 3, track: 1, advisory: 1 });

  const salvageReceipts = await (await fetch(new URL('/receipts?state=salvaged', url))).json() as { total: number };
  assert.equal(salvageReceipts.total, 1);
  const blockedReceipts = await (await fetch(new URL('/receipts?state=blocked', url))).json() as { total: number };
  assert.equal(blockedReceipts.total, 0);
}));
