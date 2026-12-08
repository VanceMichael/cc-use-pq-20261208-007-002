import { closeSync, fstatSync, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { InputError, isIssuer, LIMITS } from './model';
import { Journal } from './desk/journal';
import { receive } from './desk/import';
import { briefing, exportCycle } from './desk/release';
import { compareCycles } from './desk/delta';
import {
  listSalvageBatches,
  receiveSalvage,
  rejectSalvage,
  verifySalvage,
} from './desk/salvage';
import { handover } from './fixtures';
import { encodeSendList, salvageArchive, scanArchive, sendListDigest, sendListFromArchive } from './wire/archive';

const usage = [
  '海冰交接台',
  'fixture OUT                  写入一组离线示例归档',
  'inspect FILE [LIST]          查看清单、有效记录及记录错误；带清单时解释打捞跳过帧',
  'sendlist ARCHIVE OUT          由完好归档生成独立发送清单（帧位置与校验）',
  'receive DESK FILE [LIST]      接收归档；附带发送清单时进入打捞待核实',
  'salvage DESK ARCHIVE LIST     按原发送清单打捞损坏归档并登记待核实批次',
  'salvages DESK [DISTRICT]     查看打捞批次及核实状态',
  'verify DESK BATCH [--approve|--reject] [--confirm id,id] [--note 文本]',
  '                              值班员核实打捞批次；通告依据变化需逐条 --confirm',
  'brief DESK DISTRICT [MINUTE]  查询指定或最近周期的航迹通告',
  'export DESK DISTRICT ISSUER OUT [MINUTE]  输出单一来源归档',
  'compare DESK DISTRICT FROM TO 比较交接周期及冰量变化',
  'receipts DESK                查看已处理的归档回执',
].join('\n');

export function readArchive(path: string): Buffer {
  const descriptor = openSync(path, 'r');
  try {
    const stat = fstatSync(descriptor);
    if (!stat.isFile() || stat.size > LIMITS.archiveBytes) {
      throw new InputError('归档应是预算以内的普通文件');
    }
    const bytes = readFileSync(descriptor);
    if (bytes.length > LIMITS.archiveBytes) throw new InputError('归档读取后超出预算');
    return bytes;
  } finally {
    closeSync(descriptor);
  }
}

function expect(args: string[], minimum: number, maximum = minimum): void {
  if (args.length < minimum || args.length > maximum || args.some(value => value.length === 0)) {
    throw new InputError('命令参数数量无效，请查看帮助');
  }
}

function print(value: unknown): void {
  process.stdout.write(JSON.stringify(value, null, 2) + '\n');
}

export function run(args: string[]): number {
  const [command, ...values] = args;
  if (!command || command === '--help' || command === 'help') {
    process.stdout.write(usage + '\n');
    return 0;
  }
  switch (command) {
    case 'fixture': {
      expect(values, 1);
      mkdirSync(values[0], { recursive: true });
      const written: string[] = [];
      for (const item of handover()) {
        const path = join(values[0], item.name);
        writeFileSync(path, item.bytes, { flag: 'wx' });
        written.push(path);
      }
      print({ files: written });
      return 0;
    }
    case 'inspect': {
      expect(values, 1, 2);
      const archiveBytes = readArchive(values[0]);
      if (values[1] !== undefined) {
        const report = salvageArchive(archiveBytes, readArchive(values[1]));
        print({
          mode: 'salvage',
          manifest: report.manifest,
          digest: report.digest,
          footprint: report.footprint,
          frames: report.entries.map(({ item, frame, offset }) => ({ kind: item.value.kind, key: item.key, frame, offset })),
          dispositions: report.dispositions,
          skipped: report.skipped,
          ignored: report.ignored,
          lookalikes: report.lookalikes,
          repairedFrames: report.repairedFrames,
        });
        return 0;
      }
      const scan = scanArchive(archiveBytes);
      print({
        manifest: scan.manifest, digest: scan.digest, footprint: scan.footprint,
        frames: scan.entries.map(({ item, frame, offset }) => ({ kind: item.value.kind, key: item.key, frame, offset })),
        issues: scan.issues,
      });
      return scan.issues.some(issue => issue.terminal) ? 2 : 0;
    }
    case 'sendlist': {
      expect(values, 2);
      const list = sendListFromArchive(readArchive(values[0]));
      const bytes = encodeSendList(list);
      writeFileSync(values[1], bytes, { flag: 'wx' });
      print({
        path: values[1],
        bytes: bytes.length,
        frames: list.frames.length,
        listDigest: sendListDigest(bytes),
        archiveDigest: list.archiveDigest,
      });
      return 0;
    }
    case 'receive': {
      expect(values, 2, 3);
      const desk = new Journal(values[0]);
      const archive = readArchive(values[1]);
      const result = values[2] === undefined
        ? receive(desk, archive)
        : receive(desk, archive, undefined, readArchive(values[2]));
      print(result);
      return result.state === 'invalid' || result.state === 'blocked' ? 2 : 0;
    }
    case 'salvage': {
      expect(values, 3);
      const result = receiveSalvage(new Journal(values[0]), readArchive(values[1]), readArchive(values[2]));
      print(result);
      return result.state === 'invalid' ? 2 : 0;
    }
    case 'salvages': {
      expect(values, 1, 2);
      const batches = listSalvageBatches(new Journal(values[0]), values[1] === undefined ? {} : { district: values[1] });
      print(batches.map(batch => ({
        id: batch.id,
        district: batch.district,
        cycle: batch.cycle,
        status: batch.status,
        receivedAt: batch.receivedAt,
        candidates: batch.candidates.length,
        recovered: batch.dispositions.filter(item => item.status === 'recovered').length,
        skipped: batch.skipped.length,
        repairedFrames: batch.dispositions.filter(item => item.code === 'index-repaired').map(item => item.frame),
        protectedChanges: batch.protectedChanges,
        verification: batch.verification,
      })));
      return 0;
    }
    case 'verify': {
      if (values.length < 2) throw new InputError('用法：verify DESK BATCH [--approve|--reject] [--confirm id,id] [--note 文本]');
      const [deskPath, batchId, ...flags] = values;
      let approve: boolean | undefined;
      const confirm: string[] = [];
      let note: string | undefined;
      for (let index = 0; index < flags.length; index += 1) {
        const flag = flags[index];
        if (flag === '--approve') approve = true;
        else if (flag === '--reject') approve = false;
        else if (flag === '--confirm') {
          const value = flags[index + 1];
          if (!value) throw new InputError('--confirm 后需要逗号分隔的变化编号');
          confirm.push(...value.split(',').map(item => item.trim()).filter(Boolean));
          index += 1;
        } else if (flag.startsWith('--confirm=')) {
          confirm.push(...flag.slice('--confirm='.length).split(',').map(item => item.trim()).filter(Boolean));
        } else if (flag === '--note') {
          note = flags[index + 1];
          index += 1;
        } else if (flag.startsWith('--note=')) {
          note = flag.slice('--note='.length);
        } else {
          throw new InputError('未知的核实参数：' + flag);
        }
      }
      if (approve === undefined) throw new InputError('核实请明确使用 --approve 或 --reject');
      const desk = new Journal(deskPath);
      const result = approve
        ? verifySalvage(desk, batchId, { approve: true, confirm, note })
        : rejectSalvage(desk, batchId, note);
      print(result);
      return result.outcome === 'confirmation-required' ? 3 : 0;
    }
    case 'brief': {
      expect(values, 2, 3);
      const result = briefing(new Journal(values[0]), values[1], values[2] === undefined ? undefined : Number(values[2]));
      print(result ?? { district: values[1], message: '没有已接收周期' });
      return result ? 0 : 3;
    }
    case 'export': {
      expect(values, 4, 5);
      const [desk, district, source, output, minute] = values;
      if (!isIssuer(source)) throw new InputError('交接来源类型无效');
      const bytes = exportCycle(new Journal(desk), district, source, minute === undefined ? undefined : Number(minute));
      writeFileSync(output, bytes, { flag: 'wx' });
      print({ path: output, bytes: bytes.length });
      return 0;
    }
    case 'compare':
      expect(values, 4);
      print(compareCycles(new Journal(values[0]), values[1], Number(values[2]), Number(values[3])));
      return 0;
    case 'receipts':
      expect(values, 1);
      print(new Journal(values[0]).view().receipts);
      return 0;
    default:
      throw new InputError('命令无效，请查看帮助');
  }
}

if (require.main === module) {
  try {
    process.exitCode = run(process.argv.slice(2));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(message + '\n');
    process.exitCode = 2;
  }
}

