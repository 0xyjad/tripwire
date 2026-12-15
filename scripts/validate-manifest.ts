import { join } from 'node:path';
import { validate } from '@forge/manifest';
(async () => {
  process.chdir(process.argv[2] ?? join(__dirname, '..'));
  const r: any = await validate(false);
  console.log(JSON.stringify({ success: r.success, errors: r.errors?.map((e: any) => ({ message: e.message, level: e.level, ref: e.reference })) }, null, 1));
  if (!r.success) process.exitCode = 1;
})();
