import { join } from 'node:path';
import { validate } from '@forge/manifest';
// The installed @forge/manifest schema may lag the Forge CLI. `app.rovo` is accepted by
// `forge lint` / `forge deploy` but rejected here, so that one error is downgraded to a warning.
const KNOWN_LAG = /app should NOT have additional property 'rovo'/;
(async () => {
  process.chdir(process.argv[2] ?? join(__dirname, '..'));
  const r: any = await validate(false);
  const all: any[] = r.errors ?? [];
  const lag = all.filter((e) => KNOWN_LAG.test(String(e.message)));
  const real = all.filter((e) => !KNOWN_LAG.test(String(e.message)));
  for (const e of lag) console.warn(`WARNING (schema lag, ignored): ${e.message}`);
  const ok = r.success || real.length === 0;
  console.log(JSON.stringify({ success: ok, errors: real.map((e: any) => ({ message: e.message, level: e.level, ref: e.reference })) }, null, 1));
  if (!ok) process.exitCode = 1;
})();
