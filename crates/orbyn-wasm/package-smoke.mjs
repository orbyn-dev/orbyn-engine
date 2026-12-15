// Smoke the same web-target glue consumed by browser apps. Node 22+ supplies Web Crypto.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
const glue = pathToFileURL(resolve(process.argv[2], 'orbyn_wasm.js'));
const wasm = await readFile(new URL('orbyn_wasm_bg.wasm', glue));
const { default: init, DeviceKeys, SyncEngine } = await import(glue);
await init({ module_or_path: wasm });

const keys = DeviceKeys.create();
const engine = SyncEngine.create(keys, crypto.randomUUID(), crypto.randomUUID());
const now = Date.now();
engine.createZoneKey('inbox');
const fields = { title: { value: 'Smoke test', stamp: JSON.parse(engine.tick(now)) } };
engine.stage('inbox', 'item', 't1', JSON.stringify(fields));
const secret = crypto.getRandomValues(new Uint8Array(32));
const sealed = engine.snapshot(secret);
engine.free();
const restored = SyncEngine.restore(keys, sealed, secret, now);
secret.fill(0);
assert.deepEqual(JSON.parse(restored.record('inbox', 't1')), { record_type: 'item', fields });
restored.free();
keys.free();
console.log(`Packaged sync round trip passed for orbyn-engine ${revision}`);
