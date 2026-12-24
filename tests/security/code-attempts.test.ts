import { beforeAll, beforeEach, expect, test } from "bun:test";
import { cleanupLoginCodes } from "../../src/auth/login-codes";
import { beginCodeCheck, codeLock, mfaBucket, phoneBucket } from "../../src/security/code-attempts";
import { harness } from "./hardening-harness";

const { env, db, setup } = harness();
const bucket = mfaBucket("one");
const reserve = async () => {
  const check = await beginCodeCheck(env, bucket);
  if (check instanceof Response) throw new Error("Unexpected lock");
  return check;
};

beforeAll(async () => { await setup("attemptsadmin"); });
beforeEach(async () => { await db.prepare("DELETE FROM code_verification_attempts").run(); });

test("concurrent reservations cap comparisons at five, and a refusal never extends a lock", async () => {
  const requests = await Promise.all(Array.from({ length: 12 }, () => beginCodeCheck(env, bucket)));
  const admitted = requests.filter((entry) => !(entry instanceof Response));
  expect(admitted).toHaveLength(5);
  const settled = await Promise.all(admitted.map((entry) => entry.wrong()));
  expect(settled.filter(Boolean)).toHaveLength(1);
  const until = () => db.prepare("SELECT MIN(expires_at) AS n FROM code_verification_attempts").first<number>("n");
  const deadline = await until();
  expect(deadline!).toBeGreaterThan(Date.now() + 898_000);
  expect((await codeLock(env, bucket))?.headers.get("Retry-After")).toBe("900");
  expect(await beginCodeCheck(env, bucket)).toBeInstanceOf(Response);
  expect(await until()).toBe(deadline);
  expect(await codeLock(env, mfaBucket("two"))).toBeNull();
  expect(await codeLock(env, phoneBucket("one"))).toBeNull();
  await db.prepare("UPDATE code_verification_attempts SET expires_at = 1").run();
  expect(await codeLock(env, bucket)).toBeNull();
  const next = await reserve();
  await cleanupLoginCodes(env, new Date());
  expect(await db.prepare("SELECT COUNT(*) AS n FROM code_verification_attempts").first<number>("n")).toBe(1);
  await next.cancel();
});

test("success resets completed failures and leaves concurrent checks intact", async () => {
  const late = await reserve();
  const right = await reserve();
  for (let i = 0; i < 3; i++) await (await reserve()).wrong();
  await right.success();
  await late.wrong();
  expect(late.remaining).toBe(4);
  await (await reserve()).cancel();
  const next = await reserve();
  await next.wrong();
  expect(next.remaining).toBe(3);
});

test("expired checks cannot reset or extend a later lock", async () => {
  const old = await reserve();
  const older = await reserve();
  await db.prepare("UPDATE code_verification_attempts SET expires_at = 0").run();
  for (let i = 0; i < 5; i++) await (await reserve()).wrong();
  await db.prepare("UPDATE code_verification_attempts SET expires_at = ? WHERE failed = 1").bind(Date.now() + 120_000).run();
  await old.success();
  await older.wrong();
  expect((await codeLock(env, bucket))?.headers.get("Retry-After")).toBe("120");
});
