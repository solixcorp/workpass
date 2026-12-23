import { expect, test } from 'bun:test';
import { TestD1 } from '../helpers/test-d1';
import type { Env } from '../../src/env';
import { ensureGroupRulesSchema } from '../../src/groups/rules-schema';
import { matchesGroupRule, previewGroupRule, reconcileGroupRules, type GroupRuleDraft } from '../../src/groups/rules-engine';

function fixture() {
  const db = new TestD1();
  db.exec(`CREATE TABLE directory_groups (id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT, created_by TEXT, created_at TEXT, updated_at TEXT);
    CREATE TABLE directory_group_members (group_id TEXT, user_id TEXT, granted_by TEXT, granted_at TEXT, PRIMARY KEY(group_id,user_id));
    CREATE TABLE object_attributes (object_type TEXT, object_id TEXT, attributes TEXT, updated_by TEXT, updated_at TEXT, PRIMARY KEY(object_type,object_id));
    CREATE TABLE "user" (id TEXT PRIMARY KEY, email TEXT, name TEXT, role TEXT, banned INTEGER DEFAULT 0);
    CREATE TABLE app_policy_groups (subject TEXT, group_id TEXT);
    CREATE TABLE oauthAccessToken ("clientId" TEXT, "userId" TEXT);
    CREATE TABLE oauthRefreshToken ("clientId" TEXT, "userId" TEXT);
    CREATE TABLE oauthConsent ("clientId" TEXT, "userId" TEXT);`);
  const env = { DB: db, AUTH_SECRET: 'test-secret', AUTH_BASE_URL: 'https://example.test' } as unknown as Env;
  return { db, env };
}

async function addRule(db: TestD1, id: string, draft: GroupRuleDraft, enabled = 1) {
  await db.prepare(`INSERT INTO directory_group_rules (id,name,conditions_json,match_mode,target_group_ids,excluded_user_ids,remove_when_unmatched,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
    .bind(id, id, JSON.stringify(draft.conditions), draft.matchMode ?? 'all', JSON.stringify(draft.targetGroupIds ?? []), JSON.stringify(draft.excludedUserIds ?? []), draft.removeWhenUnmatched === false ? 0 : 1, enabled, 'admin', 'now', 'now').run();
}

test('group rules support all/any, preview, and exclude inactive users', async () => {
  const { db, env } = fixture();
  await ensureGroupRulesSchema(env);
  db.exec(`INSERT INTO "user" VALUES ('one','a@engineering.corp','A','employee',0),('two','b@engineering.corp','B','employee',0),('banned','c@engineering.corp','C','employee',1);
    INSERT INTO object_attributes VALUES ('user','one','{"department":"platform"}',NULL,'now'),('user','two','{"department":"sales"}',NULL,'now');`);
  const rule: GroupRuleDraft = {
    conditions: [{ field: 'emailDomain', operator: 'eq', value: 'engineering.corp' }, { field: 'attr:department', operator: 'eq', value: 'platform' }],
    matchMode: 'all', excludedUserIds: [], targetGroupIds: [],
  };
  const one = { id: 'one', email: 'a@engineering.corp', name: 'A', role: 'employee', banned: 0 };
  const two = { id: 'two', email: 'b@engineering.corp', name: 'B', role: 'employee', banned: 0 };
  expect(matchesGroupRule(one, { department: 'platform' }, rule)).toBe(true);
  expect(matchesGroupRule(two, { department: 'sales' }, rule)).toBe(false);
  expect(matchesGroupRule(two, { department: 'sales' }, { ...rule, matchMode: 'any' })).toBe(true);
  expect(matchesGroupRule({ ...one, banned: 1 }, { department: 'platform' }, rule)).toBe(false);
  expect(matchesGroupRule(one, { department: 'platform' }, { ...rule, excludedUserIds: ['one'] })).toBe(false);
  expect(await previewGroupRule(env, rule)).toMatchObject({ matchedCount: 1, sampleUsers: [{ id: 'one', email: 'a@engineering.corp', name: 'A' }] });
});

test('reconcile adds matching members and removes only rule-granted memberships', async () => {
  const { db, env } = fixture();
  await ensureGroupRulesSchema(env);
  db.exec(`INSERT INTO directory_groups VALUES ('g','Engineering','','admin','now','now');
    INSERT INTO "user" VALUES ('auto','a@engineering.corp','Auto','employee',0),('manual','m@engineering.corp','Manual','employee',0),('banned','b@engineering.corp','Banned','employee',1),('excluded','e@engineering.corp','Excluded','employee',0);
    INSERT INTO directory_group_members VALUES ('g','manual','admin','now');
    INSERT INTO object_attributes VALUES ('user','auto','{"department":"platform"}',NULL,'now'),('user','manual','{"department":"platform"}',NULL,'now'),('user','banned','{"department":"platform"}',NULL,'now'),('user','excluded','{"department":"platform"}',NULL,'now');`);
  const draft: GroupRuleDraft = {
    conditions: [{ field: 'emailDomain', operator: 'eq', value: 'engineering.corp' }, { field: 'attr:department', operator: 'eq', value: 'platform' }],
    matchMode: 'all', targetGroupIds: ['g'], excludedUserIds: ['excluded'], removeWhenUnmatched: true,
  };
  await addRule(db, 'r', draft);
  expect(await reconcileGroupRules(env)).toEqual({ added: 1, removed: 0, evaluatedUsers: 4 });
  expect((await db.prepare('SELECT user_id,granted_by FROM directory_group_members ORDER BY user_id').all()).results).toEqual([
    { user_id: 'auto', granted_by: 'group-rule' }, { user_id: 'manual', granted_by: 'admin' },
  ]);
  await db.prepare("UPDATE object_attributes SET attributes = '{\"department\":\"sales\"}' WHERE object_id = 'auto'").run();
  await db.prepare("UPDATE directory_group_rules SET enabled = 0 WHERE id = 'r'").run();
  expect(await reconcileGroupRules(env, { ruleId: 'r' })).toEqual({ added: 0, removed: 1, evaluatedUsers: 4 });
  expect((await db.prepare('SELECT user_id,granted_by FROM directory_group_members ORDER BY user_id').all()).results).toEqual([
    { user_id: 'manual', granted_by: 'admin' },
  ]);
});
