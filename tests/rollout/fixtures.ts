import type { Snapshot } from "../../scripts/rollout/types";

export function baseSnapshot(): Snapshot {
  return {
    format: 1,
    takenAt: "2026-12-18T14:00:00.000Z",
    commit: "9751052",
    dirty: false,
    account: { names: ["Solix Corporation"], idSuffixes: ["8b0d74"], authType: "OAuth Token" },
    secrets: ["AUTH_SECRET", "MIGRATION_TOKEN", "SAML_IDP_SIGNING_CERTIFICATE"],
    active: {
      deploymentId: "dep-1",
      deployedAt: "2026-11-20T02:05:56Z",
      author: "ops@example.test",
      versionId: "e36c9ddf-094d-49c0-a920-3ca2c7d6b2a0",
      versionNumber: 29,
      uploadedAt: "2026-11-20T02:05:54Z",
      versions: [{ versionId: "e36c9ddf-094d-49c0-a920-3ca2c7d6b2a0", percentage: 100 }],
      plainTextVars: { AUTH_BASE_URL: "https://auth.example.test", ENABLE_MIGRATIONS: "false" },
      bindings: [
        { name: "DB", type: "d1", detail: { database_id: "16a9f10f" } },
        { name: "AUDIT_BACKUP", type: "r2_bucket", detail: { bucket_name: "audit" } },
        { name: "AUTH_SECRET", type: "secret_text", detail: {} },
      ],
      runtime: { compatibilityDate: "2026-11-09", compatibilityFlags: ["nodejs_als"], placement: "aws:ap-northeast-2", assets: "abc" },
    },
    rollbackTargets: [{ id: "d985ef6a", number: 28, createdAt: "2026-11-20T02:01:42Z" }],
    d1: { name: "internal-auth", id: "16a9f10f", sizeBytes: 3801088, numTables: 3, bookmark: "0000026b-x", bookmarkReadAt: "2026-12-18T14:00:00Z" },
    schema: {
      tables: { user: ["id", "email"], audit_events: ["id", "event_type"], session: ["id", "token"] },
      indexes: { audit_events_target_idx: "audit_events" },
      triggers: { user_guard: "user" },
    },
    rows: { user: 5, audit_events: 3262, session: 12 },
    buckets: [{ name: "audit", binding: "AUDIT_BACKUP", exists: true }],
    probes: [
      { path: "/", status: 200 },
      { path: "/health", status: 200 },
      { path: "/.well-known/openid-configuration", status: 200 },
      { path: "/saml/metadata", status: 200, entityId: "https://auth.example.test/saml/metadata", certificates: ["aa11"] },
    ],
  };
}
