import type { SchemaShape } from "./schema";

export interface Binding {
  name: string;
  type: string;
  /** Non-secret facts of the binding (bucket name, database id, ...). Never a value. */
  detail: Record<string, string>;
}

export interface Probe {
  path: string;
  status: number | null;
  error?: string;
  /** /saml/metadata only */
  entityId?: string | null;
  /** SHA-256 (hex) of each certificate's DER, /saml/metadata only */
  certificates?: string[];
}

export interface BucketInfo {
  name: string;
  binding: string | null;
  /** null: could not be determined (see error) */
  exists: boolean | null;
  error?: string;
}

export interface ActiveVersion {
  deploymentId: string;
  deployedAt: string;
  author: string | null;
  versionId: string;
  versionNumber: number | null;
  uploadedAt: string | null;
  /** version ids of the deployment with their traffic share; more than one means a gradual rollout */
  versions: Array<{ versionId: string; percentage: number }>;
  plainTextVars: Record<string, string>;
  bindings: Binding[];
  runtime: {
    compatibilityDate: string | null;
    compatibilityFlags: string[];
    placement: string | null;
    /** SHA-256 of the assets configuration, if any */
    assets: string | null;
  };
}

export interface RollbackTarget {
  id: string;
  number: number | null;
  createdAt: string | null;
}

export interface Snapshot {
  format: 1;
  takenAt: string;
  commit: string;
  dirty: boolean;
  account: { names: string[]; idSuffixes: string[]; authType: string };
  /** names only */
  secrets: string[];
  active: ActiveVersion;
  /** deployable versions other than the active one, newest first */
  rollbackTargets: RollbackTarget[];
  d1: {
    name: string;
    id: string;
    sizeBytes: number | null;
    numTables: number | null;
    bookmark: string | null;
    bookmarkReadAt: string | null;
  };
  schema: SchemaShape;
  /** row count per table */
  rows: Record<string, number>;
  buckets: BucketInfo[];
  probes: Probe[];
}
