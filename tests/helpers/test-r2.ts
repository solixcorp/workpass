/**
 * An in-memory stand-in for an R2 bucket: put/get/head/delete with
 * httpMetadata and customMetadata, switches that make one operation fail, and
 * a `list` that throws so a test notices any code that enumerates a bucket.
 */

export interface StoredObject {
  bytes: Uint8Array;
  httpMetadata: { contentType?: string };
  customMetadata: Record<string, string>;
}

export class TestR2 {
  objects = new Map<string, StoredObject>();
  failPut = false;
  failHead = false;
  failDelete = false;
  calls: string[] = [];

  async put(
    key: string,
    value: Uint8Array | ArrayBuffer | string,
    options?: { httpMetadata?: { contentType?: string }; customMetadata?: Record<string, string> },
  ) {
    this.calls.push(`put ${key}`);
    if (this.failPut) throw new Error("R2 put failed");
    const bytes = typeof value === "string" ? new TextEncoder().encode(value) : new Uint8Array(value);
    this.objects.set(key, {
      bytes: new Uint8Array(bytes),
      httpMetadata: { contentType: options?.httpMetadata?.contentType },
      customMetadata: { ...(options?.customMetadata ?? {}) },
    });
    return { key };
  }

  async get(key: string) {
    this.calls.push(`get ${key}`);
    const object = this.objects.get(key);
    if (!object) return null;
    return {
      key,
      body: new Blob([object.bytes]).stream(),
      httpMetadata: { ...object.httpMetadata },
      customMetadata: { ...object.customMetadata },
    };
  }

  async head(key: string) {
    this.calls.push(`head ${key}`);
    if (this.failHead) throw new Error("R2 head failed");
    const object = this.objects.get(key);
    if (!object) return null;
    return { key, httpMetadata: { ...object.httpMetadata }, customMetadata: { ...object.customMetadata } };
  }

  async delete(key: string | string[]) {
    this.calls.push(`delete ${Array.isArray(key) ? key.join(",") : key}`);
    if (this.failDelete) throw new Error("R2 delete failed");
    for (const one of Array.isArray(key) ? key : [key]) this.objects.delete(one);
  }

  async list(): Promise<never> {
    this.calls.push("list");
    throw new Error("The profile picture code must never list a bucket");
  }

  asBucket(): R2Bucket {
    return this as unknown as R2Bucket;
  }
}
