import { describe, expect, test } from "bun:test";
import { mergeReviews, reviewCall } from "../../web/src/features/requests/reviews";
import { peopleOf, type AuditEvent } from "../../web/src/features/audit/types";
import type { AccessRequest, Requester } from "../../web/src/lib/access-requests";
import { accessLabel, countPending, dueState, groupByCampaign, withoutDecided, type CertificationItem, type ReviewInbox } from "../../web/src/lib/certifications";

const item = (id: string, campaignId: string): CertificationItem => ({
  id,
  campaignId,
  campaignName: campaignId,
  description: "",
  dueAt: "2030-01-10T00:00:00Z",
  userEmail: "a@example.com",
  userName: "A",
  entitlementKind: "group_member",
  entitlementRef: "0123456789abcdef",
});
const staged = { id: "s1", subject: "group:g1", requesterUserId: "u1", justification: "why", currentStage: 1, stageName: "Security", status: "pending" as const, grantedExpiresAt: null, createdAt: "2030-01-02", decidedAt: null, userName: "Una", userEmail: "una@example.com" };
const inbox: ReviewInbox = { items: [item("i1", "c1"), item("i2", "c2"), item("i3", "c1")], staged: { options: [{ name: "Finance", subject: "group:g1" }], mine: [], reviews: [staged] } };

describe("what waits for a reviewer", () => {
  test("the number falls as soon as something is decided", () => {
    expect(countPending(inbox)).toBe(4);
    const after = withoutDecided(inbox, new Set(["i1", "s1"]));
    expect(countPending(after)).toBe(2);
    expect(after.staged.options).toEqual(inbox.staged.options);
  });

  test("items stand under their own review, in the server's order", () => {
    expect(groupByCampaign(inbox.items).map((group) => [group.id, group.items.map((entry) => entry.id)])).toEqual([["c1", ["i1", "i3"]], ["c2", ["i2"]]]);
  });

  test("a group without a readable name is told by its id", () => {
    expect(accessLabel(inbox.items[0]!, new Map([["0123456789abcdef", "Finance"]]))).toBe("Finance 그룹 멤버");
    expect(accessLabel(inbox.items[0]!, new Map())).toContain("01234567");
  });

  test("days left are calendar days", () => {
    const now = new Date(2030, 0, 10, 23, 0);
    expect(dueState(new Date(2030, 0, 10, 23, 59).toISOString(), now)).toEqual({ text: "오늘 마감", tone: "soon" });
    expect(dueState(new Date(2030, 0, 11, 1, 0).toISOString(), now).text).toBe("내일 마감");
    expect(dueState(new Date(2030, 0, 20).toISOString(), now)).toEqual({ text: "10일 남음", tone: "normal" });
    expect(dueState(new Date(2030, 0, 10, 22, 0).toISOString(), now).tone).toBe("late");
  });
});

describe("approvals", () => {
  test("both kinds in one list, the longest waiting first, each decided at its own address", () => {
    const simple = { id: "r1", subject: "app:wiki", displayName: "Wiki", userId: "u2", justification: "", createdAt: "2030-01-03", requestedExpirySeconds: 3600, userName: null, userEmail: null } as AccessRequest & Requester;
    const merged = mergeReviews([simple], inbox.staged);
    expect(merged.map((review) => review.id)).toEqual(["s1", "r1"]);
    expect(merged.map((review) => review.requester)).toEqual(["Una", "삭제된 사용자"]);
    expect(merged[0]!.title).toBe("Finance");
    expect(merged[0]!.detail).toBe("2단계 · Security");
    expect(reviewCall(merged[0]!, "denied", " no ")).toEqual({ path: "/api/iga/staged-requests/s1/decide", body: { stageIndex: 1, decision: "deny", note: "no" } });
    expect(reviewCall(merged[1]!, "approved", " ")).toEqual({ path: "/api/access-requests/r1/review", body: { decision: "approved", note: undefined } });
    expect(mergeReviews([simple], undefined)).toHaveLength(1);
  });
});

test("the people in audit events, each once, without the deleted ones", () => {
  const event = (actor: string | null, target: string | null, named = true) =>
    ({ actor_user_id: actor, target_user_id: target, actor: actor && named ? { name: actor, email: `${actor}@example.com` } : null, target: target && named ? { name: target, email: `${target}@example.com` } : null }) as AuditEvent;
  expect(peopleOf([event("b", "a"), event("a", null), event("gone", null, false)]).map((person) => person.id)).toEqual(["a", "b"]);
});
