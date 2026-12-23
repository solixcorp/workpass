import { describe, expect, test } from "bun:test";
import { ApiError } from "../../web/src/lib/api";
import { appSubject, nameProblem, orderCampaigns, prepareCampaign, prepareWorkflow, refusalText, type Campaign, type WorkflowDraft } from "../../web/src/lib/governance";

const draft: WorkflowDraft = {
  name: " Finance ",
  subject: "group:g1",
  hours: "8",
  stages: [
    { key: "a", name: " Lead ", users: ["u1", "u2"], groups: [], approvals: "2" },
    { key: "b", name: "Security", users: [], groups: ["g2"], approvals: "3" },
  ],
  chatops: "none",
  webhook: "",
  secret: "",
};
const problemWith = (patch: Partial<WorkflowDraft>) => prepareWorkflow({ ...draft, ...patch }).error;

describe("approval lines", () => {
  test("the order on screen is the order sent", () => {
    expect(prepareWorkflow(draft)).toEqual({
      error: null,
      body: {
        name: "Finance",
        subject: "group:g1",
        grantedTtlSeconds: 28_800,
        stages: [
          { stageIndex: 0, name: "Lead", reviewerUserIds: ["u1", "u2"], reviewerGroupIds: [], minApprovals: 2 },
          { stageIndex: 1, name: "Security", reviewerUserIds: [], reviewerGroupIds: ["g2"], minApprovals: 3 },
        ],
      },
    });
  });

  test("a step that could never be passed is refused by its number", () => {
    expect(problemWith({ stages: [draft.stages[1]!, { ...draft.stages[0]!, approvals: "3" }] })).toStartWith("2단계");
    expect(problemWith({ stages: [{ ...draft.stages[0]!, users: [] }] })).toStartWith("1단계");
    // How many a group holds is not known here.
    expect(problemWith({ stages: [{ ...draft.stages[1]!, approvals: "9" }] })).toBeNull();
  });

  test("other missing or impossible values", () => {
    expect(problemWith({ name: " " })).toContain("이름");
    expect(problemWith({ subject: "" })).toContain("고르세요");
    for (const hours of ["", "0", "1.5", "721"]) expect(problemWith({ hours })).toContain("사용 기간");
    expect(problemWith({ chatops: "slack", webhook: "http://a.example", secret: "x".repeat(32) })).toContain("https://");
    expect(problemWith({ chatops: "slack", webhook: "https://a.example/x", secret: "short" })).toContain("32바이트");
  });

  test("an app that signs people in is opened by its protocol's subject", () => {
    expect(appSubject({ slug: "wiki", protocol: "oidc", binding: "client-1" })).toBe("oidc:client-1");
    expect(appSubject({ slug: "wiki", protocol: "bookmark", binding: null })).toBe("app:wiki");
  });
});

describe("access reviews", () => {
  const review = { name: "Q4", description: "", scopeType: "group" as const, scopeTargetId: "g1", reviewerUserId: "u1", dueOn: "2030-01-10" };

  test("due at the end of the chosen day, today included", () => {
    const today = prepareCampaign(review, new Date("2030-01-10T10:00:00"));
    expect(today.error === null && today.body.dueAt).toBe(new Date("2030-01-10T23:59:59").toISOString());
    expect(prepareCampaign(review, new Date("2030-01-11T00:00:00")).error).toContain("마감일");
    expect(prepareCampaign({ ...review, dueOn: "" }).error).toContain("마감일");
    expect(prepareCampaign({ ...review, reviewerUserId: "" }).error).toContain("사람");
  });

  test("the open ones first, the earliest due on top", () => {
    const campaign = (id: string, status: Campaign["status"], dueAt: string, completedAt: string | null) => ({ id, status, dueAt, completedAt, createdAt: "2029-01-01" }) as Campaign;
    const list = [campaign("old", "completed", "2029-02-01", "2029-02-01"), campaign("later", "active", "2030-03-01", null), campaign("new", "completed", "2029-03-01", "2029-03-01"), campaign("soon", "active", "2030-02-01", null)];
    expect(orderCampaigns(list).map((entry) => entry.id)).toEqual(["soon", "later", "new", "old"]);
  });
});

test("English refusals are put in words; unknown ones never reach the screen", () => {
  expect(refusalText(new ApiError(409, "Access workflow name or subject already exists", null), "x")).toContain("결재선이 이미");
  expect(refusalText(new ApiError(500, "Internal error", null), "저장하지 못했어요.")).toBe("저장하지 못했어요.");
  expect(refusalText(new ApiError(400, "값이 잘못됐어요.", null), "x")).toBe("값이 잘못됐어요.");
  expect(refusalText(new Error("값"), "x")).toBe("x");
});

test("a rule or policy name the server would refuse", () => {
  for (const name of ["it-approvers", " a.b_c "]) expect(nameProblem(name)).toBeNull();
  for (const name of ["", "two words", "정책", "x".repeat(65)]) expect(nameProblem(name)).toContain("영문");
});
