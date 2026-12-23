import { Hono, type Context } from "hono";
import { createAuth } from "../auth/config";
import type { Env } from "../env";
import { requireAdministrator, requireSameOrigin } from "../security/authorization";
import { userIsActive } from "../security/issuance-guard";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import {
  completeCertificationCampaign, createCertificationCampaign, decideCertificationItem,
  listCertificationCampaigns, listCertificationReviews,
} from "./certifications";
import {
  createApprovalWorkflow, createStagedRequest, decideChatOpsCallback, decideStagedRequest,
  IgaError, listApprovalWorkflows, listStagedRequests, objectValue, setApprovalWorkflowEnabled,
} from "./multi-stage-and-chatops";
import { ensureIgaSchema } from "./schema";

type IgaContext = Context<{ Bindings: Env }>;
type Operation = (context: IgaContext, userId: string) => Promise<Response>;

async function bodyBytes(context: IgaContext): Promise<Uint8Array> {
  const body = context.req.raw.body;
  const buffer = new Uint8Array(64 * 1024);
  if (!body) return buffer.subarray(0, 0);
  const reader = body.getReader();
  let length = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) return buffer.subarray(0, length);
      if (length + chunk.value.length > buffer.length) {
        await reader.cancel();
        throw new IgaError("Request body is too large", 400);
      }
      buffer.set(chunk.value, length);
      length += chunk.value.length;
    }
  } finally {
    reader.releaseLock();
  }
}

async function input(context: IgaContext): Promise<Record<string, unknown>> {
  const body = await bodyBytes(context);
  try {
    return objectValue(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body)));
  } catch {
    throw new IgaError("Invalid JSON body", 400);
  }
}

function route(operation: (context: IgaContext) => Promise<Response>) {
  return async (context: IgaContext): Promise<Response> => {
    context.header("Cache-Control", "no-store");
    try {
      return await operation(context);
    } catch (error) {
      if (error instanceof IgaError) return context.json({ error: error.message }, error.status);
      console.error("IGA operation failed", { route: context.req.routePath, name: error instanceof Error ? error.name : "UnknownError" });
      return context.json({ error: "The governance operation failed" }, 500);
    }
  };
}

function adminRoute(operation: Operation) {
  return route(async (context) => {
    const admin = await requireAdministrator(context);
    if (admin instanceof Response) return admin;
    await ensureIgaSchema(context.env);
    return operation(context, admin.userId);
  });
}

function userRoute(operation: Operation) {
  return route(async (context) => {
    if (context.req.method !== "GET") {
      const rejected = requireSameOrigin(context);
      if (rejected) return rejected;
    }
    const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
    if (!session || !await userIsActive(context.env, session.user.id)) return context.json({ error: "Unauthorized" }, 401);
    const rejected = await enforceAuthenticatedSessionGeoBinding(context.env, context.req.raw, session);
    if (rejected) return rejected;
    await ensureIgaSchema(context.env);
    return operation(context, session.user.id);
  });
}

function param(context: IgaContext, key: string): string {
  const value = context.req.param(key);
  if (!value || value.length > 128) throw new IgaError("Invalid resource ID", 400);
  return value;
}

export const igaAdminRoutes = new Hono<{ Bindings: Env }>();

igaAdminRoutes.get("/iga/workflows", adminRoute(async (c) => c.json({ workflows: await listApprovalWorkflows(c.env) })));
igaAdminRoutes.post("/iga/workflows", adminRoute(async (c, userId) => {
  return c.json({ workflow: await createApprovalWorkflow(c.env, await input(c), userId) }, 201);
}));
igaAdminRoutes.patch("/iga/workflows/:id", adminRoute(async (c) => {
  await setApprovalWorkflowEnabled(c.env, param(c, "id"), (await input(c)).enabled);
  return c.json({ updated: true });
}));

igaAdminRoutes.get("/iga/certifications", adminRoute(async (c) => c.json({ campaigns: await listCertificationCampaigns(c.env) })));
igaAdminRoutes.post("/iga/certifications", adminRoute(async (c, userId) => {
  return c.json({ campaign: await createCertificationCampaign(c.env, await input(c), userId) }, 201);
}));
igaAdminRoutes.post("/iga/certifications/:id/complete", adminRoute(async (c) => {
  await completeCertificationCampaign(c.env, param(c, "id"));
  return c.json({ completed: true });
}));

export const igaUserRoutes = new Hono<{ Bindings: Env }>();

igaUserRoutes.get("/api/iga/staged-requests", userRoute(async (c, userId) => c.json(await listStagedRequests(c.env, userId))));
igaUserRoutes.post("/api/iga/staged-requests", userRoute(async (c, userId) => {
  return c.json({ request: await createStagedRequest(c.env, await input(c), userId) }, 201);
}));
igaUserRoutes.post("/api/iga/staged-requests/:id/decide", userRoute(async (c, userId) => {
  return c.json({ request: await decideStagedRequest(c.env, param(c, "id"), userId, await input(c)) });
}));
igaUserRoutes.post("/api/iga/chatops/callback", route(async (c) => {
  const body = await bodyBytes(c);
  await ensureIgaSchema(c.env);
  return c.json({ request: await decideChatOpsCallback(c.env, c.req.raw.headers, body) });
}));

igaUserRoutes.get("/api/iga/certifications", userRoute(async (c, userId) => {
  return c.json({ items: await listCertificationReviews(c.env, userId) });
}));
igaUserRoutes.post("/api/iga/certifications/:campaignId/items/:itemId/decide", userRoute(async (c, userId) => {
  const campaignId = param(c, "campaignId");
  const reviewer = await c.env.DB.prepare("SELECT reviewer_user_id FROM access_certification_campaigns WHERE id = ?")
    .bind(campaignId).first<{ reviewer_user_id: string }>();
  if (!reviewer) return c.json({ error: "Campaign not found" }, 404);
  const administrator = reviewer.reviewer_user_id !== userId;
  if (administrator) {
    const admin = await requireAdministrator(c);
    if (admin instanceof Response) return admin;
    if (admin.userId !== userId) return c.json({ error: "Forbidden" }, 403);
  }
  return decideCertificationItem(c.env, campaignId, param(c, "itemId"), { userId, administrator }, await input(c));
}));
