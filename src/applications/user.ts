/**
 * User-facing launch surface: the applications visible to the acting user.
 * Reads are session-gated and not audited, matching the other user reads.
 */

import { Hono } from "hono";
import { createAuth, oidcIssuer } from "../auth/config";
import type { Env } from "../env";
import { getApplication, listVisibleApplications, subjectPolicy } from "./store";
import { iconDisplayPath } from "./icons";
import { evaluateAppAccess, loadAppAccessPolicy } from "../access/policies";
import { externalOrganizationAllows } from "../accounts/external-access";
import { getEnabledSwaApplicationByOrigin } from "../swa/applications";
import { recordAppActivity } from "./activity-store";
import { gateAppOpening, sessionSatisfiesAppMfa } from "../access/app-opening";
import { appMfaChallenge } from "../security/step-up";

export const applicationUserRoutes = new Hono<{ Bindings: Env }>();

applicationUserRoutes.use("/api/applications*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

applicationUserRoutes.get("/api/applications", async (context) => {
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);
  const applications = await listVisibleApplications(context.env, session.user.id);
  return context.json({
    applications: await Promise.all(applications.map(async (application) => {
      const swaOrigin = application.protocol === "swa" ? application.binding : null;
      let swaApplicationId: string | undefined;
      let launchInitiatesLogin = application.protocol === "oidc" && application.slug !== "workpass-dashboard" && Boolean(application.launchUrl);
      let launchUrl = application.launchUrl;
      if (launchInitiatesLogin && launchUrl) {
        const url = new URL(launchUrl);
        url.searchParams.set("iss", oidcIssuer(context.env));
        launchUrl = url.toString();
      } else if (application.protocol === "bookmark" && launchUrl) {
        launchUrl = `/api/applications/${encodeURIComponent(application.slug)}/open`;
      } else if (application.protocol === "saml" && !launchUrl) {
        launchUrl = `${new URL(context.env.AUTH_BASE_URL).origin}/saml/login/${encodeURIComponent(application.slug)}`;
        launchInitiatesLogin = true;
      } else if (swaOrigin && launchUrl) {
        launchUrl = `${new URL(context.env.AUTH_BASE_URL).origin}/api/swa/launch/${encodeURIComponent(application.slug)}`;
        launchInitiatesLogin = true;
        const subject = `swa:${swaOrigin}`;
        const policy = await loadAppAccessPolicy(context.env, subject);
        if (policy ? (await evaluateAppAccess(context.env, policy, session.user.id)).allowed
          : await externalOrganizationAllows(context.env, session.user.id, subject)) {
          swaApplicationId = (await getEnabledSwaApplicationByOrigin(context.env, swaOrigin))?.id;
        }
      }
      return {
        slug: application.slug,
        name: application.name,
        description: application.description,
        protocol: application.protocol,
        launchUrl,
        ...(swaOrigin ? { swaOrigin } : {}),
        ...(swaApplicationId ? { swaApplicationId } : {}),
        launchInitiatesLogin,
        categoryGroup: application.categoryGroup,
        icon: iconDisplayPath(application),
      };
    })),
  });
});

applicationUserRoutes.get("/api/applications/:slug/open", async (context) => {
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "로그인이 필요해요." }, 401);
  const slug = context.req.param("slug");
  const app = await getApplication(context.env, slug);
  if (!app?.enabled || app.hideFromDashboard || app.protocol !== "bookmark" || !app.launchUrl) return context.notFound();
  const destination = URL.parse(app.launchUrl);
  if (!destination || destination.protocol !== "https:" || destination.username || destination.password) return context.notFound();
  const subject = `app:${slug}`;
  const policy = await loadAppAccessPolicy(context.env, subject) ?? subjectPolicy(slug);
  const { allowed } = await evaluateAppAccess(context.env, policy, session.user.id);
  if (allowed && !await sessionSatisfiesAppMfa(context.env, session, subject, policy, context.req.raw)) {
    return await gateAppOpening(context.env, context.req.raw, session, subject, { required: true })
      ?? appMfaChallenge(context.env, session.user.id, policy.mfaMethods ?? [], session.session.token);
  }
  if (context.req.method === "GET" && !["cross-site", "same-site"].includes(context.req.header("sec-fetch-site") ?? "")) {
    recordAppActivity(context.env, { userId: session.user.id, subject: `app:${app.id}`, kind: "opening", method: "bookmark",
      ...(allowed ? {} : { reason: "app-policy-denied" }) });
  }
  if (!allowed) return context.json({ error: "이 앱을 열 수 없어요." }, 403);
  context.header("Referrer-Policy", "no-referrer");
  return context.redirect(destination.href, 302);
});
