import { describe, expect, test } from "bun:test";
import { canAccessAdminSurface } from "../../src/security/delegated-rbac";
import { canCallAdminApi, canChangeUser, isSuperAdmin } from "../../web/src/lib/admin-roles";

type Session = Parameters<typeof isSuperAdmin>[0];
const session = (role: string) => ({ user: { role } }) as unknown as Session;

describe("what an administrator role may do", () => {
  test("the screens follow the same rules as the server", async () => {
    // Every administrator path the server and the web app name, with an id in place of each parameter.
    const found = new Set<string>();
    for (const dir of ["src", "web/src"]) {
      for await (const file of new Bun.Glob("**/*.{ts,tsx}").scan(new URL(`../../${dir}`, import.meta.url).pathname)) {
        const text = await Bun.file(new URL(`../../${dir}/${file}`, import.meta.url)).text();
        for (const [path] of text.matchAll(/\/api\/admin\/[\w\-/:]+/g)) found.add(path.replace(/:\w+/g, "x1").replace(/\/$/, ""));
        for (const [, path] of text.matchAll(/\.(?:get|post|put|patch|delete)\(\s*["'`](\/[\w\-/:]+)/g)) if (!path!.startsWith("/api")) found.add(`/api/admin${path!.replace(/:\w+/g, "x1")}`);
      }
    }
    for (const tail of ["activation-link", "unban", "ban", "mfa/totp", "mfa/x/y", "sessions", "sessions/a", "sessions/a/b", "attributes"]) found.add(`/api/admin/users/x1/${tail}`);
    expect(found.size).toBeGreaterThan(150);
    for (const role of ["user", "auditor", "helpdesk", "app_admin", "user,helpdesk,app_admin", "user,auditor", "admin", ""]) {
      for (const method of ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) {
        for (const path of [...found, "/api/admin", "/api/admin/applicationsx", "/api/admin/swa"]) {
          const roles = role.split(",").filter(Boolean);
          if (canCallAdminApi(session(role), method, path) !== canAccessAdminSurface(roles, method, path)) throw new Error(`${role} ${method} ${path}`);
        }
      }
    }
  });

  test("an app administrator handles the logout addresses, the other roles do not", () => {
    for (const method of ["GET", "POST", "DELETE"]) {
      expect(canCallAdminApi(session("user,app_admin"), method, "/api/admin/oidc-logout-approvals")).toBeTrue();
      for (const role of ["user,auditor", "user,helpdesk", "user"]) expect(canCallAdminApi(session(role), method, "/api/admin/oidc-logout-approvals")).toBeFalse();
    }
  });

  test("a delegated administrator leaves other administrators alone", () => {
    for (const role of ["admin", "user,auditor", "helpdesk", "user, app_admin"]) {
      expect(canChangeUser(session("user,helpdesk"), { role })).toBeFalse();
      expect(canChangeUser(session("admin"), { role })).toBeTrue();
    }
    for (const role of ["user", "", null, undefined]) expect(canChangeUser(session("user,helpdesk"), { role })).toBeTrue();
  });
});
