import type { Env } from "../env";
import { ENROLL_GATE_TTL_MS, enrollGateState } from "../mfa/second-factor";
import { credentialRecords } from "../auth/opaque-names";

export const impersonatedProfileWrite = () => Response.json({
  error: "다른 사용자로 접속한 동안에는 이 정보를 바꿀 수 없어요.", reason: "impersonation_not_allowed",
}, { status: 403 });

export async function requireFreshProfileProof(env: Env, me: { userId: string; sessionToken: string }): Promise<Response | null> {
  try {
    const state = await enrollGateState(env, { user: { id: me.userId }, session: { token: me.sessionToken } });
    if (state.passwordOk && (state.secondMode === "email" || state.secondOk)) return null;
    if (!await env.DB.prepare("SELECT 1 FROM opaque_credential_records WHERE user_id = ?").bind(me.userId).first()) {
      const passkey = await env.DB.prepare(`SELECT 1 FROM session_mfa_method_proofs
        WHERE session_token = ? AND user_id = ? AND method = 'passkey' AND verified_at >= ?`)
        .bind(me.sessionToken, me.userId, Date.now() - ENROLL_GATE_TTL_MS).first();
      if (passkey) return null;
    }
    return verificationRequired();
  } catch {
    return Response.json({ error: "확인 상태를 불러오지 못했어요. 잠시 후 다시 시도하세요.", reason: "verification_unavailable" }, { status: 503 });
  }
}

const verificationRequired = () =>
  Response.json({ error: "계정 정보를 바꾸려면 본인 확인이 필요해요.", reason: "verification_required", code: "verification_required" }, { status: 403 });

/**
 * A new sign-in name keeps the password only with an OPAQUE record of its own,
 * which only a client holding the password can make (src/auth/opaque-names.ts).
 * Unless the account has no password or `name` has its record already, the
 * session's password proof is spent and its next one registers `name`. A
 * session that proved the password after asking and still sent no record (an
 * older client) goes ahead; the name then gets its record at a later sign-in.
 */
export async function requireNameRecord(env: Env, me: { userId: string; sessionToken: string }, name: string): Promise<Response | null> {
  try {
    if (!await lacksRecord(env, me.userId, name)) return null;
    const gate = await env.DB.prepare(`SELECT password_at AS passwordAt, sign_in_name AS name, sign_in_name_at AS at
      FROM mfa_enroll_gates WHERE session_token = ? AND user_id = ?`).bind(me.sessionToken, me.userId)
      .first<{ passwordAt: number | null; name: string | null; at: number | null }>();
    if (gate?.name === name && gate.at && gate.passwordAt && gate.passwordAt >= gate.at && Date.now() - gate.at <= ENROLL_GATE_TTL_MS) return null;
    await rememberName(env, me, name, true);
    return verificationRequired();
  } catch {
    return Response.json({ error: "확인 상태를 불러오지 못했어요. 잠시 후 다시 시도하세요.", reason: "verification_unavailable" }, { status: 503 });
  }
}

/** The password is about to be asked for anyway: let that proof also register `name`. */
export async function awaitNameRecord(env: Env, me: { userId: string; sessionToken: string }, name: string): Promise<void> {
  if (await lacksRecord(env, me.userId, name)) await rememberName(env, me, name, false);
}

async function lacksRecord(env: Env, userId: string, name: string): Promise<boolean> {
  const records = await credentialRecords(env, userId);
  return records.some((record) => record.primary) && !records.some((record) => record.identity === name);
}

/** The name the session's next password proof registers; `spend` also ends the proof it has. */
async function rememberName(env: Env, me: { userId: string; sessionToken: string }, name: string, spend: boolean): Promise<void> {
  await env.DB.prepare(`INSERT INTO mfa_enroll_gates (session_token, user_id, sign_in_name, sign_in_name_at) VALUES (?, ?, ?, ?)
    ON CONFLICT (session_token) DO UPDATE SET ${spend ? "password_at = NULL, " : ""}sign_in_name = excluded.sign_in_name, sign_in_name_at = excluded.sign_in_name_at
    WHERE mfa_enroll_gates.user_id = excluded.user_id`).bind(me.sessionToken, me.userId, name, Date.now()).run();
}
