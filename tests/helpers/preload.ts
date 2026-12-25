/**
 * Loaded before every test file (bunfig.toml).
 *
 * Requests built by the tests carry no User-Agent, and a sign-in from a client
 * that does not say what it is gets refused (src/security/unidentified-client.ts).
 * So that the suite does not have to name a browser in every request, that one
 * check is off for an env that does not mention LOGIN_BLOCK_UNIDENTIFIED_CLIENT.
 * The deployed default stays on; tests/security/unidentified-client.test.ts and
 * any test that sets the variable run it as production does.
 */
import worker from "../../src/index";

const fetch = worker.fetch;
worker.fetch = (request, env, context) => {
  if (env && typeof env === "object" && !Object.hasOwn(env, "LOGIN_BLOCK_UNIDENTIFIED_CLIENT")) {
    env.LOGIN_BLOCK_UNIDENTIFIED_CLIENT = "off";
  }
  // Sign-ins in tests must not send their addresses to the outside IP information service (src/network/ip-intel.ts).
  if (env && typeof env === "object" && !Object.hasOwn(env, "NETWORK_IP_LOOKUP")) env.NETWORK_IP_LOOKUP = "off";
  return fetch.call(worker, request, env, context);
};
