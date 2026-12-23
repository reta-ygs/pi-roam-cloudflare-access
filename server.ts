import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { contribute, defineFacet, SIGN_IN_STORAGE, type SignInId } from "@earendil-works/pi-roam/v1";
import { Http, type HttpResponse, PageHeadScripts } from "@earendil-works/pi-roam/v1/server";
import {
	RelayedIdentities,
	SIGN_IN_PREFIX,
	SignInFlow,
	SignInProviders,
	SignIns,
} from "@earendil-works/pi-roam/v1/server/sign-in";
import { settings, verifier } from "./access.ts";
import { access, provider } from "./plugin.ts";

const fingerprint = (jwt: string) => createHash("sha256").update(jwt).digest("hex");
const path = `${SIGN_IN_PREFIX}${provider}/login`;
const messages = access.messages({ en: { title: "Cloudflare Access" } });
const noStore = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" };
const denied: HttpResponse = { kind: "error", status: 403, headers: noStore };

function page(nonce: string): HttpResponse {
	return {
		kind: "html",
		headers: noStore,
		body: `<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloudflare Access · Pi Roam</title>
<main><h1>Pi Roam</h1><button id="login">Sign in with Cloudflare Access</button>
<p role="status"></p></main>
<script nonce="${nonce}">
const button = document.getElementById("login");
button.onclick = async () => {
  button.disabled = true;
  try {
    const response = await fetch(${JSON.stringify(path)}, {
      method: "POST", mode: "same-origin", redirect: "error", cache: "no-store",
      headers: { "X-Roam-Sign-In": "cloudflare-access" }
    });
    if (!response.ok) throw new Error();
    const { token } = await response.json();
    if (typeof token !== "string" || !token) throw new Error();
    localStorage.setItem(${JSON.stringify(SIGN_IN_STORAGE)}, token);
    location.replace("/");
  } catch {
    button.disabled = false;
    document.querySelector("[role=status]").textContent = "Sign-in failed. Refresh this page and try again.";
  }
};
</script></html>`,
	};
}

export default defineFacet((host) => {
	const config = settings(process.env);
	if (!config) return;
	const verify = verifier(config);
	contribute(host, access.id("login"), (self) => {
		const signIns = self.get(SignIns, {});
		const sessions = self.liveQuery(signIns.rows.ofProvider, { provider }, { first: 10000 });
		const deadlines = new Map<SignInId, number>();
		const identities = new Map<string, { subject: string; expires: number }>();
		self.onLive(async (ctx) => {
			while (!ctx.abortSignal?.aborted) {
				const now = Date.now();
				for (const [key, identity] of identities) {
					if (identity.expires <= now) identities.delete(key);
				}
				for (const [id, expires] of deadlines) {
					if (expires <= now) deadlines.delete(id);
				}
				for (const row of sessions.value.rows) {
					if (row.principal.kind !== "person" || deadlines.has(row.signIn)) continue;
					try {
						await signIns.revoke({ person: row.principal.person, signIn: row.signIn }, ctx);
					} catch {
						if (ctx.abortSignal?.aborted) return;
					}
				}
				await delay(5000, undefined, { signal: ctx.abortSignal }).catch(() => {});
			}
		});
		const host = new URL(config.origin).host;
		self.contribute(Http, {
			relays: [
				{
					name: provider,
					verify({ headers }) {
						if (
							headers.get("x-forwarded-host") !== host ||
							headers.get("x-forwarded-proto") !== "https" ||
							!headers.has("cf-access-jwt-assertion")
						)
							return;
						return { origin: config.origin };
					},
				},
			],
		});
		self.contribute(RelayedIdentities, {
			relay: provider,
			route: provider,
			leave: "/cdn-cgi/access/logout",
			identityOf(request) {
				const jwt = request.headers.get("cf-access-jwt-assertion");
				if (!jwt || request.path.startsWith("/_pi-roam/sign-in/") || request.path.startsWith("/_p4/sign-in/"))
					return;
				const identity = identities.get(fingerprint(jwt));
				if (!identity || identity.expires <= Date.now()) return;
				return { kind: "identity", provider, subject: identity.subject };
			},
			async joined() {},
		});
		self.contribute(PageHeadScripts, {
			when: "signedOut",
			source: `if (location.origin === ${JSON.stringify(config.origin)} && location.pathname === "/") location.replace(${JSON.stringify(path)});`,
		});
		self.contribute(SignInProviders, {
			name: provider,
			title: messages.message("title"),
			routes: {
				"GET /login": async (request) =>
					request.provenance.kind === "relayed" && request.provenance.relay === provider
						? page(request.nonce)
						: denied,
				"POST /login": async (request, ctx) => {
					const jwt = request.headers.get("cf-access-jwt-assertion");
					if (
						!jwt ||
						request.provenance.kind !== "relayed" ||
						request.provenance.relay !== provider ||
						request.origin !== config.origin ||
						request.headers.get("origin") !== config.origin ||
						request.headers.get("x-roam-sign-in") !== provider
					)
						return denied;
					const user = await verify(jwt).catch(() => null);
					if (!user) return denied;
					if (deadlines.size >= 10000 || sessions.value.more || sessions.value.rows.length >= 10000)
						return { kind: "error", status: 503, headers: noStore };
					const flow = await ctx.get(SignInFlow, {});
					const { expires, ...identity } = user;
					const done = await flow.complete(
						{
							...identity,
							provider,
							makes: "person",
							kind: "browser",
							label: "Cloudflare Access",
						},
						ctx,
					);
					if (done.kind !== "signed-in") return denied;
					const assertion = fingerprint(jwt);
					deadlines.set(done.issued.signIn, expires);
					identities.set(assertion, { subject: identity.subject, expires });
					return { kind: "json", value: { token: done.issued.token }, headers: noStore };
				},
			},
		});
	});
});
