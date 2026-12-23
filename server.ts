import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { contribute, defineFacet, SIGN_IN_STORAGE, type SignInId } from "@earendil-works/pi-roam/v1";
import {
	Http,
	type HttpResponse,
	hashToken,
	matchesHash,
	newToken,
	PageHeadScripts,
	People,
	ServerCommands,
} from "@earendil-works/pi-roam/v1/server";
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
const noStore = { "Cache-Control": "no-store", "Referrer-Policy": "same-origin" };
const denied: HttpResponse = { kind: "error", status: 403, headers: noStore };

function page(nonce: string, ownerOnly: boolean): HttpResponse {
	return {
		kind: "html",
		headers: noStore,
		body: `<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloudflare Access · Pi Roam</title>
<main><h1>Pi Roam</h1>
${ownerOnly ? '<p><label>Owner pairing code (first sign-in only) <input type="password" id="pair" autocomplete="off"></label></p>' : ""}
<button id="login">Sign in with Cloudflare Access</button>
<p role="status"></p></main>
<script nonce="${nonce}">
const button = document.getElementById("login");
button.onclick = async () => {
  button.disabled = true;
  try {
    const response = await fetch(${JSON.stringify(path)}, {
      method: "POST", mode: "same-origin", redirect: "error", cache: "no-store",
      headers: { "X-Roam-Sign-In": "cloudflare-access", "Content-Type": "application/json" },
      body: JSON.stringify({ code: document.getElementById("pair")?.value.trim() })
    });
    if (!response.ok) throw new Error();
    const { token } = await response.json();
    if (typeof token !== "string" || !token) throw new Error();
    localStorage.setItem(${JSON.stringify(SIGN_IN_STORAGE)}, token);
    const target = sessionStorage.getItem("cloudflare-access.return");
    sessionStorage.removeItem("cloudflare-access.return");
    const url = new URL(target || "/", location.origin);
    location.replace(url.origin === location.origin && url.pathname.startsWith("/w/") ? url.href : "/");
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
		const flow = self.get(SignInFlow, {});
		const people = self.get(People, {});
		let pending: { hash: string; expires: number } | undefined;
		let pairing = false;
		if (config.ownerOnly) {
			self.contribute(ServerCommands, {
				name: "cloudflare-owner-code",
				async run(ctx) {
					const rows = await flow.identities.ofProvider.page({ provider }, 1, ctx);
					if (rows.items.length || pairing) return null;
					const code = newToken();
					pending = { hash: hashToken(code), expires: Date.now() + 600000 };
					return code;
				},
			});
		}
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
			source: `if (location.origin === ${JSON.stringify(config.origin)} && (location.pathname === "/" || location.pathname.startsWith("/w/"))) {
					sessionStorage.setItem("cloudflare-access.return", location.href);
					location.replace(${JSON.stringify(path)});
				}`,
		});
		self.contribute(SignInProviders, {
			name: provider,
			title: messages.message("title"),
			routes: {
				"GET /login": async (request) =>
					request.provenance.kind === "relayed" && request.provenance.relay === provider
						? page(request.nonce, config.ownerOnly)
						: denied,
				"POST /login": async (request, ctx) => {
					const jwt = request.headers.get("cf-access-jwt-assertion");
					if (
						!jwt ||
						request.provenance.kind !== "relayed" ||
						request.provenance.relay !== provider ||
						request.origin !== config.origin ||
						request.headers.get("origin") !== config.origin ||
						request.headers.get("x-roam-sign-in") !== "cloudflare-access"
					)
						return denied;
					const user = await verify(jwt).catch(() => null);
					if (!user) return denied;
					if (deadlines.size >= 10000 || sessions.value.more || sessions.value.rows.length >= 10000)
						return { kind: "error", status: 503, headers: noStore };
					const { expires, ...identity } = user;
					if (config.ownerOnly) {
						const owner = await people.owner({}, ctx);
						const { items, next } = await flow.identities.ofProvider.page({ provider }, 2, ctx);
						if (items.length === 0) {
							const body = await request.json(1024).catch(() => null);
							if (
								!body ||
								typeof body !== "object" ||
								!("code" in body) ||
								typeof body.code !== "string" ||
								!pending ||
								pairing ||
								pending.expires <= Date.now() ||
								!matchesHash(body.code, pending.hash)
							)
								return denied;
							pairing = true;
							pending = undefined;
							try {
								const current = await flow.identities.ofProvider.page({ provider }, 1, ctx);
								if (current.items.length) return denied;
								await flow.identify({ provider, subject: identity.subject, person: owner.person }, ctx);
							} finally {
								pairing = false;
							}
						} else if (
							items.length !== 1 ||
							next !== undefined ||
							items[0].subject !== identity.subject ||
							items[0].person !== owner.person
						)
							return denied;
					}
					const done = await flow.complete(
						{
							name: identity.name,
							subject: identity.subject,
							provider,
							...(config.ownerOnly ? {} : { groups: identity.groups }),
							makes: config.ownerOnly ? "none" : "person",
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
