import { createRemoteJWKSet, type JWTVerifyGetKey, jwtVerify } from "jose";

export interface Settings {
	ownerOnly: boolean;
	origin: string;
	issuer: string;
	audience: string;
	groups: ReadonlyMap<string, string>;
}

function text(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= 200 &&
		value.trim() === value &&
		!/\p{Cc}/u.test(value)
	);
}

export function settings(env: NodeJS.ProcessEnv): Settings | undefined {
	const {
		PI_CF_ACCESS_TEAM: team,
		PI_CF_ACCESS_AUD: audience,
		PI_CF_ACCESS_ORIGIN: origin,
		PI_CF_ACCESS_GROUPS: mapping,
		PI_CF_ACCESS_MODE: mode,
	} = env;
	if ([team, audience, origin, mapping, mode].every((value) => value === undefined)) return;
	if (mode !== undefined && mode !== "owner" && mode !== "people")
		throw new Error("Invalid PI_CF_ACCESS_MODE");
	if (mode === "owner" && mapping !== undefined) throw new Error("Owner mode does not manage groups");
	if (!team || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(team))
		throw new Error("Invalid PI_CF_ACCESS_TEAM");
	if (!audience || !/^[a-f0-9]{64}$/.test(audience)) throw new Error("Invalid PI_CF_ACCESS_AUD");
	if (
		!origin ||
		!/^https:\/\/[a-z0-9.-]+$/.test(origin) ||
		!URL.canParse(origin) ||
		new URL(origin).origin !== origin ||
		!origin.includes(".") ||
		origin.endsWith(".")
	)
		throw new Error("Invalid PI_CF_ACCESS_ORIGIN");
	const groups = new Map<string, string>();
	const entries: unknown = JSON.parse(mapping ?? "{}");
	if (!entries || typeof entries !== "object" || Array.isArray(entries))
		throw new Error("Invalid PI_CF_ACCESS_GROUPS");
	for (const [claim, group] of Object.entries(entries)) {
		if (!text(claim) || !text(group)) throw new Error("Invalid PI_CF_ACCESS_GROUPS entry");
		groups.set(claim, group);
	}
	return {
		ownerOnly: mode === "owner",
		origin,
		issuer: `https://${team}.cloudflareaccess.com`,
		audience,
		groups,
	};
}

function memberships(custom: unknown, mapping: Settings["groups"]): string[] {
	if (!mapping.size || custom === undefined) return [];
	if (!custom || typeof custom !== "object" || Array.isArray(custom))
		throw new Error("Invalid custom claims");
	if (!("groups" in custom)) return [];
	const { groups } = custom;
	if (!Array.isArray(groups) || !groups.every(text)) throw new Error("Invalid group claims");
	return Array.from(new Set(groups.flatMap((key) => mapping.get(key) ?? [])));
}

export function verifier(
	config: Settings,
	keys: JWTVerifyGetKey = createRemoteJWKSet(new URL("/cdn-cgi/access/certs", config.issuer), {
		timeoutDuration: 5000,
		cooldownDuration: 30000,
	}),
) {
	return async (assertion: string) => {
		if (assertion.length > 32768 || assertion.includes(",")) throw new Error("Invalid assertion");
		const { payload } = await jwtVerify(assertion, keys, {
			algorithms: ["RS256"],
			issuer: config.issuer,
			audience: config.audience,
			requiredClaims: ["sub", "email", "exp", "iat", "type"],
		});
		const { sub, email, exp, iat } = payload;
		if (
			payload.type !== "app" ||
			payload.common_name !== undefined ||
			payload.service_token_id !== undefined ||
			!text(sub) ||
			!text(email) ||
			!/^[^@\s]+@[^@\s]+$/.test(email) ||
			!exp ||
			!iat ||
			iat <= 0 ||
			!Number.isSafeInteger(exp) ||
			!Number.isSafeInteger(iat) ||
			iat > Date.now() / 1000 ||
			exp <= iat
		)
			throw new Error("Not a user application token");
		return {
			subject: JSON.stringify([config.issuer, config.audience, sub]),
			name: email,
			groups: memberships(payload.custom, config.groups),
			expires: Math.min(exp * 1000, Date.now() + 8 * 60 * 60 * 1000),
		};
	};
}
