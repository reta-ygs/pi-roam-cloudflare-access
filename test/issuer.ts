import { createLocalJWKSet, exportJWK, generateKeyPair, type JWTPayload, SignJWT } from "jose";

export const env = {
	PI_CF_ACCESS_ORIGIN: "https://roam.example.test",
	PI_CF_ACCESS_TEAM: "roam-test",
	PI_CF_ACCESS_AUD: "1".repeat(64),
	PI_CF_ACCESS_GROUPS: JSON.stringify({ staff: "Staff", editors: "Staff" }),
};

export const issuer = "https://roam-test.cloudflareaccess.com";

export async function fixture() {
	const { publicKey, privateKey } = await generateKeyPair("RS256");
	const jwks = { keys: [{ ...(await exportJWK(publicKey)), kid: "test", alg: "RS256" }] };
	const sign = (claims: JWTPayload = {}) =>
		new SignJWT({
			type: "app",
			email: "one@example.test",
			sub: "person-one",
			iss: issuer,
			aud: [env.PI_CF_ACCESS_AUD],
			iat: Math.floor(Date.now() / 1000),
			exp: Math.floor(Date.now() / 1000) + 3600,
			...claims,
		})
			.setProtectedHeader({ alg: "RS256", kid: "test" })
			.sign(privateKey);
	return { sign, jwks, keys: createLocalJWKSet(jwks) };
}
