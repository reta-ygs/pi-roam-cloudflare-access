import { strict as assert } from "node:assert";
import { test } from "node:test";
import { settings, verifier } from "../access.ts";
import { env, fixture } from "./issuer.ts";

const config = settings(env);
assert(config);
const { keys, sign } = await fixture();
const verify = verifier(config, keys);

test("missing configuration disables the provider; partial or unsafe configuration fails", () => {
	assert.equal(settings({}), undefined);
	for (const invalid of [
		{ PI_CF_ACCESS_TEAM: "" },
		{ PI_CF_ACCESS_TEAM: "example.com/path" },
		{ PI_CF_ACCESS_ORIGIN: "http://roam.example.test" },
		{ PI_CF_ACCESS_ORIGIN: "https://roam.example.test/path" },
		{ PI_CF_ACCESS_ORIGIN: "https://user@roam.example.test" },
		{ PI_CF_ACCESS_AUD: "invalid" },
		{ PI_CF_ACCESS_GROUPS: "[]" },
		{ PI_CF_ACCESS_GROUPS: '{"staff":""}' },
	])
		assert.throws(() => settings({ ...env, ...invalid }));
	assert.throws(() => settings({ PI_CF_ACCESS_TEAM: "partial" }));
});

test("identity is namespaced and independent of the display email", async () => {
	const first = await verify(await sign());
	assert.equal(first.name, "one@example.test");
	const renamed = await verify(await sign({ email: "renamed@example.test" }));
	assert.equal(first.subject, renamed.subject);
	const other = await verify(await sign({ sub: "different" }));
	assert.notEqual(first.subject, other.subject);
	const audience = "2".repeat(64);
	const moved = await verifier({ ...config, audience }, keys)(await sign({ aud: audience }));
	assert.notEqual(first.subject, moved.subject);
});

test("only mapped custom groups count, deduplicated and replaced on login", async () => {
	const user = await verify(await sign({ custom: { groups: ["staff", "editors", "admin", "constructor"] } }));
	assert.deepEqual(user.groups, ["Staff"]);
	assert.deepEqual((await verify(await sign({ groups: ["staff"] }))).groups, []);
	assert.deepEqual((await verify(await sign({ custom: {} }))).groups, []);
	await assert.rejects(verify(await sign({ custom: { groups: "staff" } })));
});

test("invalid signatures, claims and non-human tokens are rejected", async () => {
	const now = Math.floor(Date.now() / 1000);
	for (const invalid of [
		{ iss: "https://other.cloudflareaccess.com" },
		{ aud: ["other"] },
		{ exp: now - 10 },
		{ exp: undefined },
		{ nbf: now + 600 },
		{ iat: now + 600 },
		{ iat: undefined },
		{ sub: "" },
		{ email: undefined },
		{ email: "not-an-email" },
		{ type: "org" },
		{ common_name: "service" },
		{ service_token_id: "service" },
	])
		await assert.rejects(verify(await sign(invalid)));
	await assert.rejects(verify(await (await fixture()).sign()));
	const valid = await sign();
	await assert.rejects(verify(`${valid}, ${valid}`));
	await assert.rejects(verify("not.a.token"));
});

test("a long-lived application token does not create a long-lived deadline", async () => {
	const user = await verify(await sign({ exp: Math.floor(Date.now() / 1000) + 86400 }));
	assert(user.expires <= Date.now() + 8 * 3600_000);
});
