import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { copyFile, cp, mkdir, mkdtemp, rm } from "node:fs/promises";
import { request } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import { env, fixture } from "./issuer.ts";

const origin = env.PI_CF_ACCESS_ORIGIN;
const host = new URL(origin).hostname;
const login = "/_pi-roam/sign-in/cloudflare-access/login";

test("real Pi Roam: Access sign-in, repeated login and expiry", async (t) => {
	const { sign, jwks } = await fixture();
	const home = await mkdtemp(join(tmpdir(), "roam-access-"));
	t.after(() => rm(home, { recursive: true, force: true }));
	const dir = join(home, "pi");
	const target = join(dir, "plugins", "cloudflare");
	await mkdir(target, { recursive: true });
	for (const file of ["plugin.json", "package.json", "README.md", "plugin.ts", "access.ts", "server.ts"])
		await copyFile(file, join(target, file));
	await cp(resolve("node_modules/jose"), join(target, "node_modules/jose"), { recursive: true });
	const listener = createServer().listen(0, "127.0.0.1");
	await once(listener, "listening");
	const address = listener.address();
	assert(address && typeof address !== "string");
	const port = address.port;
	await new Promise<void>((resolve) => listener.close(() => resolve()));
	const cli = process.env.ROAM_TEST_CLI ?? resolve("node_modules/@earendil-works/pi-roam/dist/pi-roam.js");
	const server = spawn(process.execPath, [cli, "server", "--dir", dir, "--port", String(port)], {
		cwd: home,
		env: {
			HOME: home,
			PATH: process.env.PATH,
			...env,
			TEST_JWKS: JSON.stringify(jwks),
			NODE_OPTIONS: `--import=${new URL("./jwks.mjs", import.meta.url).href}`,
		},
		stdio: ["ignore", "pipe", "pipe"],
	});
	for (const pipe of [server.stdout, server.stderr]) pipe.resume();
	t.after(async () => {
		if (server.exitCode === null && server.signalCode === null) {
			server.kill();
			await once(server, "exit");
		}
	});
	const jwt = await sign();
	const send = (path: string, method = "GET", headers: Record<string, string> = {}) =>
		new Promise<{ status: number | undefined; body: string; cache: string | undefined }>(
			(resolve, reject) => {
				request(
					{
						hostname: "127.0.0.1",
						port,
						path,
						method,
						headers: {
							host: `127.0.0.1:${port}`,
							"x-forwarded-host": host,
							"x-forwarded-proto": "https",
							"cf-access-jwt-assertion": jwt,
							...headers,
						},
					},
					(res) => {
						let body = "";
						res
							.setEncoding("utf8")
							.on("data", (chunk) => {
								body += chunk;
							})
							.on("end", () =>
								resolve({ status: res.statusCode, body, cache: res.headers["cache-control"] }),
							);
					},
				)
					.on("error", reject)
					.end();
			},
		);
	let page: Awaited<ReturnType<typeof send>> | undefined;
	for (let i = 0; i < 300 && server.exitCode === null; i++) {
		page = await send(login).catch(() => undefined);
		if (page?.status === 200) break;
		await wait(100);
	}
	assert.equal(page?.status, 200, "Pi Roam did not serve the login page");
	assert(page?.body.includes("Sign in with Cloudflare Access"));
	assert(page.cache?.includes("no-store"));
	const headers = { origin, "x-roam-sign-in": "cloudflare-access" };
	const post = async (jwt: string, extra = {}) =>
		send(login, "POST", { ...headers, "cf-access-jwt-assertion": jwt, ...extra });
	assert.equal(
		(
			await send(login, "POST", {
				...headers,
				"cf-access-jwt-assertion": "",
				"cf-access-authenticated-user-email": "one@example.test",
			})
		).status,
		403,
	);
	assert.equal((await post(await sign({ aud: "other" }))).status, 403);
	assert.notEqual((await post(await sign(), { origin: "https://other.example.test" })).status, 200);
	assert.equal((await post(await sign(), { "x-roam-sign-in": "" })).status, 403);
	const short = await sign({ custom: { groups: ["staff"] }, exp: Math.floor(Date.now() / 1000) + 4 });
	const first = await post(short);
	assert.equal(first.status, 200);
	assert(first.cache?.includes("no-store"));
	const db = new DatabaseSync(join(dir, "server", "store.sqlite"), { readOnly: true });
	t.after(() => db.close());
	const memberships = () =>
		db
			.prepare(`SELECT m.person FROM "pi.things.store:pi.things.group-members" m
    JOIN "pi.things.store:pi.things.groups" g ON m."group"=g."group" WHERE g.name='Staff'`)
			.all();
	const identities = () =>
		db
			.prepare(`SELECT person FROM "pi.sign-in.flow:pi.sign-in.identities"
    WHERE provider='cloudflare-access'`)
			.all();
	const original = identities();
	assert.equal(original.length, 1);
	assert.deepEqual(memberships(), original);
	const check = async (response: typeof first, assertion = jwt) =>
		(
			await send("/_pi-roam/signed-in", "GET", {
				"cf-access-jwt-assertion": assertion,
				authorization: `Bearer ${JSON.parse(response.body).token}`,
			})
		).status;
	assert.equal(await check(first, short), 200);
	assert.equal(await check(first), 401);
	const second = await post(jwt);
	assert.equal(second.status, 200);
	assert.equal(await check(second), 200);
	assert(first.body !== second.body);
	assert.deepEqual(identities(), original);
	assert.deepEqual(memberships(), []);
	const other = await sign({ sub: "another-user" });
	assert.equal((await post(other)).status, 200);
	assert.equal(identities().length, 2);
	assert.equal(await check(second, other), 401);
	assert.equal((await send(login, "GET", { "x-forwarded-host": "other.example.test" })).status, 403);
	assert.notEqual((await send(login, "GET", { host })).status, 200);
	await wait(10500);
	assert.equal(await check(first, short), 401);
	assert.equal(await check(first), 401);
	assert.equal(await check(second), 200);
});
