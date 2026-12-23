globalThis.fetch = async (input) => {
	if (String(input) !== "https://roam-test.cloudflareaccess.com/cdn-cgi/access/certs")
		throw new Error("Unexpected fetch during test");
	return Response.json(JSON.parse(process.env.TEST_JWKS));
};
