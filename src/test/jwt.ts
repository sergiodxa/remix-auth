/** Test helper: build a compact JWT with an arbitrary (unchecked) signature. */
export function fakeJWT(
	payload: Record<string, unknown>,
	header: Record<string, unknown> = { alg: "RS256", typ: "JWT" },
) {
	return [header, payload]
		.map((part) => base64url(JSON.stringify(part)))
		.concat("c2lnbmF0dXJl")
		.join(".");
}

function base64url(value: string) {
	return btoa(value)
		.replaceAll("+", "-")
		.replaceAll("/", "_")
		.replaceAll("=", "");
}
