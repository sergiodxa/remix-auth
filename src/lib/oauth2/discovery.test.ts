import { describe, expect, mock, test } from "bun:test";
import { OAuth2DiscoveryError, fetchMetadata } from "./discovery.js";

function provider(metadata: Record<string, unknown>, status = 200) {
	return mock(async (_input: RequestInfo | URL, _init?: RequestInit) =>
		Response.json(metadata, { status }),
	);
}

const metadata = {
	issuer: "https://idp.example",
	authorization_endpoint: "https://idp.example/authorize",
	token_endpoint: "https://idp.example/token",
};

describe(fetchMetadata.name, () => {
	test("fetches the OpenID configuration of the issuer", async () => {
		let fetch = provider(metadata);
		let result = await fetchMetadata("https://idp.example", {
			fetch: fetch as unknown as typeof globalThis.fetch,
		});

		expect(String(fetch.mock.calls[0]![0])).toBe(
			"https://idp.example/.well-known/openid-configuration",
		);
		expect(result.issuer).toBe("https://idp.example");
		expect(result.token_endpoint).toBe("https://idp.example/token");
	});

	test("accepts the full metadata URL", async () => {
		let fetch = provider({ ...metadata, issuer: "https://idp.example/tenant" });
		await fetchMetadata(
			"https://idp.example/tenant/.well-known/openid-configuration",
			{ fetch: fetch as unknown as typeof globalThis.fetch },
		);
		expect(String(fetch.mock.calls[0]![0])).toBe(
			"https://idp.example/tenant/.well-known/openid-configuration",
		);
	});

	test("rejects metadata for a different issuer", async () => {
		let fetch = provider({ ...metadata, issuer: "https://evil.example" });
		await expect(
			fetchMetadata("https://idp.example", {
				fetch: fetch as unknown as typeof globalThis.fetch,
			}),
		).rejects.toThrow(OAuth2DiscoveryError);
	});

	test("rejects metadata without an issuer", async () => {
		let { issuer: _, ...rest } = metadata;
		let fetch = provider(rest);
		await expect(
			fetchMetadata("https://idp.example", {
				fetch: fetch as unknown as typeof globalThis.fetch,
			}),
		).rejects.toThrow("missing issuer");
	});

	test("rejects plain http endpoints", async () => {
		let fetch = provider({
			...metadata,
			token_endpoint: "http://idp.example/token",
		});
		await expect(
			fetchMetadata("https://idp.example", {
				fetch: fetch as unknown as typeof globalThis.fetch,
			}),
		).rejects.toThrow("must use https");
	});

	test("rejects a plain http metadata URL", async () => {
		await expect(fetchMetadata("http://idp.example")).rejects.toThrow(
			"must use https",
		);
	});

	test("allows http on localhost", async () => {
		let fetch = provider({
			issuer: "http://localhost:8080",
			authorization_endpoint: "http://localhost:8080/authorize",
			token_endpoint: "http://localhost:8080/token",
		});
		let result = await fetchMetadata("http://localhost:8080", {
			fetch: fetch as unknown as typeof globalThis.fetch,
		});
		expect(result.issuer).toBe("http://localhost:8080");
	});

	test("throws when the provider doesn't answer with 200", async () => {
		let fetch = provider({}, 404);
		await expect(
			fetchMetadata("https://idp.example", {
				fetch: fetch as unknown as typeof globalThis.fetch,
			}),
		).rejects.toThrow(OAuth2DiscoveryError);
	});

	test("falls back to RFC 8414 metadata", async () => {
		let fetch = mock(async (input: RequestInfo | URL) => {
			if (String(input).includes("openid-configuration")) {
				return new Response(null, { status: 404 });
			}
			return Response.json({
				...metadata,
				issuer: "https://idp.example/tenant",
			});
		});

		let result = await fetchMetadata("https://idp.example/tenant", {
			fetch: fetch as unknown as typeof globalThis.fetch,
		});

		expect(fetch.mock.calls.map(([input]) => String(input))).toEqual([
			"https://idp.example/tenant/.well-known/openid-configuration",
			"https://idp.example/.well-known/oauth-authorization-server/tenant",
		]);
		expect(result.issuer).toBe("https://idp.example/tenant");
	});

	test("tries the RFC 8414 form of openid-configuration last", async () => {
		let fetch = mock(
			async (_input: RequestInfo | URL) => new Response(null, { status: 404 }),
		);

		await expect(
			fetchMetadata("https://idp.example/tenant", {
				fetch: fetch as unknown as typeof globalThis.fetch,
			}),
		).rejects.toThrow(OAuth2DiscoveryError);

		expect(fetch.mock.calls.map(([input]) => String(input))).toEqual([
			"https://idp.example/tenant/.well-known/openid-configuration",
			"https://idp.example/.well-known/oauth-authorization-server/tenant",
			"https://idp.example/.well-known/openid-configuration/tenant",
		]);
	});

	test("derives the issuer from an RFC 8414 metadata URL", async () => {
		let fetch = provider({ ...metadata, issuer: "https://idp.example/tenant" });

		let result = await fetchMetadata(
			"https://idp.example/.well-known/oauth-authorization-server/tenant",
			{ fetch: fetch as unknown as typeof globalThis.fetch },
		);

		expect(result.issuer).toBe("https://idp.example/tenant");
	});
});
