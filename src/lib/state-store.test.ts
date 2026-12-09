import { describe, expect, test } from "bun:test";
import { Cookie } from "@remix-run/headers";
import {
	StateStore,
	type CodeVerifier,
	type State,
	isCodeVerifier,
	isState,
} from "./state-store.js";

const UUID = "11111111-1111-4111-8111-111111111111";

function storeWith(state: string, verifier: string) {
	let store = new StateStore();
	store.set(state as State, verifier as CodeVerifier);
	return store;
}

function requestWith(cookie: Cookie) {
	return new Request("https://example.com/callback", {
		headers: { cookie: cookie.toString() },
	});
}

describe(StateStore.name, () => {
	test("emits a host-only cookie by default", () => {
		let header = storeWith(
			"state",
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		).toSetCookie();

		expect(header.name).toMatch(
			/^__Host-oauth2:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
		);
		expect(header.secure).toBe(true);
		expect(header.httpOnly).toBe(true);
		expect(header.path).toBe("/");
		expect(header.sameSite).toBe("Lax");
		expect(header.domain).toBeUndefined();
		expect(header.maxAge).toBe(300);
		expect(header.toString()).not.toContain("Domain=");
	});

	test("does not prefix a name that already uses __Host-", () => {
		let header = storeWith(
			"state",
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		).toSetCookie("__Host-custom", {
			domain: "example.com",
			secure: false,
			path: "/auth",
		});

		expect(header.name).toMatch(/^__Host-custom:[0-9a-f-]{36}$/);
		expect(header.secure).toBe(true);
		expect(header.path).toBe("/");
		expect(header.domain).toBeUndefined();
	});

	test("skips the host prefix when secure is disabled", () => {
		let header = storeWith(
			"state",
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		).toSetCookie("oauth2", {
			secure: false,
		});

		expect(header.name).toMatch(/^oauth2:[0-9a-f-]{36}$/);
		expect(header.secure).toBe(false);
		expect(header.toString()).not.toContain("Secure");
	});

	test("skips the host prefix when a domain is set", () => {
		let header = storeWith(
			"state",
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		).toSetCookie("oauth2", {
			domain: "example.com",
		});

		expect(header.name).toMatch(/^oauth2:[0-9a-f-]{36}$/);
		expect(header.domain).toBe("example.com");
		expect(header.secure).toBe(true);
	});

	test("reads only an exact host cookie name by default", () => {
		let value = storeWith(
			"kept",
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		).toString();
		let other = storeWith("dropped", "nope").toString();
		let cookie = new Cookie();
		cookie.set(`__Host-oauth2:${UUID}`, value);
		cookie.set(`oauth2:${UUID}`, other);
		cookie.set("oauth2", other);
		cookie.set("oauth2-planted", other);
		cookie.set(`__Host-oauth2-${UUID}`, other);
		cookie.set(`__Host-oauth2:${UUID}:extra`, other);
		cookie.set("__Host-oauth2:not-a-uuid", other);
		cookie.set(`__host-oauth2:${UUID}`, other);

		let loaded = StateStore.fromRequest(requestWith(cookie));

		expect(loaded.get("kept" as State)).toBe(
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		);
		expect(loaded.has("dropped" as State)).toBe(false);
	});

	test("reads every matching cookie", () => {
		let first = storeWith(
			"one",
			"v1-0123456789abcdefghijklmnopqrstuvwxyzABCDEF",
		).toSetCookie();
		let second = storeWith(
			"two",
			"v2-0123456789abcdefghijklmnopqrstuvwxyzABCDEF",
		).toSetCookie();
		let cookie = new Cookie();
		cookie.set(first.name as string, first.value as string);
		cookie.set(second.name as string, second.value as string);

		let loaded = StateStore.fromRequest(requestWith(cookie));

		expect(loaded.get("one" as State)).toBe(
			"v1-0123456789abcdefghijklmnopqrstuvwxyzABCDEF",
		);
		expect(loaded.get("two" as State)).toBe(
			"v2-0123456789abcdefghijklmnopqrstuvwxyzABCDEF",
		);
	});

	test("matches a custom name literally", () => {
		let cookie = new Cookie();
		cookie.set(
			`__Host-auth.session:${UUID}`,
			storeWith(
				"kept",
				"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
			).toString(),
		);
		cookie.set(
			`__Host-authXsession:${UUID}`,
			storeWith("dropped", "nope").toString(),
		);

		let loaded = StateStore.fromRequest(requestWith(cookie), "auth.session");

		expect(loaded.get("kept" as State)).toBe(
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		);
		expect(loaded.has("dropped" as State)).toBe(false);
	});

	test("with secure disabled, reads the unprefixed uuid name only", () => {
		let cookie = new Cookie();
		cookie.set(
			`oauth2:${UUID}`,
			storeWith(
				"kept",
				"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
			).toString(),
		);
		cookie.set("oauth2", storeWith("bare", "nope").toString());
		cookie.set("oauth2-planted", storeWith("prefix", "nope").toString());
		cookie.set(`__Host-oauth2:${UUID}`, storeWith("host", "nope").toString());

		let loaded = StateStore.fromRequest(requestWith(cookie), "oauth2", {
			secure: false,
		});

		expect(loaded.get("kept" as State)).toBe(
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		);
		expect(loaded.has("bare" as State)).toBe(false);
		expect(loaded.has("prefix" as State)).toBe(false);
		expect(loaded.has("host" as State)).toBe(false);
	});

	test("has() with an empty string does not match any state", () => {
		let store = storeWith(
			"state",
			"verifier-0123456789abcdefghijklmnopqrstuvwxyz",
		);
		expect(store.has("" as State)).toBe(false);
		expect(store.has()).toBe(true);
	});
});

describe("brand guards", () => {
	test("isState accepts visible ASCII and rejects empty or control characters", () => {
		expect(isState("abc-123_~.")).toBe(true);
		expect(isState("")).toBe(false);
		expect(isState("a\nb")).toBe(false);
		expect(isState("é")).toBe(false);
	});

	test("isCodeVerifier follows RFC 7636", () => {
		expect(isCodeVerifier("a".repeat(43))).toBe(true);
		expect(isCodeVerifier("a".repeat(128))).toBe(true);
		expect(isCodeVerifier("a".repeat(42))).toBe(false);
		expect(isCodeVerifier("a".repeat(129))).toBe(false);
		expect(isCodeVerifier(`${"a".repeat(42)}+`)).toBe(false);
	});

	test("the store skips cookie entries that aren't a state and code verifier", () => {
		let store = new StateStore(
			new URLSearchParams({ kept: "v".repeat(43), short: "too-short" }),
		);
		expect(store.has("kept" as State)).toBe(true);
		expect(store.has("short" as State)).toBe(false);
	});
});
