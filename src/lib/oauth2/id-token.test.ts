import { describe, expect, test } from "bun:test";
import { fakeJWT } from "../../test/jwt.js";
import {
	IDTokenValidationError,
	parseIDTokenClaims,
	validateIDTokenClaims,
} from "./id-token.js";

const now = 1_700_000_000;

const claims = {
	iss: "https://idp.example",
	sub: "user",
	aud: "client",
	exp: now + 60,
	iat: now,
	nonce: "n",
};

const options = {
	clientId: "client",
	issuer: "https://idp.example",
	nonce: "n",
	now,
};

describe(validateIDTokenClaims.name, () => {
	test("returns the claims of a valid ID token", () => {
		expect(validateIDTokenClaims(fakeJWT(claims), options)).toEqual(claims);
	});

	test.each([
		["a different issuer", { iss: "https://evil.example" }],
		["another audience", { aud: "other" }],
		["several audiences without azp", { aud: ["client", "other"] }],
		["an azp for another client", { azp: "other" }],
		["an expired token", { exp: now - 1 }],
		["an iat in the future", { iat: now + 120 }],
		["a different nonce", { nonce: "other" }],
		["no nonce", { nonce: undefined }],
		["no sub", { sub: undefined }],
	])("rejects %s", (_, overrides) => {
		let token = fakeJWT({ ...claims, ...overrides });
		expect(() => validateIDTokenClaims(token, options)).toThrow(
			IDTokenValidationError,
		);
	});

	test("accepts several audiences with a matching azp", () => {
		let token = fakeJWT({ ...claims, aud: ["client", "api"], azp: "client" });
		expect(validateIDTokenClaims(token, options).azp).toBe("client");
	});

	test("allows clock skew within the tolerance", () => {
		let token = fakeJWT({ ...claims, exp: now - 10 });
		expect(() =>
			validateIDTokenClaims(token, { ...options, clockTolerance: 30 }),
		).not.toThrow();
	});

	test("skips the issuer and nonce checks when they're not given", () => {
		let token = fakeJWT({
			...claims,
			iss: "https://any.example",
			nonce: undefined,
		});
		expect(() =>
			validateIDTokenClaims(token, { clientId: "client", now }),
		).not.toThrow();
	});

	test("rejects a malformed token", () => {
		expect(() => validateIDTokenClaims("not-a-jwt", options)).toThrow(
			IDTokenValidationError,
		);
	});
});

describe(parseIDTokenClaims.name, () => {
	test("keeps the standard and extra claims", () => {
		let payload = { ...claims, amr: ["pwd"], auth_time: now, email: "a@b.c" };
		expect(parseIDTokenClaims(payload)).toEqual(payload);
	});

	test.each([
		["a numeric sub", { sub: 1 }],
		["an aud that isn't a string or list of strings", { aud: [1] }],
		["a string exp", { exp: "soon" }],
		["no iat", { iat: undefined }],
		["a numeric nonce", { nonce: 1 }],
		["an amr that isn't a list of strings", { amr: "pwd" }],
		["a string auth_time", { auth_time: "now" }],
	])("rejects %s", (_, overrides) => {
		expect(() => parseIDTokenClaims({ ...claims, ...overrides })).toThrow(
			IDTokenValidationError,
		);
	});
});
