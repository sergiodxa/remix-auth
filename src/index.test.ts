import { describe, test, expect } from "bun:test";
import { Authenticator, UnknownStrategyError } from "./index.js";
import { Strategy } from "./strategy.js";
import { FormStrategy } from "./strategies/form.js";
import { OAuth2Strategy } from "./strategies/oauth2.js";

class LoginStrategy<SessionData> extends Strategy<
	SessionData,
	LoginStrategy.CallbackOptions
> {
	async authenticate(
		request: Request,
		usernameField: string,
		passwordField = "password",
	): Promise<SessionData> {
		let formData = await request.formData();
		return await this.callback({
			form: formData,
			fields: {
				username: usernameField,
				password: passwordField,
			},
		});
	}
}

namespace LoginStrategy {
	export interface CallbackOptions {
		form: FormData;
		fields: { username: string; password: string };
	}
}

describe(Authenticator, () => {
	const auth = new Authenticator({
		strategies: {
			form: new FormStrategy(async ({ form }) => {
				let username = form.get("username") as string;
				let password = form.get("password") as string;

				if (username && password) return { userId: "124", username };
				throw new Error("Invalid signup data");
			}),

			login: new LoginStrategy(async ({ form, fields }) => {
				let username = form.get(fields.username) as string;
				let password = form.get(fields.password) as string;

				if (username && password) return { userId: "124" };
				throw new Error("Invalid signup data");
			}),

			oauth2: new OAuth2Strategy(
				{
					clientId: "your-client-id",
					clientSecret: "your-client-secret",
					redirectURI: "https://your-app.com/auth/callback",
					tokenEndpoint: "https://provider.com/oauth/token",
					authorizationEndpoint: "https://provider.com/oauth/authorize",
				},
				async ({ tokens }) => tokens.accessToken(),
			),
		},
	});

	test("authenticate without options", async () => {
		let formData = new FormData();
		formData.append("username", "user");
		formData.append("password", "pass");

		let request = new Request("https://example.com/form", {
			method: "POST",
			body: formData,
		});

		let sessionData = await auth.authenticate("form", request);

		expect(sessionData).toEqual({ userId: "124", username: "user" });
	});

	test("authenticate with REQUIRED options", async () => {
		let formData = new FormData();
		formData.append("user", "user");
		formData.append("password", "pass");

		let request = new Request("https://example.com/login", {
			method: "POST",
			body: formData,
		});

		let sessionData = await auth.authenticate("login", request, "user");

		expect(sessionData).toEqual({ userId: "124" });
	});

	test("access strategies", () => {
		expect(auth.strategies.form).toBeInstanceOf(FormStrategy);
		expect(auth.strategies.login).toBeInstanceOf(LoginStrategy);
		expect(auth.strategies.oauth2).toBeInstanceOf(OAuth2Strategy);
	});

	test.each(["missing", "__proto__", "toString", "constructor"])(
		"throws UnknownStrategyError for %p",
		async (name) => {
			let request = new Request("https://example.com/auth");
			let error = await auth
				// @ts-expect-error - testing a name that isn't registered
				.authenticate(name, request)
				.catch((error: unknown) => error);
			expect(error).toBeInstanceOf(UnknownStrategyError);
			expect((error as UnknownStrategyError).strategy).toBe(name);
		},
	);

	test("does not freeze the caller's strategies object", () => {
		let strategies = { form: new FormStrategy(async () => ({ id: "1" })) };
		new Authenticator({ strategies });
		expect(Object.isFrozen(strategies)).toBe(false);
	});
});
