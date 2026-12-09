import { describe, expect, mock, test } from "bun:test";
import {
	BodyUsedError,
	CSRFError,
	FormStrategy,
	InvalidCredentialsError,
	InvalidRequestError,
	type StandardSchemaV1,
	FormValidationError,
} from "./form.js";

/** A tiny Standard Schema for tests: requires the listed string fields. */
function requireFields<const Keys extends string>(
	...keys: Keys[]
): StandardSchemaV1<unknown, Record<Keys, string>> {
	return {
		"~standard": {
			version: 1,
			vendor: "test",
			async validate(value) {
				let object = value as Record<string, unknown>;
				let issues = keys
					.filter((key) => typeof object[key] !== "string" || !object[key])
					.map((key) => ({ message: `${key} is required`, path: [key] }));
				if (issues.length > 0) return { issues };
				return {
					value: Object.fromEntries(
						keys.map((key) => [key, object[key]]),
					) as Record<Keys, string>,
				};
			},
		},
	};
}

describe(FormStrategy.name, () => {
	test("authenticates with form data and request", async () => {
		let strategy = new FormStrategy(async ({ form, request }) => {
			expect(request.url).toBe("https://example.com/login");
			return {
				username: form.get("username"),
				password: form.get("password"),
			};
		});

		let formData = new FormData();
		formData.set("username", "user");
		formData.set("password", "pass");

		let request = new Request("https://example.com/login", {
			method: "POST",
			body: formData,
		});

		await expect(strategy.authenticate(request)).resolves.toEqual({
			username: "user",
			password: "pass",
		});
	});

	test("throws BodyUsedError when the body was already consumed", async () => {
		let strategy = new FormStrategy(async () => ({ id: "1" }));

		let formData = new FormData();
		formData.set("username", "user");

		let request = new Request("https://example.com/login", {
			method: "POST",
			body: formData,
		});

		await request.formData();

		await expect(strategy.authenticate(request)).rejects.toBeInstanceOf(
			BodyUsedError,
		);
	});

	test("still works when the caller cloned the request first", async () => {
		let strategy = new FormStrategy(async ({ form }) => ({
			username: String(form.get("username")),
		}));

		let formData = new FormData();
		formData.set("username", "user");

		let request = new Request("https://example.com/login", {
			method: "POST",
			body: formData,
		});

		let peek = await request.clone().formData();
		expect(peek.get("username")).toBe("user");

		await expect(strategy.authenticate(request)).resolves.toEqual({
			username: "user",
		});
	});

	test.each([
		["a GET request", { method: "GET" }],
		[
			"a JSON body",
			{
				method: "POST",
				body: "{}",
				headers: { "Content-Type": "application/json" },
			},
		],
		["a text body", { method: "POST", body: "user=a" }],
		["no body", { method: "POST" }],
		[
			"a malformed multipart body",
			{
				method: "POST",
				body: "not multipart",
				headers: { "Content-Type": "multipart/form-data; boundary=x" },
			},
		],
	] satisfies [string, RequestInit][])(
		"throws InvalidRequestError for %s",
		async (_, init) => {
			let callback = mock(async () => ({ id: "1" }));
			let strategy = new FormStrategy(callback);
			let request = new Request("https://example.com/login", init);

			await expect(strategy.authenticate(request)).rejects.toBeInstanceOf(
				InvalidRequestError,
			);
			expect(callback).not.toHaveBeenCalled();
		},
	);

	test("accepts a urlencoded body with a charset", async () => {
		let strategy = new FormStrategy(async ({ form }) => form.get("user"));
		let request = new Request("https://example.com/login", {
			method: "POST",
			body: "user=a",
			headers: {
				"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
			},
		});

		await expect(strategy.authenticate(request)).resolves.toBe("a");
	});

	describe("Sec-Fetch-Site", () => {
		function submit(secFetchSite?: string) {
			let headers = new Headers();
			if (secFetchSite) headers.set("Sec-Fetch-Site", secFetchSite);
			return new Request("https://example.com/login", {
				method: "POST",
				body: new URLSearchParams({ user: "a" }),
				headers,
			});
		}

		test.each(["cross-site", "same-site", "same-origin", undefined])(
			"accepts %p by default",
			async (site) => {
				let strategy = new FormStrategy(async ({ form }) => form.get("user"));
				await expect(strategy.authenticate(submit(site))).resolves.toBe("a");
			},
		);

		test.each(["same-origin", "none", undefined])(
			"accepts %p with csrf: true",
			async (site) => {
				let strategy = new FormStrategy({ csrf: true }, async ({ form }) =>
					form.get("user"),
				);
				await expect(strategy.authenticate(submit(site))).resolves.toBe("a");
			},
		);

		test.each(["cross-site", "same-site"])(
			"rejects %p with csrf: true",
			async (site) => {
				let callback = mock(async () => "a");
				let strategy = new FormStrategy({ csrf: true }, callback);
				let error = await strategy
					.authenticate(submit(site))
					.catch((error: unknown) => error);
				expect(error).toBeInstanceOf(CSRFError);
				expect((error as CSRFError).secFetchSite).toBe(site);
				expect(callback).not.toHaveBeenCalled();
			},
		);

		test("accepts the values in csrf.allow", async () => {
			let strategy = new FormStrategy(
				{ csrf: { allow: ["same-origin", "same-site"] } },
				async ({ form }) => form.get("user"),
			);
			await expect(strategy.authenticate(submit("same-site"))).resolves.toBe(
				"a",
			);
			await expect(strategy.authenticate(submit("none"))).rejects.toThrow(
				CSRFError,
			);
		});

		test("csrf: false keeps the check off", async () => {
			let strategy = new FormStrategy({ csrf: false }, async ({ form }) =>
				form.get("user"),
			);
			await expect(strategy.authenticate(submit("cross-site"))).resolves.toBe(
				"a",
			);
		});
	});

	describe("schema", () => {
		function submit(body: Record<string, string> | URLSearchParams) {
			return new Request("https://example.com/login", {
				method: "POST",
				body: new URLSearchParams(body),
			});
		}

		test("passes the validated data to the callback", async () => {
			let strategy = new FormStrategy(
				{ schema: requireFields("email", "password") },
				async ({ data, form }) => {
					// The data is typed from the schema output.
					let email: string = data.email;
					expect(form.get("extra")).toBe("ignored");
					return { email, password: data.password };
				},
			);

			await expect(
				strategy.authenticate(
					submit({ email: "a@example.com", password: "p", extra: "ignored" }),
				),
			).resolves.toEqual({ email: "a@example.com", password: "p" });
		});

		test("throws FormValidationError with the issues", async () => {
			let callback = mock(async () => null);
			let strategy = new FormStrategy(
				{ schema: requireFields("email", "password") },
				callback,
			);

			let error = await strategy
				.authenticate(submit({ email: "a@example.com" }))
				.catch((error: unknown) => error);

			expect(error).toBeInstanceOf(FormValidationError);
			expect((error as FormValidationError).fieldErrors()).toEqual({
				password: ["password is required"],
			});
			expect(callback).not.toHaveBeenCalled();
		});

		test("repeated fields become arrays", async () => {
			let received: unknown;
			let schema: StandardSchemaV1<unknown, unknown> = {
				"~standard": {
					version: 1,
					vendor: "test",
					validate: (value) => {
						received = value;
						return { value };
					},
				},
			};
			let strategy = new FormStrategy({ schema }, async () => null);

			let body = new URLSearchParams([
				["role", "a"],
				["role", "b"],
				["name", "n"],
			]);
			await strategy.authenticate(submit(body));

			expect(received).toEqual({ role: ["a", "b"], name: "n" });
		});

		test("without a schema the callback has no data", async () => {
			let strategy = new FormStrategy(async (options) => {
				// @ts-expect-error - data only exists with a schema
				return options.data;
			});
			await expect(strategy.authenticate(submit({ a: "b" }))).resolves.toBe(
				undefined,
			);
		});
	});

	describe("consumeBody", () => {
		function submit() {
			return new Request("https://example.com/login", {
				method: "POST",
				body: new URLSearchParams({ user: "a" }),
			});
		}

		test("leaves the body readable by default", async () => {
			let strategy = new FormStrategy(async ({ form }) => form.get("user"));
			let request = submit();
			await expect(strategy.authenticate(request)).resolves.toBe("a");
			expect(request.bodyUsed).toBe(false);
		});

		test("reads the request itself when true", async () => {
			let strategy = new FormStrategy({ consumeBody: true }, async ({ form }) =>
				form.get("user"),
			);
			let request = submit();
			await expect(strategy.authenticate(request)).resolves.toBe("a");
			expect(request.bodyUsed).toBe(true);
		});
	});

	test("InvalidCredentialsError thrown by the callback reaches the caller", async () => {
		let strategy = new FormStrategy(async () => {
			throw new InvalidCredentialsError();
		});
		let request = new Request("https://example.com/login", {
			method: "POST",
			body: new URLSearchParams({ email: "a", password: "b" }),
		});

		let error = await strategy
			.authenticate(request)
			.catch((error: unknown) => error);

		expect(error).toBeInstanceOf(InvalidCredentialsError);
		expect((error as Error).message).toBe("Invalid credentials.");
	});
});
