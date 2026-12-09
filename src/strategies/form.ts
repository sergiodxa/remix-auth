import type { StandardSchemaV1 } from "../lib/standard-schema.js";
import { Strategy } from "../strategy.js";

export type { StandardSchemaV1 };

/**
 * A strategy for authenticating users based on form data submitted in a
 * request.
 *
 * @template SessionData - The type of data to be stored in the session upon successful authentication.
 * @template Schema - The Standard Schema that validates the form, if any.
 * @extends Strategy
 */
export class FormStrategy<
	SessionData,
	Schema extends StandardSchemaV1 = never,
> extends Strategy<SessionData, FormStrategy.CallbackOptions<Schema>> {
	protected options: FormStrategy.ConstructorOptions<Schema>;

	/**
	 * @param callback Receives the form data and returns the session data
	 */
	constructor(
		callback: Strategy.CallbackFunction<
			SessionData,
			FormStrategy.CallbackOptions<Schema>
		>,
	);
	/**
	 * @param options Options for the strategy, such as CSRF protection or a
	 * schema to validate the form with
	 * @param callback Receives the form data and returns the session data
	 */
	constructor(
		options: FormStrategy.ConstructorOptions<Schema>,
		callback: Strategy.CallbackFunction<
			SessionData,
			FormStrategy.CallbackOptions<Schema>
		>,
	);
	constructor(
		...args:
			| [
					callback: Strategy.CallbackFunction<
						SessionData,
						FormStrategy.CallbackOptions<Schema>
					>,
			  ]
			| [
					options: FormStrategy.ConstructorOptions<Schema>,
					callback: Strategy.CallbackFunction<
						SessionData,
						FormStrategy.CallbackOptions<Schema>
					>,
			  ]
	) {
		if (args.length === 1) {
			super(args[0]);
			this.options = {};
		} else {
			super(args[1]);
			this.options = args[0];
		}
	}

	/**
	 * Validate the form with the configured schema. The form is turned into
	 * an object first, with an array for fields that appear more than once.
	 */
	protected async validate(form: FormData): Promise<unknown> {
		let schema = this.options.schema;
		if (!schema) return undefined;

		let result = await schema["~standard"].validate(formToObject(form));
		if (result.issues) throw new FormValidationError(result.issues);
		return result.value;
	}

	/**
	 * Throw a CSRFError when the browser says the request came from a site
	 * that is not allowed.
	 */
	protected checkSecFetchSite(request: Request) {
		let { csrf = false } = this.options;
		if (csrf === false) return;
		let site = request.headers.get("Sec-Fetch-Site");
		if (site === null) return;
		let allowed =
			(csrf === true ? undefined : csrf.allow) ?? DEFAULT_ALLOWED_SITES;
		if (!isSecFetchSite(site) || !allowed.includes(site)) {
			throw new CSRFError(site);
		}
	}

	/**
	 * This method handles the specific authentication flow for the strategy.
	 * It extracts the necessary information from the request, validates it,
	 * and calls the callback function to authenticate the user.
	 *
	 * @param request - The incoming request to authenticate
	 * @returns A promise that resolves to the authenticated session data
	 * @throws {BodyUsedError} If the request body was already consumed
	 * @throws {InvalidRequestError} If the request is not a form submission
	 * @throws {CSRFError} If the browser says the request came from another site
	 * @throws {FormValidationError} If the form doesn't match the schema
	 * @throws Appropriate error if authentication fails
	 */
	override async authenticate(request: Request): Promise<SessionData> {
		this.checkSecFetchSite(request);
		if (request.bodyUsed) throw new BodyUsedError();
		let form = await readForm(
			this.options.consumeBody ? request : request.clone(),
		);
		let data = await this.validate(form);
		// CallbackOptions<Schema> is a conditional type (no `data` without a
		// schema), which TypeScript can't resolve while Schema is generic, so
		// this is the one place the shape is asserted. `validate` guarantees
		// `data` is the schema's output, or undefined when there's no schema.
		return await this.callback({
			form,
			request,
			data,
		} as FormStrategy.CallbackOptions<Schema>);
	}
}

/**
 * The `Sec-Fetch-Site` values accepted when the check is on and `allow` is not
 * set: requests from your own
 * origin, and requests the user started directly (`none`, e.g. a bookmark).
 */
const DEFAULT_ALLOWED_SITES: FormStrategy.SecFetchSite[] = [
	"same-origin",
	"none",
];

const SEC_FETCH_SITES: readonly string[] = [
	"same-origin",
	"same-site",
	"cross-site",
	"none",
] satisfies FormStrategy.SecFetchSite[];

function isSecFetchSite(value: string): value is FormStrategy.SecFetchSite {
	return SEC_FETCH_SITES.includes(value);
}

const FORM_CONTENT_TYPES = [
	"application/x-www-form-urlencoded",
	"multipart/form-data",
];

/**
 * Read the form data of a request, or throw InvalidRequestError if it isn't
 * a form submission with a valid body.
 */
async function readForm(request: Request): Promise<FormData> {
	if (request.method === "GET" || request.method === "HEAD") {
		throw new InvalidRequestError(
			`FormStrategy expects a form submission, got a ${request.method} request.`,
		);
	}

	let contentType = request.headers.get("Content-Type") ?? "";
	let [essence = ""] = contentType.split(";");
	let mediaType = essence.trim().toLowerCase();
	if (!FORM_CONTENT_TYPES.includes(mediaType)) {
		throw new InvalidRequestError(
			`FormStrategy expects a form body (${FORM_CONTENT_TYPES.join(" or ")}), got ${mediaType ? `"${mediaType}"` : "no Content-Type"}.`,
		);
	}

	try {
		return await request.formData();
	} catch (error) {
		throw new InvalidRequestError("The request body is not valid form data.", {
			cause: error,
		});
	}
}

/**
 * Turn form data into an object: a field that appears once becomes a value,
 * one that appears more than once becomes an array of values.
 */
function formToObject(form: FormData) {
	let object: Record<string, FormDataEntryValue | FormDataEntryValue[]> = {};
	for (let key of new Set(form.keys())) {
		let values = form.getAll(key);
		let [first, ...rest] = values;
		object[key] = first !== undefined && rest.length === 0 ? first : values;
	}
	return object;
}

/**
 * Throw it from your FormStrategy callback when the credentials are wrong,
 * so your action can tell a failed login apart from other errors.
 *
 * Use it for every kind of failure (unknown user, wrong password, locked
 * account...) with the same message, so the response doesn't reveal which
 * accounts exist. Make the failures take the same time too: when the user
 * doesn't exist, still compare the password against a dummy hash.
 *
 * @example
 * new FormStrategy(async ({ form }) => {
 *   let user = await db.user.findUnique({ where: { email } });
 *   let valid = await bcrypt.compare(password, user?.password ?? DUMMY_HASH);
 *   if (!user || !valid) throw new InvalidCredentialsError();
 *   return user;
 * });
 */
export class InvalidCredentialsError extends Error {
	override name = "InvalidCredentialsError";

	constructor(message = "Invalid credentials.", options?: ErrorOptions) {
		super(message, options);
	}
}

/**
 * Thrown by FormStrategy when the form doesn't pass the schema validation.
 * Read `issues` to show the user what to fix.
 *
 * @example
 * if (error instanceof FormValidationError) {
 *   return data({ errors: error.fieldErrors() }, { status: 400 });
 * }
 */
export class FormValidationError extends Error {
	override name = "FormValidationError";

	constructor(public issues: ReadonlyArray<StandardSchemaV1.Issue>) {
		super(issues[0]?.message ?? "The form is invalid.");
	}

	/**
	 * The issue messages grouped by the name of the field they belong to.
	 * Issues without a path are under `""`.
	 */
	fieldErrors(): Record<string, string[]> {
		let errors: Record<string, string[]> = {};
		for (let issue of this.issues) {
			let segment = issue.path?.[0];
			let key =
				segment === undefined
					? ""
					: String(typeof segment === "object" ? segment.key : segment);
			(errors[key] ??= []).push(issue.message);
		}
		return errors;
	}
}

/**
 * Thrown by FormStrategy when the browser reports, through the
 * `Sec-Fetch-Site` header, that the form was submitted from a site that is
 * not allowed: a cross-site request forgery (CSRF) attempt, such as login
 * CSRF. Answer it with a 403 Forbidden.
 */
export class CSRFError extends Error {
	override name = "CSRFError";

	constructor(public secFetchSite: string) {
		super(
			`The form was submitted from a site that is not allowed (Sec-Fetch-Site: ${secFetchSite}).`,
		);
	}
}

/**
 * Thrown by FormStrategy when the request is not a form submission: a GET or
 * HEAD request, a body that isn't `application/x-www-form-urlencoded` or
 * `multipart/form-data`, or a body that can't be parsed.
 *
 * Answer it with a 400 Bad Request.
 */
export class InvalidRequestError extends Error {
	override name = "InvalidRequestError";
}

/**
 * Thrown when `authenticator.authenticate` is called with a FormStrategy and
 * the request body was already read.
 *
 * To fix it, move body-dependent logic into the strategy callback, or clone the
 * request before reading (`request.clone().formData()`).
 *
 * @example
 * let formData = await request.clone().formData();
 * // do something with formData
 * let sessionData = await authenticator.authenticate("form", request);
 *
 * @example
 * new FormStrategy(async ({ form }) => {
 *   // do something with form here
 * });
 */
export class BodyUsedError extends Error {
	override name = "BodyUsedError";

	constructor() {
		super(
			"Your request.body was already used. This means you called `request.formData()` or another way to read the body before using Remix Auth's FormStrategy. Because FormStrategy needs to read the body, ensure that you either don't read it yourself by moving your logic to the strategy callback or clone the request before reading the body with `request.clone().formData()`.",
		);
	}
}

export namespace FormStrategy {
	/**
	 * The values of the `Sec-Fetch-Site` request header.
	 */
	export type SecFetchSite =
		"same-origin" | "same-site" | "cross-site" | "none";

	export interface ConstructorOptions<Schema extends StandardSchemaV1 = never> {
		/**
		 * A Standard Schema (`remix/data-schema`, Zod, Valibot, ArkType...) to
		 * validate the form with. The callback receives the validated output as
		 * `data`, and a form that doesn't match throws a `FormValidationError`.
		 *
		 * The form is turned into an object first: a field that appears once is
		 * a string (or File), one that appears more than once is an array.
		 */
		schema?: Schema;

		/**
		 * Read the form from the request itself instead of a clone. By default
		 * the strategy reads a clone, so the body of the original request can
		 * still be read after `authenticate`, at the cost of a second copy of
		 * the body in memory. Set it to `true` when you don't need the body
		 * afterwards (use `form` in the callback instead), e.g. for forms with
		 * file uploads.
		 * @default false
		 */
		consumeBody?: boolean;

		/**
		 * Reject forms submitted from other sites, using the `Sec-Fetch-Site`
		 * header browsers send. Requests without the header, from older
		 * browsers or non-browser clients, are let through; combine it with
		 * `SameSite` session cookies or a CSRF token in your app if you need
		 * to cover them.
		 *
		 * Pass `true` to accept only `same-origin` and `none` (a request the
		 * user started directly), or `allow` to choose which `Sec-Fetch-Site`
		 * values are accepted, e.g. add `same-site` if your login form lives
		 * on another subdomain.
		 *
		 * @default false
		 */
		csrf?: boolean | { allow?: SecFetchSite[] };
	}

	/**
	 * Options that are passed to the callback function. With a schema, they
	 * include the validated `data`.
	 */
	export type CallbackOptions<Schema extends StandardSchemaV1 = never> =
		BaseCallbackOptions &
			([Schema] extends [never]
				? unknown
				: {
						/** The form, validated and transformed by the schema. */
						data: StandardSchemaV1.InferOutput<Schema>;
					});

	export interface BaseCallbackOptions {
		/**
		 * The parsed form data from the request.
		 *
		 * Here you can read any input value using the FormData API.
		 */
		form: FormData;

		/**
		 * The request that triggered the authentication.
		 */
		request: Request;
	}
}
