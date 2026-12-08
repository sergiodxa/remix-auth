/**
 * Type guards for values read from untrusted input, such as JSON responses
 * and decoded JWTs, so they can be narrowed without type assertions.
 */

/** A plain JSON object: not null and not an array. */
export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** An array whose items are all strings. */
export function isStringArray(value: unknown): value is string[] {
	return (
		Array.isArray(value) && value.every((item) => typeof item === "string")
	);
}
