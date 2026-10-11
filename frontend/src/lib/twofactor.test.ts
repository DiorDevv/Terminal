import { describe, expect, it } from "vitest";
import { formatRecoveryCodes, secondStepError } from "./twofactor";

describe("formatRecoveryCodes", () => {
  it("lists every code with a date and a note", () => {
    const text = formatRecoveryCodes(["abcd-efgh", "jkmn-pqrs"], new Date("2026-10-11T10:00:00Z"));
    expect(text).toContain("2026-10-11");
    expect(text).toContain("abcd-efgh\njkmn-pqrs");
    expect(text).toContain("bir marta");
  });
});

describe("secondStepError", () => {
  it("sends the user back to the password only when the sign-in itself is gone", () => {
    expect(secondStepError("challenge_invalid", 401).restart).toBe(true);
    expect(secondStepError("invalid_code", 401).restart).toBe(false);
    expect(secondStepError(undefined, 429).message).toMatch(/Juda ko'p/);
  });
});
