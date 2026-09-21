import { describe, expect, it } from "vitest";
import { driftSummary, isOutsideEntry } from "./drift";

describe("driftSummary", () => {
  it("names what was added and removed", () => {
    expect(driftSummary({ added: 12, removed: 3 })).toBe("12 qator qo'shilgan, 3 qator olib tashlangan");
    expect(driftSummary({ added: 1, removed: 0 })).toBe("1 qator qo'shilgan");
    expect(driftSummary({ added: 0, removed: 4 })).toBe("4 qator olib tashlangan");
  });
  it("says so when only the order changed", () => {
    expect(driftSummary({ added: 0, removed: 0 })).toBe("qatorlar tartibi o'zgargan");
  });
});

describe("isOutsideEntry", () => {
  it("recognises the two comments the backend writes for outside changes", () => {
    expect(isOutsideEntry("changed outside the panel (recorded before the next panel change)")).toBe(true);
    expect(isOutsideEntry("accepted a change made outside the panel")).toBe(true);
  });
  it("leaves ordinary panel entries alone", () => {
    expect(isOutsideEntry("manual edit in config editor")).toBe(false);
    expect(isOutsideEntry("restored version #3")).toBe(false);
  });
});
