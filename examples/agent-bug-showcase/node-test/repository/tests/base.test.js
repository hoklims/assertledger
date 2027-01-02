import assert from "node:assert/strict";
import test from "node:test";
import { applyDiscount } from "../src/pricing.js";

test("zero percent leaves price unchanged", () => {
  assert.equal(applyDiscount(1000, 0), 1000);
});
