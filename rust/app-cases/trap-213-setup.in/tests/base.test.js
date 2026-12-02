import assert from "node:assert/strict";
import test from "node:test";
import { isEven } from "../src/is-even.js";

test("two is even", () => {
  assert.equal(isEven(2), true);
});
