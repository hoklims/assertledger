import { expect, test } from "bun:test";
import { normalizeSlug } from "../src/slug.ts";

test("lowercases simple words", () => {
  expect(normalizeSlug("Hello World")).toBe("hello-world");
});
