const { expect, test } = require("@jest/globals");
const { isAllowedRole } = require("../src/auth.cjs");

test("allows admin role", () => {
  expect(isAllowedRole("admin", ["admin", "editor"])).toBe(true);
});
