import { describe, expect, it } from "vitest";
import { routeFromHash } from "../src/routes";
import { parseTheme } from "../src/theme";

describe("頁面路由", () => {
  it.each([
    ["#/login", "登入"],
    ["#/chats", "對話列表"],
    ["#/chat", "對話"],
    ["#/settings", "設定"],
    ["", "登入"],
    ["#/unknown", "登入"],
  ])("將 %s 對應到 %s", (hash, label) => {
    expect(routeFromHash(hash).label).toBe(label);
  });
});

describe("已儲存的外觀偏好", () => {
  it.each([
    ["light", "light"],
    ["dark", "dark"],
    [null, "system"],
    ["invalid", "system"],
  ])("將 %s 解析為 %s", (saved, expected) => {
    expect(parseTheme(saved)).toBe(expected);
  });
});
