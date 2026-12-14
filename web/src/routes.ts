export const routes = [
  { hash: "#/login", label: "登入" },
  { hash: "#/chats", label: "對話列表" },
  { hash: "#/chat", label: "對話" },
  { hash: "#/settings", label: "設定" },
] as const;

export function routeFromHash(hash: string) {
  return routes.find((route) => route.hash === hash) ?? routes[0];
}
