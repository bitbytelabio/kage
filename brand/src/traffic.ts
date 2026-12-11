/** Rows as `kage ls` lists them (id, method, status, URL): the traffic the wordmark's shadow keeps. */
export const ROWS = [
  ["1796880000-0000002a", "GET", "200", "api.shop.example/v1/orders?page=2"],
  ["1796880000-0000002b", "POST", "201", "api.shop.example/v1/cart/items"],
  ["1796880000-0000002c", "GET", "304", "cdn.shop.example/app.4f1c.js"],
  ["1796880000-0000002d", "POST", "401", "auth.shop.example/oauth/token"],
  ["1796880000-0000002e", "PUT", "200", "api.shop.example/v1/users/me"],
  ["1796880000-0000002f", "GET", "101", "ws.shop.example/live?topic=orders"],
  ["1796880000-00000030", "POST", "200", "api.shop.example/graphql"],
  ["1796880000-00000031", "DELETE", "403", "api.shop.example/v1/orders/2"],
  ["1796880000-00000032", "GET", "200", "api.shop.example/v1/orders/2/invoice"],
  ["1796880000-00000033", "POST", "500", "api.shop.example/v1/checkout"],
  ["1796880000-00000034", "GET", "302", "shop.example/account/login"],
  ["1796880000-00000035", "PATCH", "204", "api.shop.example/v1/cart"],
] as const;
