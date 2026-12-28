export async function onRequest({ request }) {
  const upstream = new URL(request.url);
  upstream.protocol = "https:";
  upstream.hostname = "building-app-api.habib-rastegarnia.workers.dev";
  upstream.port = "";
  upstream.pathname = upstream.pathname.replace(/^\/api(?=\/|$)/, "") || "/";

  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("content-length");

  const init = {
    method: request.method,
    headers,
    redirect: "manual"
  };

  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = await request.arrayBuffer();
  }

  return fetch(new Request(upstream.toString(), init));
}
