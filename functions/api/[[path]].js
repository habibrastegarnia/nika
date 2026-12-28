export async function onRequest({ request }) {
  const upstream = new URL(request.url);
  upstream.protocol = "https:";
  upstream.hostname = "building-app-api.habib-rastegarnia.workers.dev";
  upstream.port = "";
  upstream.pathname = upstream.pathname.replace(/^\/api(?=\/|$)/, "") || "/";

  return fetch(new Request(upstream.toString(), request));
}
