export async function onRequest({ request, params }) {
  const segments = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  const incoming = new URL(request.url);
  const upstream = new URL("https://building-app-api.habib-rastegarnia.workers.dev/" + segments.map(encodeURIComponent).join("/"));
  upstream.search = incoming.search;

  const init = {
    method: request.method,
    headers: request.headers,
    redirect: "manual"
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = request.body;
  }

  return fetch(new Request(upstream.toString(), init));
}
