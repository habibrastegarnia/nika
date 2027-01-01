const API_ORIGIN = "https://nika-app-api.habib-rastegarnia.workers.dev";

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  }
});

export default {
  async fetch(request, env) {
    const incoming = new URL(request.url);

    if (incoming.pathname === "/api" || incoming.pathname.startsWith("/api/")) {
      const upstream = new URL(incoming.pathname.slice(4) || "/", API_ORIGIN);
      upstream.search = incoming.search;

      try {
        // Build a fresh request explicitly. This avoids forwarding a consumed
        // request stream and preserves JSON POST bodies across the proxy hop.
        const init = {
          method: request.method,
          headers: new Headers(request.headers),
          redirect: request.redirect
        };

        if (request.method !== "GET" && request.method !== "HEAD") {
          init.body = await request.arrayBuffer();
        }

        const response = await fetch(new Request(upstream.toString(), init));
        const headers = new Headers(response.headers);
        headers.set("Cache-Control", "no-store");
        headers.set("X-Nika-API-Proxy", "pages-worker");
        return new Response(response.body, {
          status: response.status,
          statusText: response.statusText,
          headers
        });
      } catch (error) {
        console.error("Nika API proxy failed", {
          path: upstream.pathname,
          method: request.method,
          name: error?.name,
          message: error?.message
        });
        return json({
          error: "API_PROXY_FAILED",
          message: "ارتباط واسط با سرویس ورود برقرار نشد.",
          method: request.method,
          path: upstream.pathname
        }, 502);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
