const API_ORIGIN = "https://nika-app-api.habib-rastegarnia.workers.dev";

export default {
  async fetch(request, env) {
    const incoming = new URL(request.url);

    // Proxy API calls through this Pages origin so browsers do not need
    // cross-origin access to the Worker endpoint.
    if (incoming.pathname === "/api" || incoming.pathname.startsWith("/api/")) {
      const upstream = new URL(incoming.pathname.slice(4) || "/", API_ORIGIN);
      upstream.search = incoming.search;
      const forwarded = new Request(upstream.toString(), request);
      return fetch(forwarded);
    }

    return env.ASSETS.fetch(request);
  }
};
