export async function onRequest({ request }) {
  const method = request.method;
  const path = new URL(request.url).pathname;
  let stage = "prepare";
  let bodyBytes = 0;

  try {
    const upstream = new URL(request.url);
    upstream.protocol = "https:";
    upstream.hostname = "building-app-api.habib-rastegarnia.workers.dev";
    upstream.port = "";
    upstream.pathname = upstream.pathname.replace(/^\/api(?=\/|$)/, "") || "/";

    stage = "read-body";
    let body = null;
    if (method !== "GET" && method !== "HEAD") {
      body = await request.arrayBuffer();
      bodyBytes = body.byteLength;
    }

    stage = "copy-headers";
    const headers = new Headers(request.headers);
    headers.delete("host");
    headers.delete("content-length");

    stage = "build-request";
    const init = {
      method,
      headers,
      redirect: "manual"
    };
    if (body !== null) init.body = body;

    stage = "forward";
    const response = await fetch(new Request(upstream.toString(), init));
    const responseHeaders = new Headers(response.headers);
    responseHeaders.set("x-nika-proxy-status", String(response.status));
    responseHeaders.set("x-nika-proxy-body-bytes", String(bodyBytes));

    console.log("nika api proxy completed", {
      method,
      path,
      bodyBytes,
      upstreamStatus: response.status
    });

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: responseHeaders
    });
  } catch (error) {
    console.error("nika api proxy failed", {
      stage,
      method,
      path,
      bodyBytes,
      errorName: error?.name || "Error",
      errorMessage: error?.message || String(error)
    });

    return new Response(JSON.stringify({
      error: "API_PROXY_FAILED",
      stage,
      detail: error?.message || String(error)
    }), {
      status: 502,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  }
}
