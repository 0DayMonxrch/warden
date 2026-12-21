// Cloudflare Worker in front of the Warden Lambda function URL.
//
// Why a Worker: a function URL rejects requests whose Host is not its own name, and Cloudflare's
// free plan cannot override the Host header (Origin Rules: Enterprise only). Fetching the
// function URL from a Worker sets the right Host. The Worker also adds the origin secret, so the
// function rejects anything that did not come through Cloudflare (W9).
//
// Settings (Worker > Settings > Variables and Secrets):
//   ORIGIN_URL     plain text: the function URL of the `live` alias, e.g. https://abc.lambda-url.ap-south-1.on.aws
//   ORIGIN_SECRET  secret: the same value as the /warden/origin-secret parameter
export default {
  async fetch(request, env) {
    const incoming = new URL(request.url);
    const target = new URL(incoming.pathname + incoming.search, env.ORIGIN_URL);

    const headers = new Headers(request.headers);
    headers.delete("host"); // taken from the target URL
    headers.set("X-Warden-Origin", env.ORIGIN_SECRET); // overwrites any value a client sent

    const hasBody = request.method !== "GET" && request.method !== "HEAD";
    return fetch(target, {
      method: request.method,
      headers,
      body: hasBody ? request.body : null,
      redirect: "manual", // sign-in redirects must reach the browser, not be followed here
    });
  },
};
