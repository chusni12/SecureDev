const ALLOWED_HOSTS = new Set(['app.example.com']);

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const rawNext = url.searchParams.get('next') || '/';
    const parsed = new URL(rawNext, url.origin);
    const target = ALLOWED_HOSTS.has(parsed.host) ? parsed.toString() : `${url.origin}/`;
    return Response.redirect(target, 302);
  },
};
