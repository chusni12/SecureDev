export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const next = url.searchParams.get('next') || '/';
    return Response.redirect(next, 302);
  },
};
