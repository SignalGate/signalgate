// The signature Next.js's App Router calls a route handler with, written
// without next/server: a plain Request in, a Response out. make
// check-examples fails here when examples/nextjs/route.ts's POST stops
// fitting it.
import { POST } from '../nextjs/route';

export const post: (request: Request) => Promise<Response> = POST;
